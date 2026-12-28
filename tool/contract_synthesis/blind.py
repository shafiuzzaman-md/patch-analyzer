"""blind.py -- contract synthesis is patch-blind: no tree the agent can reach holds a candidate.

Three things keep the patch away from the agent, and this file serves all three.

build_view makes the candidate-free copy of the target directory that the instruments
(phase1_tools.py) compile against, so nothing beside the vulnerable module sits on their
include path and their errors never name the real directory. No `#include "patched.c"` or
`#include "task/patch.diff"` resolves there, and no candidate is linked into the harness.

exposed checks every tree the agent can reach before the first round -- the source tree
its file tools serve and the instruments' include view -- and synthesize.py refuses to
start (CANDIDATE_VISIBLE) on a file that is a copy of a candidate module or of a patch,
that defines the function under test as a candidate does, or that holds the lines a
candidate or a patch changes, as a diff writes them.

compile_leak checks what an agent-written harness.c or closure.h actually pulls into a
phase-1 compile: it reads the preprocessor's own record of every file each build opens
(clang -M), and refuses one that is a candidate or a patch by realpath or by content,
however the include was spelled (relative, absolute, macro-built, a symlink, or ../). It
also refuses inline-assembly .incbin, #embed and a candidate path named in the source.

confine_runtime closes the last channel: a harness that names no candidate but reaches one
at run time, by enumerating the target directory it can guess and reading the files it
finds there. The engine runs the agent's harness natively (declared_span, admission) and
under KLEE (explore) for every submitted harness, so the process that runs it restricts
itself with Landlock first: every path on disk stays readable except the candidate-bearing
target roots, so an open or a directory read of a candidate fails, while the engine (the
parent) still reads the vulnerable module it must compile. Candidates are the modules
beside the vulnerable one; patches are the .diff and .patch files of the target and its task/.
"""
from __future__ import annotations
import collections, ctypes, hashlib, os, re, subprocess

MIN_CHANGED = 24     # changed lines shorter than this in all are too generic to recognise in a diff
MAX_READ = 64 << 20  # a larger file is compared by size and digest only
SOURCES = (".c", ".h", ".cc", ".cpp", ".cxx", ".C", ".hh", ".hpp")
# Header files the module may include: never a candidate module, which has the vulnerable
# module's own extension, and never a patch.
HEADER_EXTS = (".h", ".hh", ".hpp", ".hxx", ".H", ".inc", ".def", ".ipp", ".tcc")
# Subdirectories of the target directory the flags put on the include path (targetspec.cflags).
VIEW_DIRS = ("build_include", "build_cfg", "stubs")
# The records beside the target those flags are read from.
VIEW_RECORDS = ("build_config.json", "includer.json")


class CandidateVisible(Exception):
    """A tree the agent reads, or a file its harness pulls in, holds a candidate or a
    patch, so no round may start."""


def _read(path):
    with open(path, "rb") as fh:
        return fh.read()


def _lines(data):
    return _unrewrite(data.decode("utf-8", "replace")).split("\n")


# local_rewrite.py rewrites the vulnerable module in place before a round (synthesize.take_local),
# so its text differs from the no-op's. Reversed here, the two compare equal again and the
# no-op is not mistaken for a candidate; a readable tree is never rewritten, so this is a no-op there.
_PUSH = r"void \*vp_sink_local(?:_push)?\(void\); (?:void vp_sink_local_pop\(const void \*\); )?"
_ACT = r"__attribute__\(\(unused, cleanup\(vp_sink_local_pop\)\)\) = "       # the pointer whose cleanup ends the activation
_TAKEN = re.compile(_PUSH + r"(.+?) \(\*const ext_local_(\w+)\)"
                    r"((?:\[[^\[\];=]+\])*) = \(\1 \(\*\)\3\)vp_sink_local(?:_push)?\(\);"
                    r"(?: const void \*const ext_local_\w+_act " + _ACT + r"ext_local_\w+;)?")


_TAKEN_AMONG = re.compile(r"\(\*const ext_local_(\w+)\)((?:\[[^\[\];=]+\])+) = "
                          r"\([^;()]+? \(\*\)\2\)vp_sink_local(?:_push)?\(\)"
                          r"(?:, \*const ext_local_\w+_act " + _ACT + r"\([^;()]+? \*\)ext_local_\w+)?(?=\s*[,;])")


_TAKEN_GLOBAL = re.compile(r"void \*vp_sink_global\(void\); typedef (.+?) ext_(static|global)_(\w+)"
                           r"((?:\[[^\[\];=]+\])+);")


def _unrewrite(text):
    text = _TAKEN_GLOBAL.sub(lambda m: f"{'static ' if m.group(2) == 'static' else ''}{m.group(1)} "
                                       f"{m.group(3)}{m.group(4)};", text)            # an array at file scope
    text = re.sub(r"\(\*\(ext_(?:static|global)_(\w+) \*\)vp_sink_global\(\)\)", r"\1", text)
    text = _TAKEN.sub(lambda m: f"{m.group(1)} {m.group(2)}{m.group(3)};", text)
    text, n = _TAKEN_AMONG.subn(r"\1\2", text)             # declared among other declarators
    if n:
        text = re.sub(_PUSH, "", text)
    return re.sub(r"\(\*ext_local_(\w+)\)", r"\1", text)


def _program(lines):
    """A module's lines after its `#line 1` marker, without the preamble that names the variant."""
    mark = next((i for i, l in enumerate(lines) if l.startswith("#line 1 ")), -1)
    return lines[mark + 1:]


def _body(lines, fn):
    """The stripped, non-blank lines of `fn` after the one opening its body, or None where
    `lines` do not define it. The header is left out, since a module drops its storage class."""
    import from_task
    if not from_task.defines_function(lines, fn):
        return None
    try:
        start, end, _ = from_task.function_by_name(lines, fn)
    except SystemExit:
        return None
    span = lines[start - 1:end]
    k = next((i for i, l in enumerate(span) if "{" in l), None)
    return None if k is None else tuple(l.strip() for l in span[k + 1:] if l.strip())


def _changed(old, new, fn):
    """The lines `new` adds and `old` loses, prefixed as a diff writes them; the function's own
    header and prototypes are left out, since a module rewrites them."""
    head = re.compile(r"\b" + re.escape(fn) + r"\s*\(")
    a = collections.Counter(l.strip() for l in old if l.strip() and not head.search(l))
    b = collections.Counter(l.strip() for l in new if l.strip() and not head.search(l))
    return frozenset([("-", l) for l in a - b] + [("+", l) for l in b - a])


def _hunk_lines(text):
    """The lines a unified diff adds and removes in source files, prefixed as it writes them."""
    import from_task
    out = set()
    for f, hunks in from_task.parse_diff(text).items():
        if f.endswith(SOURCES):
            out |= {(tag, t.strip()) for _, body in from_task.code_hunks(hunks)
                    for tag, t in body if tag in ("+", "-") and t.strip()}
    return frozenset(out)


class Artifacts:
    """What the agent must not see of one target, and the test of a file against it."""

    def __init__(self, target):
        self.fn = target.function
        ext = os.path.splitext(target.vulnerable)[1] or ".c"
        vul_path = target.path(target.vulnerable)
        vul = _read(vul_path)
        vul_norm = _unrewrite(vul.decode("utf-8", "replace"))
        vul_lines = _program(_lines(vul))
        vul_body = _body(vul_lines, self.fn)
        self.digests, self.sizes, self.bodies, self.changes = {}, set(), {}, []
        self.paths = {os.path.realpath(vul_path): target.vulnerable}   # the module itself is not a leak
        self.labels = {}                 # realpath -> label, for the candidates and patches
        for d in (target.directory, target.path("task")):
            for f in sorted(os.listdir(d)) if os.path.isdir(d) else ():
                p = os.path.join(d, f)
                patch = f.endswith((".diff", ".patch"))
                module = d == target.directory and f.endswith(ext) and not f.startswith("harness")
                if not (patch or module) or not os.path.isfile(p) or os.path.samefile(p, vul_path):
                    continue
                data = _read(p)
                if module and _unrewrite(data.decode("utf-8", "replace")) == vul_norm:
                    continue                        # the vulnerable module's own text, as noop.c is
                label = os.path.relpath(p, target.directory)
                self.labels[os.path.realpath(p)] = label
                self.digests[hashlib.sha256(data).hexdigest()] = label
                self.sizes.add(len(data))
                if patch:
                    self._change(label, _hunk_lines(data.decode("utf-8", "replace")))
                    continue
                lines = _program(_lines(data))
                body = _body(lines, self.fn)
                if body and body != vul_body:
                    self.bodies.setdefault(body, label)
                self._change(label, _changed(vul_lines, lines, self.fn))
        self.defines = re.compile(rb"\b" + re.escape(self.fn.encode()) + rb"\s*\(")
        # The directories where a candidate or a patch could sit, for a content check of
        # the few build-local files a compile opens; nothing else is read for content.
        self.roots = tuple(os.path.realpath(r) for r in
                           (target.directory, target.path("task"),
                            target.source_tree() if hasattr(target, "source_tree") else None) if r)

    def _change(self, label, lines):
        if sum(len(t) for _, t in lines) >= MIN_CHANGED:
            self.changes.append((label, lines, max((t for _, t in lines), key=len).encode()))

    def holds(self, path):
        """What the file at `path` holds that the agent must not see, or None."""
        size = os.path.getsize(path)
        if size > MAX_READ and size not in self.sizes:
            return None
        data = _read(path)
        label = self.digests.get(hashlib.sha256(data).hexdigest()) if size in self.sizes else None
        if label:
            return f"is a copy of {label}"
        if not data or b"\0" in data[:65536]:
            return None
        lines = None
        if self.bodies and self.defines.search(data):
            lines = _lines(data)
            label = self.bodies.get(_body(lines, self.fn))
            if label:
                return f"defines {self.fn} exactly as {label} does"
        for label, changed, anchor in self.changes:
            if anchor in data:
                lines = lines or _lines(data)
                diff = {(l[0], l[1:].strip()) for l in lines
                        if l[:1] in ("+", "-") and not l.startswith(("+++ ", "--- "))}
                if changed <= diff:
                    return f"holds every line {label} changes, as a diff"
        return None

    def opened(self, path):
        """What a file a compile opened holds of a candidate or a patch, or None. Matched by
        realpath against the candidate set, then by content for a file under the target's own
        directories (a planted copy, or the patch pasted into a header), nothing else read."""
        real = os.path.realpath(path)
        label = self.labels.get(real)
        if label:
            return f"is {label}"
        if real in self.paths or not os.path.isfile(path):
            return None
        if any(real == r or real.startswith(r + os.sep) for r in self.roots):
            try:
                return self.holds(path)
            except OSError:
                return None
        return None

    def named(self, text):
        """A candidate or a patch named in source as an .incbin, a #embed or a path a
        run-time open could use, so no file open reaches one the include trace cannot see.
        #embed is refused outright. .incbin pulls bytes from a file the preprocessor's record
        never lists, so it is refused unless it names an absolute path to a file that holds no
        candidate or patch (the tool's carved region bytes, patch-blind by construction)."""
        if re.search(r"^\s*#\s*embed\b", _decomment(text), re.M):
            return "uses #embed, which pulls in a file the include trace does not cover"
        lits = _string_literals(text)
        for l in lits:
            if not re.search(r"\.incbin\b", l):
                continue
            # The file the .incbin names. The tool's carve harness pulls its carved region
            # bytes this way (materialize._region_object), by an absolute path to a file that
            # holds no candidate or patch: that is patch-blind and allowed. A relative path,
            # or one the content check flags, is refused, so an agent cannot reach a candidate.
            m = re.search(r'\.incbin\s+\\?"([^"\\]+)', l)
            path = m.group(1) if m else None
            if path and os.path.isabs(path):
                what = self.opened(path)
                if what is None:
                    continue
                return "uses .incbin to pull in a file that %s, which the include trace does not cover" % what
            return "uses .incbin, which pulls in a file the include trace does not cover"
        for lit in lits:
            for real, label in self.labels.items():
                if lit == real or os.path.basename(lit) == os.path.basename(real) or lit.endswith("/" + label):
                    return f"names {label}, a candidate it may not read"
        return None

    def scan(self, root):
        """(path under root, what it holds) for every file the agent could read there. A
        link is skipped: the agent's tools refuse one that leaves the tree, and the file
        behind one that stays inside is scanned where it lies."""
        top, out = os.path.realpath(root), []
        for d, _, files in os.walk(top):
            for f in sorted(files):
                p = os.path.join(d, f)
                if os.path.islink(p) or not os.path.isfile(p):
                    continue
                try:
                    what = self.holds(p)
                except OSError:
                    continue
                if what:
                    out.append((os.path.relpath(p, top), what))
        return out


def _decomment(text):
    """`text` with C comments blanked, so a candidate named only in a comment is not a leak."""
    return re.sub(r"/\*.*?\*/|//[^\n]*", " ", text, flags=re.S)


def _string_literals(text):
    """The contents of the double-quoted string literals in C `text`, comments removed."""
    return re.findall(r'"((?:[^"\\]|\\.)*)"', _decomment(text))


def opened_files(source, flags, cwd):
    """Every existing file the preprocessor opens compiling `source` under `flags`, by its own
    dependency record (clang -M). -MG keeps a missing include from stopping the scan; a name
    it cannot resolve does not exist, so it leaks nothing and is left out. Best effort: a
    preprocessor error that is not about an include leaves the record empty rather than raising."""
    cmd = ["clang-14", "-E", "-M", "-MG", *flags, source, "-o", "-"]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, cwd=cwd, errors="replace")
    except OSError:
        return []
    body = (r.stdout or "").split(":", 1)[-1]            # drop the `foo.o:` make target
    out = []
    for tok in body.replace("\\\n", " ").split():
        if tok == "\\":
            continue
        p = tok if os.path.isabs(tok) else os.path.join(cwd or ".", tok)
        if os.path.isfile(p):
            out.append(p)
    return out


def compile_leak(arts, preprocess, agent_texts, flags, cwd):
    """(offending path or label, what it holds) for a candidate an agent-written file pulls
    into a phase-1 compile, or None. `preprocess` are the sources a build compiles (the harness
    and the module, which includes the closure); `agent_texts` are the (label, text) pairs the
    agent wrote, scanned for an .incbin, a #embed or a candidate path a run-time open could use."""
    for src in preprocess:
        for p in opened_files(src, flags, cwd):
            what = arts.opened(p)
            if what:
                return p, what
    for label, text in agent_texts:
        what = arts.named(text)
        if what:
            return label, what
    return None


def _safe(arts, path):
    """A header the view may copy: one the candidate test does not flag."""
    try:
        return arts.holds(path) is None
    except OSError:
        return False


def build_view(target):
    """A candidate-free copy of the target directory for the instruments to compile against.

    It holds the vulnerable module, the headers a round would compile and the live closure,
    the header directories the flags name with the records they are read from, and nothing
    else: no candidate module, no patch, no patched source. The instruments `-I` this directory and build the module from it, so
    the agent's harness can neither `#include` a candidate nor learn the real directory's
    path from a compiler error. Built fresh each call, so the closure tracks the one the
    module is compiled with in place and a second call is as good as the first; nothing
    outside the view it owns is followed or removed (the program's tree stays where it is,
    reached through the view target's absolute `source`, not copied or linked in)."""
    import shutil
    import vp_layout as L
    view = os.path.join(L.WORK, f"blindview_{target.name}")
    tmp = view + ".tmp"
    shutil.rmtree(tmp, ignore_errors=True)
    os.makedirs(tmp)
    d, vul = target.directory, os.path.basename(target.vulnerable)
    arts = Artifacts(target)
    for f in sorted(os.listdir(d)):
        p = os.path.join(d, f)
        if os.path.islink(p) or not os.path.isfile(p) or f == "closure.h":
            continue
        # the module itself, and headers a round would compile, but never one that holds a candidate
        if f == vul or (f.endswith(HEADER_EXTS) and _safe(arts, p)):
            shutil.copy(p, os.path.join(tmp, f))
    cl = target.path("closure.h")                       # the agent's own closure, copied not linked, so no path leaks
    if os.path.isfile(cl):
        shutil.copy(cl, os.path.join(tmp, "closure.h"))
    for sub in VIEW_DIRS:
        s = os.path.join(d, sub)
        if os.path.isdir(s):
            shutil.copytree(s, os.path.join(tmp, sub), symlinks=False)
    for rec in VIEW_RECORDS:
        s = os.path.join(d, rec)
        if os.path.isfile(s) and not os.path.islink(s):
            shutil.copy(s, os.path.join(tmp, rec))
    import from_task                                     # the reported input, which the crash report already gives the agent
    w = from_task._witness_file(d)
    if w:
        shutil.copy(w, os.path.join(tmp, "witness.json"))
    shutil.rmtree(view, ignore_errors=True)
    os.rename(tmp, view)
    return view


def candidate_view(target, cands):
    """The candidate side's view (differential_analysis/own_edit.py): build_view's copy plus every
    candidate file of the task, for that path's agent alone, which sees the patches. Every other path
    keeps build_view and the guards (exposed, runtime_confiner) unchanged."""
    import shutil
    import vp_layout as L
    base = build_view(target)
    view = os.path.join(L.WORK, f"candview_{target.name}")
    shutil.rmtree(view, ignore_errors=True)
    shutil.copytree(base, view, symlinks=False)
    ext = os.path.splitext(target.vulnerable)[1] or ".c"
    for c in cands:
        p = os.path.join(target.directory, c + ext)
        if os.path.isfile(p) and not os.path.islink(p):
            shutil.copy(p, os.path.join(view, c + ext))
    return view


def view_target(target, view):
    """`target` recompiled against the view: the view is its directory, and its program tree
    is named by an absolute `source`, so source_tree() resolves to the real, candidate-free
    tree wherever it lies rather than to a path inside the view."""
    import dataclasses
    src = os.path.join(target.directory, target.source) if target.source else ""
    return dataclasses.replace(target, directory=os.path.abspath(view),
                               source=os.path.abspath(src) if src else target.source)


def exposed(target, roots):
    """Why no round may start, naming the first offending file, or None when every tree
    the agent reads is clean."""
    roots = [r for r in roots if r]
    if not roots:
        return None
    arts = Artifacts(target)
    for root in roots:
        hits = arts.scan(root)
        if hits:
            rel, what = hits[0]
            more = f" ({len(hits)} such files)" if len(hits) > 1 else ""
            return f"{os.path.join(root, rel)} {what}{more}; the agent reads {root}"
    return None


# -- run-time confinement: no candidate path is readable where the harness runs -------------
#
# Landlock lets an unprivileged process drop its own filesystem access and keep the drop
# across the exec that follows, with no namespace or capability. The child that runs an
# agent-built binary (or KLEE) grants itself read on every tree except the target roots,
# then execs; a fopen or an opendir of a candidate there fails. It is applied in the child
# alone (a subprocess preexec), so the engine in the parent still reads the module it builds.
_LL_CREATE, _LL_ADD, _LL_RESTRICT = 444, 445, 446      # the three landlock syscalls (x86-64)
_LL_READ_FILE, _LL_READ_DIR = 1 << 2, 1 << 3
_PR_SET_NO_NEW_PRIVS = 38
_O_PATH, _O_CLOEXEC = 0o10000000, 0o2000000
try:
    _LIBC = ctypes.CDLL("libc.so.6", use_errno=True)
except OSError:
    _LIBC = ctypes.CDLL(None, use_errno=True)
_LIBC.syscall.restype = ctypes.c_long


class _RulesetAttr(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64),
                ("handled_access_net", ctypes.c_uint64),
                ("scoped", ctypes.c_uint64)]


class _PathBeneathAttr(ctypes.Structure):
    _pack_ = 1
    _fields_ = [("allowed_access", ctypes.c_uint64), ("parent_fd", ctypes.c_int32)]


def landlock_abi():
    """The kernel's Landlock ABI version, or a value < 1 where it offers none."""
    try:
        return _LIBC.syscall(ctypes.c_long(_LL_CREATE), None, ctypes.c_size_t(0), ctypes.c_uint32(1))
    except OSError:
        return -1


def confine_runtime(deny_roots):
    """Restrict this process so nothing under any `deny_roots` subtree is readable and every
    other path is left as it was, then keep the restriction across the exec that follows.

    Read access is granted on the maximal subtrees that hold no deny root, so one grant
    covers each clean top-level tree and only the few directories on the path to a deny root
    are walked; the deny roots themselves are never granted. Returns False where the kernel
    has no Landlock; raises where it has Landlock but the restriction cannot be set, so a run
    never silently drops the guard. Meant to run in a subprocess child (a preexec_fn)."""
    abi = landlock_abi()
    if abi < 1:
        return False
    ra = _RulesetAttr(_LL_READ_FILE | _LL_READ_DIR, 0, 0)
    ra_size = 8 if abi < 4 else (16 if abi < 6 else ctypes.sizeof(_RulesetAttr))
    rs = _LIBC.syscall(ctypes.c_long(_LL_CREATE), ctypes.byref(ra), ctypes.c_size_t(ra_size),
                       ctypes.c_uint32(0))
    if rs < 0:
        raise OSError(ctypes.get_errno(), "landlock_create_ruleset")
    rights = _LL_READ_FILE | _LL_READ_DIR
    deny = {os.path.realpath(r) for r in deny_roots}

    def under_deny(rp):
        return any(rp == x or rp.startswith(x.rstrip("/") + "/") for x in deny)

    def is_ancestor(rp):
        return any(x == rp or x.startswith(rp.rstrip("/") + "/") for x in deny)

    def grant(path):
        fd = os.open(path, _O_PATH | _O_CLOEXEC)   # O_PATH follows a symlink to its target
        try:
            pb = _PathBeneathAttr(rights, fd)
            if _LIBC.syscall(ctypes.c_long(_LL_ADD), ctypes.c_int(rs), ctypes.c_int(1),
                             ctypes.byref(pb), ctypes.c_uint32(0)) != 0:
                raise OSError(ctypes.get_errno(), f"landlock_add_rule {path}")
        finally:
            os.close(fd)

    stack = ["/"]
    while stack:
        d = stack.pop()
        rp = os.path.realpath(d)
        if under_deny(rp):
            continue                     # a deny root, or inside one: never granted
        if not is_ancestor(rp):
            try:
                grant(d)                 # a clean subtree: granted whole, not walked
            except OSError:
                pass
            continue
        try:
            children = os.listdir(d)     # on the path to a deny root: handle each child
        except OSError:
            continue
        for name in children:
            stack.append(os.path.join(d, name))
    if _LIBC.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "PR_SET_NO_NEW_PRIVS")
    if _LIBC.syscall(ctypes.c_long(_LL_RESTRICT), ctypes.c_int(rs), ctypes.c_uint32(0)) != 0:
        raise OSError(ctypes.get_errno(), "landlock_restrict_self")
    return True


def runtime_deny_roots(target):
    """The candidate-bearing trees the harness must not reach at run time: the root that
    holds this target and its siblings, the standard targets roots, phase 2's per-candidate
    work dirs, and the run records. Each is kept whole, so no candidate or compiled candidate
    under any of them is readable; only existing ones, by realpath."""
    import glob
    import vp_layout as L
    out = []
    # candidate-derived files outside the targets too: phase 2's per-candidate work dirs
    # (cnd.ll, p.ll, wrap_diff.ll) and the run records that copy them
    roots = [os.path.dirname(target.directory), L.TARGETS, os.path.join(L.SRC, "targets_ext")]
    roots += sorted(glob.glob(os.path.join(L.WORK, "work_*")))
    roots.append(os.path.join(os.path.dirname(L.SRC), "runs"))
    for r in roots:
        if r and os.path.isdir(r):
            rp = os.path.realpath(r)
            if rp not in out:
                out.append(rp)
    return out


def runtime_confiner(target, keep=None):
    """A preexec_fn that confines the child running the agent's harness to deny every
    candidate root (confine_runtime over runtime_deny_roots). Raised here, at arm time,
    where the kernel has no Landlock: blind synthesis could then not keep a run-time open
    from a candidate, so it must not proceed as though it could. `keep`, the instruments'
    own scratch root: a deny root that holds it is left out, for the candidate side's edit
    (own_edit.py), whose tools work in the candidate's own work dir and which has seen the
    patches. Contract
    synthesis keeps its scratch outside every deny root, so its guard is unchanged."""
    if landlock_abi() < 1:
        raise CandidateVisible(
            "the patch-blind run-time guard needs Landlock, which this kernel does not offer; "
            "a harness could not be kept from reading a candidate at run time, so no round was run")
    roots = runtime_deny_roots(target)
    if keep:
        k = os.path.realpath(keep)
        roots = [r for r in roots if not (k == r or k.startswith(r.rstrip("/") + "/"))]

    def preexec():
        confine_runtime(roots)
    return preexec
