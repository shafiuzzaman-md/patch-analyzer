#!/usr/bin/env python3
"""from_task.py -- build a target from the tool's inputs: the vulnerable source, the
patch, and the crash report.

    from_task.py --name NAME --source DIR|TARBALL --patch patch.diff --report crash.txt
                 [--provenance TEXT] [--targets DIR] [--no-poc]

Writes targets/NAME.json and targets/NAME/{vul.c, patched.c, noop.c, shim.h,
harness_reference.c}. The function is the one the patch changes, cut out at the
crash frame; the patch must fall inside it. The crashing input is found by running
the function against a guard page, since the report names the read but not the
bytes; what the function needs from the rest of the program is supplied as static
definitions in shim.h when it is a known libc routine, and named as missing otherwise.
"""
from __future__ import annotations
import argparse, bisect, json, os, random, re, shutil, subprocess, sys, tarfile, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
import targetspec, stubs as stubs_mod                                                      # noqa: E402
import slice as vp_slice                                                                   # noqa: E402
from targetspec import declare                                                             # noqa: E402
sys.path.insert(0, HERE); import oracle                                                    # noqa: E402
import engine                                                                              # noqa: E402
import native_limit                                                                        # noqa: E402


def read_text(path, **kw):
    with open(path, **kw) as fh:
        return fh.read()


def write_text(path, text):
    with open(path, "w") as fh:
        fh.write(text)

FRAME = re.compile(r"#(\d+)\s+0x[0-9a-f]+\s+in\s+(\S+)\s+(\S+?):(\d+)")
ACCESS = re.compile(r"^(READ|WRITE) of size (\d+)", re.M)
KIND = re.compile(r"(?:ERROR|WARNING): (?:AddressSanitizer|MemorySanitizer|UndefinedBehaviorSanitizer|LeakSanitizer|ThreadSanitizer): (\S+)")
SUMMARY_KIND = re.compile(r"SUMMARY: (?:\w+Sanitizer): ([\w-]+)")
STACK_OBJECT = re.compile(r"\[(\d+), (\d+)\) '([^']+)'(?: \(line (\d+)\))?( <== Memory access)?")
STACK_FRAME = re.compile(r"is located in stack of thread T\d+ at offset (\d+) in frame\s*\n\s*#0 0x[0-9a-f]+ in (\S+)")
FRAME_OBJECTS = re.compile(r"This frame has (\d+) object")
GLOBAL_OBJECT = re.compile(r"global variable '([^']+)' defined in '([^']+)' \(0x[0-9a-f]+\) of size (\d+)")
# "after" / "before" are clang 15 on's "to the right of" / "to the left of"
GLOBAL_AT = re.compile(r"is located (\d+) bytes (?:to the )?(left|right|inside|after|before) (?:of )?"
                       + GLOBAL_OBJECT.pattern)
SIDE = {"after": "right", "before": "left"}
HEAP_OBJECT = re.compile(r"(\d+)-byte region")
# Where the access landed relative to the object. The sanitizer states it outright and
# it is the whole of what the crash needs: an access before the object has to be driven
# below the object's start, one past it has to be driven to its end.
AT_OBJECT = re.compile(r"is located (\d+) bytes (?:to the )?(left|right|after|before)\b")
INSIDE_OBJECT = re.compile(r"is located (\d+) bytes inside of")
INTEGRAL = re.compile(r"^(?:const\s+)?(?:unsigned\s+|signed\s+)?(?:char|short|int|long|long long|size_t|ssize_t|"
                      r"u?int(?:8|16|32|64)_t|uintptr_t|bool|_Bool)(?:\s+int)?$")
STORAGE = ("static", "inline", "extern", "__inline", "__inline__", "__attribute__")


# ---- the inputs -------------------------------------------------------------
def source_root(path, name):
    """A directory with the vulnerable source as it is; a tarball unpacked once under
    work/, where the target reads it back at every run (targetspec.source_tree)."""
    if os.path.isdir(path):
        return path
    root = os.path.join(L.WORK, f"src_{name}")
    if not os.path.exists(os.path.join(root, ".unpacked")):
        shutil.rmtree(root, ignore_errors=True)
        os.makedirs(root)
        with tarfile.open(path) as tf:
            tf.extractall(root, filter="tar")     # symlinks inside the tree are part of a repository
        write_text(os.path.join(root, ".unpacked"), "")
    return root


MISSING_INCLUDE = re.compile(r"fatal error: '([^']+)' file not found")
OPAQUE_H = "vp_opaque.h"


# A header under another platform's tree (win32/) loses to any other copy of the same name.
OTHER_PLATFORM = re.compile(r"(?:^|/)(?:win32|win64|windows|winnt|wince|msvc|mingw|cygwin|"
                            r"darwin|macos|macosx|vms|os2|os400|beos|aix|hpux|"
                            r"netware|riscos|amiga|symbian)(?:/|$)", re.I)


def captured_build(tdir, root):
    """The captured compile command for this file, as (include dirs relative to the tree, defines).

    Each `-I` is resolved against the recorded cwd, then remapped from /src onto the tree;
    a path missing there is dropped.
    """
    p = os.path.join(tdir, "build_flags.json")
    if not os.path.exists(p):
        return [], []
    try:
        with open(p) as fh:
            d = json.load(fh)
    except (OSError, ValueError):
        return [], []
    cwd = d.get("cwd") or "/src"
    dirs, defines = [], []
    for inc in d.get("includes") or []:
        full = inc if os.path.isabs(inc) else os.path.normpath(os.path.join(cwd, inc))
        if not full.startswith("/src/"):
            continue
        rel = "src-vul/" + full[len("/src/"):]
        if os.path.isdir(os.path.join(root, rel)) and rel not in dirs:
            dirs.append(rel)
    for macro in d.get("defines") or []:          # a build repeats a -D; the module needs it once
        if macro not in defines:
            defines.append(macro)
    return dirs, defines


def module_path(tdir):
    """The extracted module, whichever language it was written in. The C++ one is named
    .cpp so clang reads it as C++ from the extension rather than from a flag every compile
    site would have to carry."""
    for ext in (".c", ".cpp"):
        p = os.path.join(tdir, "vul" + ext)
        if os.path.exists(p):
            return p
    return os.path.join(tdir, "vul.c")


# Standard header names; a project file of the same name (mruby/string.h) must not shadow libc.
STANDARD_HEADERS = frozenset("""
assert.h complex.h ctype.h errno.h fenv.h float.h inttypes.h iso646.h limits.h locale.h
math.h setjmp.h signal.h stdalign.h stdarg.h stdatomic.h stdbool.h stddef.h stdint.h
stdio.h stdlib.h stdnoreturn.h string.h tgmath.h threads.h time.h uchar.h wchar.h
wctype.h
""".split())


def resolve_includes(tdir, root, own_dir, seed=(), defines=()):
    """The directories of the tree the module's includes resolve against: the file's own
    directory first, as a quoted include is resolved for the file where it was, then
    the directories found by the header's name as the include spells it, and a
    stand-in for every header that exists nowhere in the tree. Returns (dirs relative
    to the tree, stood-in headers)."""
    files = [os.path.join(d, f) for d, _, fs in os.walk(root) for f in fs]
    shutil.rmtree(os.path.join(tdir, "stubs"), ignore_errors=True)      # stood in afresh, never from an earlier run
    # every empty stand-in includes this; it is filled once the includes resolve
    os.makedirs(os.path.join(tdir, "stubs"), exist_ok=True)
    write_text(os.path.join(tdir, "stubs", OPAQUE_H), "#ifndef VP_OPAQUE_H\n#define VP_OPAQUE_H\n#endif\n")
    dirs, stood = [own_dir or "."], []
    for d in seed:                       # the project's own include path, where captured
        if d not in dirs:
            dirs.append(d)
    # Add every include the tree provides before stubbing; an empty stand-in can mask a later missing header.
    for name in dict.fromkeys(re.findall(r'^\s*#\s*include\s*[<"]([^>"]+)[>"]',
                                         read_text(module_path(tdir), errors="replace"), re.M)):
        if name in STANDARD_HEADERS:
            continue
        hits = sorted((f for f in files if f.endswith(os.sep + name)),
                      key=lambda f: (bool(OTHER_PLATFORM.search(os.path.relpath(f, root))), len(f)))
        if not hits:
            continue
        d = os.path.relpath(hits[0][:-len(name) - 1], root)
        if d not in dirs:
            dirs.append(d)
    for _ in range(80):
        r = subprocess.run(["clang-14", "-fsyntax-only", "-Wno-everything", *cflags_for(tdir, root, dirs, stood, defines),
                            module_path(tdir)], capture_output=True, text=True)
        m = MISSING_INCLUDE.search(r.stderr)
        if not m:
            break
        name = m.group(1)
        # shortest still wins, but a header sitting under another platform's tree is
        # taken only when nothing else provides the name, and a standard header is
        # never taken from the tree at all
        hits = [] if name in STANDARD_HEADERS else sorted(
            (f for f in files if f.endswith(os.sep + name)),
            key=lambda f: (bool(OTHER_PLATFORM.search(os.path.relpath(f, root))), len(f)))
        d = os.path.relpath(hits[0][:-len(name) - 1], root) if hits else None
        if d is not None and d not in dirs:
            dirs.append(d)
        else:
            # a header of a library the tool knows is stood in by the tool's own; any
            # other by an empty one, its content the closure's
            stub = os.path.join(tdir, "stubs", name)
            os.makedirs(os.path.dirname(stub), exist_ok=True)
            known = os.path.join(HERE, "standins", os.path.basename(name))
            if os.path.exists(known):
                shutil.copy(known, stub)
            else:
                write_text(stub, f"/* {name}: not in the program's tree; stood in by from_task, "
                                 f"its content the closure's */\n#include \"{OPAQUE_H}\"\n")
            stood.append(name)
    stand_in_types(tdir, root, dirs, stood, defines=defines)
    return dirs, stood


def stand_in_types(tdir, root, dirs, stood, limit=60, defines=()):
    """Opaque typedefs for the type names the stood-in headers would declare.

    A header that is nowhere in the program's tree is stood in by an empty one, so every
    type it declares is gone and the module does not compile. Where the module only
    passes such a type around, an opaque struct is all it needs. Where it reads a
    field, measures it or does arithmetic on it, the compile fails on that instead and
    the type stays the closure's to supply.

    Returns the names stood in, and writes them where the stand-ins include them.
    """
    if not stood:
        return []
    hdr = os.path.join(tdir, "stubs", OPAQUE_H)
    names, scalar = [], set()

    def compile_once():
        write_text(hdr, _opaque_text(names, scalar))
        return subprocess.run(["clang-14", "-fsyntax-only", "-Wno-everything",
                               *cflags_for(tdir, root, dirs, stood, defines),
                               module_path(tdir)], capture_output=True, text=True)

    while len(names) < limit:
        r = compile_once()
        # A name the module does arithmetic on (libtiff's tsize_t) is stood in as an integer, not a struct.
        moved = False
        for n in _scalar_complaints(r.stderr, _opaque_text(names, scalar)):
            if n in names and n not in scalar:
                scalar.add(n)
                moved = True
        if moved:
            continue
        m = UNKNOWN_TYPE.search(r.stderr)
        if not m or m.group(1) in names:
            break
        names.append(m.group(1))
    return names


# clang's wordings for a stand-in that cannot be a struct, either for arithmetic on it or for
# a declaration that needs it complete, e.g.
#   incomplete result type 'tsize_t' (aka 'struct vp_opaque_tsize_t') in function definition
#   variable has incomplete type 'thandle_t' (aka 'struct vp_opaque_thandle_t')
SCALAR_WANTED = re.compile(
    r"operand of type '(\w+)' \(aka 'struct vp_opaque_\w+'\)"
    r"|used type '(\w+)' \(aka 'struct vp_opaque_\w+'\) where arithmetic"
    r"|incomplete result type '(\w+)' \(aka 'struct vp_opaque_\w+'\)"
    r"|(?:variable|field|parameter) has incomplete type '(\w+)' \(aka 'struct vp_opaque_\w+'\)"
    r"|returning '[^']*' from a function with incomplete result type '(\w+)'"
    r"|'(?:long|short|unsigned|signed) struct' is invalid")


# `'long struct' is invalid` names no type, but it points at the line in vp_opaque.h that
# caused it, and that line declares exactly one name.
OPAQUE_LINE = re.compile(r"vp_opaque\.h:(\d+):\d+: error: "
                         r"'(?:long|short|unsigned|signed|_Bool) struct' is invalid")


def _scalar_complaints(stderr, header_text=""):
    """The opaque names clang refused to treat as values, in the order it found them."""
    out = []
    for m in SCALAR_WANTED.finditer(stderr or ""):
        n = next((g for g in m.groups() if g), None)
        if n and n not in out:
            out.append(n)
    lines = (header_text or "").split("\n")
    for m in OPAQUE_LINE.finditer(stderr or ""):
        i = int(m.group(1)) - 1
        if 0 <= i < len(lines):
            d = re.match(r"\s*typedef struct vp_opaque_\w+ (\w+);", lines[i])
            if d and d.group(1) not in out:
                out.append(d.group(1))
    return out


def _opaque_text(names, scalar):
    """The stand-in header: a struct for a name only passed around, an integer for one
    the module counts with."""
    body = "".join(f"typedef long {n};\n" if n in scalar
                   else f"typedef struct vp_opaque_{n} {n};\n" for n in names)
    return ("/* types a stood-in header used to declare, opaque: the module only passes\n"
            "   these around, and anything more fails to compile and is the closure's.\n"
            "   A name the module counts with is an integer here, not a struct. */\n"
            "#ifndef VP_OPAQUE_H\n#define VP_OPAQUE_H\n" + body + "#endif\n")


def cflags_for(tdir, root, dirs, stood, defines=()):
    """The flags every compile of this module takes. Mirrors targetspec.cflags, which is
    what the phases after this one use; the two must agree or a module that resolves here
    fails there."""
    gen = os.path.join(tdir, "build_include")
    generated = ([f"-I{os.path.join(gen, d)}" for d in sorted(os.listdir(gen))
                  if os.path.isdir(os.path.join(gen, d))] if os.path.isdir(gen) else [])
    build_inc, build_def = targetspec.build_config_flags(tdir, root)
    return ([f"-I{tdir}"] + build_inc + [f"-I{os.path.join(root, d)}" for d in dirs] + generated
            + ([f"-I{os.path.join(tdir, 'stubs')}"] if stood else [])
            + build_def + [f"-D{d}" for d in defines])


def parse_diff(text):
    """{file: [hunk]} for the files the diff touches; a hunk is (old_start, [(tag, line)])."""
    files, cur, hunk, left = {}, None, None, [0, 0]     # old and new lines the hunk still owes
    for line in text.split("\n"):
        if line.startswith("+++ "):
            cur = re.sub(r"^\+\+\+ (?:b/)?", "", line).split("\t")[0]
            files[cur] = []
        elif line.startswith("@@ ") and cur is not None:
            m = re.match(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", line)
            hunk = (int(m.group(1)), [])
            left = [int(m.group(2) or 1), int(m.group(4) or 1)]
            files[cur].append(hunk)
        elif hunk is not None and left != [0, 0] and (
                (line[:1] in (" ", "+", "-") and not line.startswith(("--- ", "+++ "))) or line == ""):
            # a blank context line may be written bare, its leading space stripped
            tag, body = (line[0], line[1:]) if line else (" ", "")
            hunk[1].append((tag, body))
            if tag in (" ", "-"):
                left[0] -= 1
            if tag in (" ", "+"):
                left[1] -= 1
    return files


def find_file(root, rel):
    """The source file the diff names, wherever the tree keeps it."""
    hits = []
    for d, _, fs in os.walk(root):
        for f in fs:
            p = os.path.join(d, f)
            if p.endswith(os.sep + rel) or p.endswith(rel):
                hits.append(p)
    if not hits:
        sys.exit(f"{rel}: not found under {root}")
    return min(hits, key=len)


def _match_at(lines, i, old, fuzz):
    """Whether the hunk's old side sits at `i`, allowing `fuzz` lines of its context to
    differ. The lines the patch removes must match exactly: those are the code the patch
    is about, and a patch applied over different code is a different patch."""
    if i < 0 or i + len(old) > len(lines):
        return False
    slack = 0
    for k, (tag, text) in enumerate(old):
        if lines[i + k] == text:
            continue
        if tag == "-":
            return False              # the changed code itself must be what the patch saw
        slack += 1
        if slack > fuzz:
            return False
    return True


def locate(lines, hunk, report=True, offset=0):
    """Where the hunk's old side occurs in the file, nearest its stated position moved
    by `offset`, the drift of the hunks already placed.

    A patch is usually made against a neighbouring revision, so the line numbers drift
    and the surrounding context drifts with them. Matched exactly first; then with the
    context allowed to differ by a line or two, which recovers a patch written against a
    snapshot whose comments or blank lines moved, while still insisting that every line
    the patch removes is present as the patch saw it.
    """
    old_start, body = hunk
    old = [(tag, text) for tag, text in body if tag in (" ", "-")]
    at = old_start - 1 + offset
    if not old:
        return at
    want = [t for _, t in old]
    hits = [i for i in range(len(lines) - len(want) + 1) if lines[i:i + len(want)] == want]
    if hits:
        return min(hits, key=lambda i: abs(i - at))
    # exact failed: allow the context to drift, nearest the stated position first
    order = sorted(range(len(lines) - len(old) + 1), key=lambda i: abs(i - at))
    # a third of the context at most, and one line always matched, so a short hunk is
    # not placed on a stray brace
    cap = min(3, max(1, sum(tag == " " for tag, _ in old) // 3), len(old) - 1)
    for fuzz in range(1, cap + 1):
        for i in order:
            if _match_at(lines, i, old, fuzz):
                return i
    if not report:
        return -1
    sys.exit(f"the hunk at old line {old_start} does not occur in the file: {want[0]!r} ...")


def split_hunk(hunk, context=3):
    """The hunk re-split as `diff -U3` would write it, one hunk per run of changes with three
    context lines each side."""
    old_start, body = hunk
    runs = []
    for k, (tag, _) in enumerate(body):
        if tag == " ":
            continue
        if runs and k - runs[-1][1] <= 2 * context + 1:
            runs[-1][1] = k
        else:
            runs.append([k, k])
    out = []
    for a, b in runs:
        lo, hi = max(0, a - context), min(len(body), b + context + 1)
        out.append((old_start + sum(tag != "+" for tag, _ in body[:lo]), body[lo:hi]))
    return out


def place_hunks(lines, hunks):
    """([(start, hunk)], [hunk]): each hunk placed on its own, as `patch` does, nearest its
    stated line moved by the drift of the hunk before. One that does not occur whole is
    split into its runs of changes, each placed alone. What still does not occur is
    returned for the caller to judge, since only it knows which functions matter."""
    placed, failed, offset = [], [], 0

    def place(h):
        nonlocal offset
        j = locate(lines, h, report=False, offset=offset)
        if j >= 0:
            placed.append((j, h))
            offset = j - (h[0] - 1)
        return j >= 0
    for hunk in hunks:
        if not place(hunk):
            failed += [h for h in split_hunk(hunk) if not place(h)]
    return placed, failed


def estimated_span(placed, hunk):
    """The 1-based lines a hunk that did not occur would cover, moved by the drift of the
    placed hunk nearest it in the patch."""
    near = min(placed, key=lambda p: abs(p[1][0] - hunk[0]), default=None)
    first = hunk[0] + (near[0] - (near[1][0] - 1) if near else 0)
    return first, first + max(0, sum(tag != "+" for tag, _ in hunk[1]) - 1)


DEF_HEADER = re.compile(r"^(?![\s#/*{}]).*?\b([A-Za-z_]\w*)\s*\(")


def quoted_headers(hunk):
    """The functions whose definition headers the hunk's old side quotes."""
    return [m.group(1) for tag, t in hunk[1] if tag != "+"
            for m in [DEF_HEADER.match(t)] if m and not t.rstrip().endswith(";")]


def leading_definition(hunk):
    """The function a hunk opens on, its header preceded by nothing but blank lines,
    comments, a closing brace or the header's own type line; else None."""
    for tag, t in hunk[1]:
        if tag == "+":
            continue
        m = DEF_HEADER.match(t)
        if m and not t.rstrip().endswith(";"):
            return m.group(1)
        if not re.match(r"^\s*(?:$|}\s*;?\s*$|/\*|\*|//)|^[A-Za-z_][\w\s*]*$", t):
            return None
    return None


def hunk_label(hunk):
    """A hunk as a reader finds it in the patch: its old line and first context line."""
    return {"old_line": hunk[0],
            "context": next((t for tag, t in hunk[1] if tag == " "),
                            next((t for tag, t in hunk[1] if tag == "-"), ""))}


def apply_hunks(lines, hunks, placed=None):
    """The file with the hunks applied at the places their context occurs.

    A context line is kept as the FILE has it, not as the patch quotes it. Where the
    patch was written against a neighbouring revision the two differ, and taking the
    patch's copy would quietly rewrite code the patch never meant to touch.
    """
    if placed is None:
        placed = [(locate(lines, h), h) for h in hunks]
    out, pos = [], 0
    for start, hunk in sorted(placed, key=lambda p: p[0]):
        if start < pos:
            sys.exit(f"the hunk at old line {hunk[0]} overlaps the one before it in the file")
        out.extend(lines[pos:start]); pos = start
        for tag, text in hunk[1]:
            if tag in (" ", "-"):
                if tag == " ":
                    out.append(lines[pos] if pos < len(lines) else text)
                pos += 1
            else:
                out.append(text)
    out.extend(lines[pos:])
    return out


NOISE_LINE = re.compile(r"^(?:$|//|/\*|\*(?:\s|$)|.*\*/$|#\s*include\b|#\s*define\s+\w*(?:date|version|revision)\w*\b"
                        r"|.*\b(?:copyright|__FBSDID|\$Id)\b)", re.I)


STD_INCLUDE = re.compile(r"#\s*include\s*<([^>]+)>")


def adds_standard_header(hunk):
    """Whether the hunk adds a standard header's #include, which the program's build of the patched file needs."""
    return any(tag == "+" and m and m.group(1) in STANDARD_HEADERS
               for tag, m in ((tag, STD_INCLUDE.match(text.strip())) for tag, text in hunk[1]))


def noise_hunk(hunk):
    """A hunk that changes no code: comments, blank lines, copyright and version
    stamps, or an added #include of the program's own header, which the module has no use for."""
    changed = [text.strip() for tag, text in hunk[1] if tag in ("+", "-")]
    return (not adds_standard_header(hunk)
            and all(NOISE_LINE.match(t) and not t.endswith((";", "{", "}")) for t in changed))


def code_hunks(hunks):
    return [h for h in hunks if not noise_hunk(h)]


def changed_lines(lines, hunks, placed=None):
    """The file's line numbers a diff touches (removed lines, and the line before an
    insertion); a comment or blank line added or removed touches no code."""
    touched = set()
    for start, hunk in placed if placed is not None else [(locate(lines, h), h) for h in hunks]:
        n = start + 1
        first = n
        for tag, text in hunk[1]:
            code = not (NOISE_LINE.match(text.strip()) and not text.strip().endswith((";", "{", "}")))
            if tag == "-":
                if code:
                    touched.add(n)
                n += 1
            elif tag == " ":
                n += 1
            elif code:
                touched.add(max(n - 1, first))
    return touched


# ---- the function -----------------------------------------------------------
def enclosing_function(lines, lineno):
    """(start, end, header) of the C function definition containing line `lineno` (1-based),
    by the brace at column 0 that closes it and the definition that opens it."""
    i = lineno - 1
    end = i
    while end < len(lines) and not lines[end].startswith("}"):
        end += 1
    if end >= len(lines):
        sys.exit(f"no closing brace after line {lineno}")
    # back to the previous top-level close, or the file start
    j = i
    while j > 0 and not lines[j - 1].startswith("}"):
        j -= 1
    # the definition: the first line from j that reads as a header
    start = next((k for k in range(j, i + 1) if reads_as_header(lines, k, j)), None)
    # a column-0 '}' inside a multi-line #define closes nothing, so read across it
    if not top_level_close(lines, end) or (j and not top_level_close(lines, j - 1)
                                           and (start is None or in_directive(lines, start))):
        e, b = end, j
        while e < len(lines) and not top_level_close(lines, e):
            e += 1
        while b > 0 and not top_level_close(lines, b - 1):
            b -= 1
        if e >= len(lines):
            sys.exit(f"no closing brace after line {lineno}")
        k = body_header(lines, b, e)
        if e > end or (k is not None and k < j):
            start = k if k is not None and k <= i else None
            end, j = e, b
    if start is None:
        sys.exit(f"no function definition found before line {lineno}")
    # A column-0 '}' that closes a nested block (InChI's `} /* while (...) */`) is not the end
    while body_open(lines, start, end) > 0:
        e = end + 1
        while e < len(lines) and not top_level_close(lines, e):
            e += 1
        if e >= len(lines):
            break
        end = e
    # The return type and storage class may sit on the line(s) above the name.
    while start > j:
        s = lines[start - 1].strip()
        if not s or s.startswith(("#", "/", "*", "}", "{")) or s.endswith((";", "{", "}", ")", ",")) \
                or not re.fullmatch(r"[\w\s*]+", s):
            break
        start -= 1
    return start + 1, end + 1, header_text(lines, start).strip()


IDENT = re.compile(r"\b[A-Za-z_]\w*\b")
COMMENTS_AND_STRINGS = re.compile(r'/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\\n])*"', re.S)
COMMENTS_AND_LITERALS = re.compile(COMMENTS_AND_STRINGS.pattern + r"|'(?:\\.|[^'\\\n])*'", re.S)


def identifiers(text):
    """The identifiers of C text, comments and string literals left out."""
    return set(IDENT.findall(COMMENTS_AND_STRINGS.sub(" ", text)))


def definitions(lines):
    """[(name, start, end)] of every function definition in the file, 1-based lines,
    by the same reading enclosing_function gives one of them."""
    out, k, seen = [], 0, set()
    while k < len(lines):
        if reads_as_header(lines, k, max(0, k - 200)):
            try:
                start, end, header = enclosing_function(lines, k + 1)
            except SystemExit:
                k += 1
                continue
            name = definition_name(header)
            if not name:
                k += 1
                continue
            # the header may begin above k, with the type on its own line
            if start <= k + 1 <= end and (start, end) not in seen:
                seen.add((start, end))
                out.append((name, start, end))
                k = end
                continue
        k += 1
    return out


def definition_name(header):
    """The name a definition header defines: the identifier before the parenthesis
    that closes the header, whatever the parameters are (a variadic list, a macro
    around the type). None where there is no such identifier."""
    h = re.sub(r"__attribute__\s*\(\(.*?\)\)", "", COMMENTS_AND_STRINGS.sub(" ", header)).split("{")[0]
    close = h.rfind(")")
    depth = 0
    for i in range(close, -1, -1):
        depth += {")": 1, "(": -1}.get(h[i], 0)
        if depth == 0:
            m = re.search(r"([A-Za-z_]\w*)\s*$", h[:i])
            return m.group(1) if m else None
    return None


# A pruned body keeps these directives: a macro defined or undefined there holds for every line after
# it, the kept functions' included (htslib's #define goto_err inside a pruned function), and the
# conditionals around it decide whether it does.
KEPT_DIRECTIVE = re.compile(r"^\s*#\s*(?:define|undef|if|ifdef|ifndef|elif|elifdef|elifndef|else|endif)\b")
PASTE_DEFINE = re.compile(r"^\s*#\s*define\s+([A-Za-z_]\w*)\(([^()]*)\)(.*)$", re.S)
PASTE_CHAIN = re.compile(r"\w+(?:\s*##\s*\w+)+")
PASTE_HEADERS = (".h", ".def", ".inc")


def paste_macros(texts):
    """{macro: [template]} of the function-like macros of `texts` whose bodies paste tokens: each
    template the pieces of one ## chain, a parameter's index or a literal."""
    out = {}
    for text in texts:
        for d in re.split(r"(?<!\\)\n", text):
            if "##" not in d:
                continue
            m = PASTE_DEFINE.match(d.replace("\\\n", " "))
            if not m:
                continue
            params = [x.strip() for x in m.group(2).split(",")]
            if "..." in params:
                continue
            for chain in PASTE_CHAIN.findall(COMMENTS_AND_STRINGS.sub(" ", m.group(3))):
                pieces = [x.strip() for x in chain.split("##")]
                tpl = [params.index(x) if x in params else x for x in pieces]
                if tpl not in out.setdefault(m.group(1), []):
                    out[m.group(1)].append(tpl)
    return out


def merge_macros(*sets):
    """The union of paste_macros' results, a macro's templates from each."""
    out = {}
    for ms in sets:
        for k, tpls in ms.items():
            have = out.setdefault(k, [])
            have += [t for t in tpls if t not in have]
    return out


def tree_paste_macros(root, lines):
    """paste_macros of the file and of every header of the program's tree: a header the module's
    build generates is stood in empty here (binutils' bfd.h), but its macros come from a file the
    tree carries (bfd-in2.h), and a name formed from a macro defined twice is taken from both."""
    texts = ["\n".join(lines)]
    for base, _dirs, files in os.walk(root or ""):
        for f in files:
            if f.endswith(PASTE_HEADERS):
                try:
                    with open(os.path.join(base, f), errors="replace") as fh:
                        t = fh.read()
                except OSError:
                    continue
                if "##" in t:
                    texts.append(t)
    return paste_macros(texts)


def pasted_names(lines, macros):
    """{line: names} the invocations of `macros` on each line of the file form by token pasting
    (BFD_JUMP_TABLE_GENERIC (alpha_vms) forms alpha_vms_get_section_contents), for the macro's every
    argument an identifier; the line is the invocation's first."""
    if not macros:
        return {}
    text = COMMENTS_AND_STRINGS.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), "\n".join(lines))
    starts = [0] + [i + 1 for i, c in enumerate(text) if c == "\n"]
    out = {}
    for m in re.finditer(r"\b(" + "|".join(map(re.escape, sorted(macros))) + r")\s*\(", text):
        depth, i, args, cur = 1, m.end(), [], ""
        while i < len(text) and depth:
            c = text[i]
            depth += {"(": 1, ")": -1}.get(c, 0)
            if depth == 1 and c == ",":
                args.append(cur); cur = ""
            elif depth:
                cur += c
            i += 1
        args.append(cur)
        args = [a.strip() for a in args]
        line = bisect.bisect_right(starts, m.start())
        for tpl in macros[m.group(1)]:
            if any(isinstance(x, int) and (x >= len(args) or not IDENT.fullmatch(args[x])) for x in tpl):
                continue
            name = "".join(args[x] if isinstance(x, int) else x for x in tpl)
            if IDENT.fullmatch(name):
                out.setdefault(line, set()).add(name)
    return out


def prune_unreachable(lines, fn, macros=None):
    """The file with every function definition the entry `fn` cannot reach blanked,
    line for line, so nothing else moves: the module then needs only what the entry
    and its helpers need. A function named anywhere outside a definition, in a table
    of pointers, is kept, and so is one a macro there names by token pasting (`macros`,
    tree_paste_macros). A pruned body's directives stay (KEPT_DIRECTIVE). Returns
    (lines, names pruned)."""
    defs = definitions(lines)
    by_name = {n: (a, b) for n, a, b in defs}
    if fn not in by_name:
        return lines, []
    pasted = pasted_names(lines, macros)
    inside = set()
    for _, a, b in defs:
        inside.update(range(a, b + 1))
    outside = identifiers("\n".join(l for i, l in enumerate(lines, 1) if i not in inside))
    outside |= {m for i, names in pasted.items() if i not in inside for m in names}
    keep, todo = set(), [fn] + [n for n in by_name if n in outside]
    while todo:
        n = todo.pop()
        if n in keep:
            continue
        keep.add(n)
        a, b = by_name[n]
        body = identifiers("\n".join(lines[a - 1:b])) | {m for i in range(a, b + 1) for m in pasted.get(i, ())}
        todo += [m for m in body if m in by_name and m not in keep]
    out = list(lines)
    pruned = []
    for n, a, b in defs:
        if n not in keep:
            held = False         # a kept directive continued on the next line
            for i in range(a - 1, b):
                kept = held or bool(KEPT_DIRECTIVE.match(lines[i]))
                held = kept and lines[i].rstrip().endswith("\\")
                if not kept:
                    out[i] = ""
            pruned.append(n)
    return out, pruned


def header_text(lines, k):
    """The lines from `k` to the one that closes the parameter list; a first line that
    is only a macro around the type, GLOBAL(void), continues on the line that names
    the function."""
    header = ""
    while k < len(lines):
        header += lines[k] + "\n"
        if ")" in lines[k] and header.count("(") <= header.count(")"):
            if re.fullmatch(r"\s*(?:static\s+)?[A-Z_][A-Z0-9_]*\s*\([^()]*\)\s*", header) \
                    and k + 1 < len(lines) and re.match(r"[A-Za-z_]\w*\s*\(", lines[k + 1]):
                k += 1
                continue
            break
        k += 1
    return header


def reads_as_header(lines, k, j):
    """Whether line `k` reads as a definition header, a line at column 0 with a '(' that is not
    a directive, a comment, a declaration (_Static_assert, a prototype, however many lines)
    or prose inside a block comment opened at or after line `j`."""
    s = lines[k]
    return bool(s) and not s[0].isspace() and "(" in s and not s.startswith(("#", "/", "*", "}", "{", "_Static_assert")) \
        and not in_comment(lines, j, k) and not header_text(lines, k).rstrip().endswith(";")


def body_header(lines, j, end):
    """The header line of the definition whose body the brace at column 0 on line `end` closes,
    reading from line `j`. The body's '{' is the outermost one still open at `end`, and the header
    the first line after the last directive or brace before it that reads as one; None if none."""
    # comments and literals blanked, line breaks kept
    code = COMMENTS_AND_LITERALS.sub(lambda m: re.sub(r"[^\n]", " ", m.group()), "\n".join(lines[j:end])).split("\n")
    depth, brace = 0, None
    for n in range(j, end):
        if in_directive(lines, n):
            continue
        for c in re.findall(r"[{}]", code[n - j]):
            if c == "{" and not depth:
                brace = n
            depth = depth + 1 if c == "{" else max(depth - 1, 0)
    if not depth:
        return None
    k = brace
    while k > j and not in_directive(lines, k - 1) and not re.search(r"[{}]", code[k - 1 - j]):
        k -= 1
    return next((h for h in range(k, brace + 1) if reads_as_header(lines, h, j)), None)


def export_macro(header):
    """The project's macro around the return type, GLOBAL(void) or BGD_DECLARE(int), if any."""
    m = re.match(r"\s*(?:static\s+)?([A-Z_][A-Z0-9_]*)\s*\([^()]*\)\s*[A-Za-z_*]", header)
    return m.group(1) if m else None


def in_comment(lines, j, k):
    """Whether line `k` lies inside a block comment opened at or after line `j`."""
    inside = False
    for l in lines[j:k]:
        for m in re.finditer(r"/\*|\*/", l):
            inside = m.group(0) == "/*"
    return inside


def in_directive(lines, k):
    """Whether line `k` belongs to a preprocessor directive, by starting one or by the lines
    before it continuing one onto it with a backslash."""
    while k > 0 and lines[k - 1].rstrip().endswith("\\"):
        k -= 1
    return lines[k].lstrip().startswith("#")


_IF_OPEN = re.compile(r"\s*#\s*if(?:n?def)?\b")
_IF_ALT = re.compile(r"\s*#\s*(?:else|elif)\b")
_IF_END = re.compile(r"\s*#\s*endif\b")


def body_open(lines, a, b):
    """The braces still open at the end of line `b` (0-based) counted from line `a`: comments and literals
    blanked, directives skipped, and of each #if group only its first branch read."""
    code = COMMENTS_AND_LITERALS.sub(lambda m: re.sub(r"[^\n]", " ", m.group()),
                                     "\n".join(lines[a:b + 1])).split("\n")
    depth, skip = 0, []          # skip: per open #if, whether the line is in a later branch
    for n in range(a, b + 1):
        if in_directive(lines, n):
            ln = lines[n]
            if _IF_OPEN.match(ln):
                skip.append(False)
            elif _IF_ALT.match(ln) and skip:
                skip[-1] = True
            elif _IF_END.match(ln) and skip:
                skip.pop()
            continue
        if any(skip):
            continue
        for c in re.findall(r"[{}]", code[n - a]):
            depth += 1 if c == "{" else -1
    return depth


def top_level_close(lines, k):
    """Whether line `k` is a brace at column 0 that closes a top-level block; one in a
    #define that goes on past it is not."""
    return lines[k].startswith("}") and not (lines[k].rstrip().endswith("\\") and in_directive(lines, k))


def function_by_name(lines, fn):
    """(start, end, header) of the definition of `fn`, by its header line; a prototype
    of it, on one line or several, is not the definition."""
    pat = re.compile(r"^(?![\s#/*{}]).*?\b" + re.escape(fn) + r"\s*\(")
    for i, l in enumerate(lines):
        if pat.match(l) and not header_text(lines, i).rstrip().endswith(";") and not in_comment(lines, 0, i):
            return enclosing_function(lines, i + 1)
    sys.exit(f"no definition of {fn} in the patched file")


def defines_function(lines, fn):
    """Whether `fn` is defined in these lines. `function_by_name` ends the run when it
    is not, which is right where the file is known and wrong where the file is what is
    being chosen."""
    pat = re.compile(r"^(?![\s#/*{}]).*?\b" + re.escape(fn) + r"\s*\(")
    for i, l in enumerate(lines):
        if pat.match(l) and not header_text(lines, i).rstrip().endswith(";") \
                and not in_comment(lines, 0, i):
            return True
    return False


def prototypes(lines, fn):
    """The lines opening a `static` declaration of `fn` that is not a definition: the
    definition's storage class is dropped, and a declaration of its own would give it back."""
    out = []
    for i, line in enumerate(lines):
        if not re.match(r"\s*static\b", line):
            continue
        stmt = ""
        for j in range(i, min(i + 8, len(lines))):
            stmt += lines[j] + "\n"
            if ";" in lines[j] or "{" in lines[j]:
                break
        head = stmt.split("{")[0] if "{" in stmt else stmt
        if ";" in head and re.search(r"\b" + re.escape(fn) + r"\s*\(", head) and "{" not in head:
            out.append(i)
    return out


def parse_signature(header):
    """(ret, name, [(type, name)]) from a definition header, storage class dropped."""
    h = re.sub(r"/\*.*?\*/", " ", header, flags=re.S)
    h = re.sub(r"//[^\n]*", "", h)
    h = re.sub(r"__attribute__\s*\(\(.*?\)\)", "", h)
    h = h.split("{")[0].strip()
    # the parameter list is the parenthesis closing the header; the name precedes it
    close = h.rfind(")")
    depth, opn = 0, -1
    for i in range(close, -1, -1):
        depth += {")": 1, "(": -1}.get(h[i], 0)
        if depth == 0:
            opn = i
            break
    if opn < 0:
        sys.exit(f"the definition {h[:80]!r} has no parameter list the tool reads")
    head, params = h[:opn], h[opn + 1:close]
    if "::" in head or '"C"' in head or "template" in head.split() or "&" in params:
        sys.exit(f"C++ definition {h.splitlines()[0][:80]!r}; the tool takes C, this needs a hand-written target")
    words = [w for w in head.split() if w not in STORAGE]
    if not words:
        sys.exit(f"the definition {h[:80]!r} names no function the tool reads")
    name = re.sub(r"^\**", "", words[-1])
    ret = " ".join(words[:-1]) + ("*" * words[-1].count("*"))
    ret = re.sub(r"\s*\*", " *", ret).strip()
    m = re.fullmatch(r"[A-Z_][A-Z0-9_]*\((.+)\)", ret)      # a project export macro wrapping the type
    if m:
        ret = m.group(1).strip()
    if not ret:
        sys.exit(f"no return type before {name}; the definition is not one the tool reads")
    out = []
    for p in [x.strip() for x in params.split(",")] if params.strip() and params.strip() != "void" else []:
        p = re.sub(r"\s+", " ", p)
        # an array parameter is a pointer, whatever size it is written with
        a = re.fullmatch(r"(.+?)\s*([A-Za-z_]\w*)\s*\[[^\]\[]*\]", p)
        if a:
            p = f"{a.group(1)} *{a.group(2)}"
        if "[" in p or "(" in p:
            sys.exit(f"parameter {p!r}: arrays of arrays and function pointers need a hand-written target")
        m = re.search(r"([A-Za-z_]\w*)\s*$", p)
        if not m:
            sys.exit(f"parameter {p!r}: not one the tool reads")
        pname = m.group(1); ptype = p[:m.start()].strip()
        ptype = re.sub(r"\s*\*", " *", ptype); ptype = re.sub(r"\s+", " ", ptype)
        out.append((ptype, pname))
    return ret, name, out


def access_at(report):
    """Where the access landed, as the sanitizer states it: how far outside the object
    and on which side. None where the report does not say."""
    m = AT_OBJECT.search(report)
    if m:
        return {"bytes": int(m.group(1)), "side": SIDE.get(m.group(2), m.group(2))}
    m = INSIDE_OBJECT.search(report)
    return {"bytes": int(m.group(1)), "side": "inside"} if m else None


def stack_object(objects, offset):
    """The frame object the access at `offset` went past: the one whose extent holds it,
    else the one ending at it (an overflow), else the nearer neighbour (an overflow off the
    one before, an underflow of the one after). The sanitizer's `<==` marks where there is
    no offset."""
    if offset is None:
        return next((o for o in objects if o[4]), None)
    inside = [o for o in objects if o[0] <= offset < o[1]] or [o for o in objects if o[1] == offset]
    if inside:
        return inside[0]
    before = max((o for o in objects if o[1] < offset), key=lambda o: o[1], default=None)
    after = min((o for o in objects if o[0] > offset), key=lambda o: o[0], default=None)
    if before and after:
        return before if offset - before[1] <= after[0] - offset else after
    return before or after


def reported_object(report):
    """The object the sanitizer says the access went past: its kind, size and name.
    A stack or global object's size is the program's, a heap object's is its maker's."""
    f = STACK_FRAME.search(report)
    count = FRAME_OBJECTS.search(report, f.end() if f else 0)
    objects = [(int(b), int(e), n, int(ln) if ln else None, bool(mark)) for b, e, n, ln, mark
               in STACK_OBJECT.findall(report, count.end() if count else 0)]
    if count:
        objects = objects[:int(count.group(1))]
    m = stack_object(objects, int(f.group(1)) if f else None)
    if m:
        return {"kind": "stack", "size": m[1] - m[0], "name": re.sub(r"\.i$", "", m[2]),
                "line": m[3], "frame": f.group(2) if f else None, "at": access_at(report)}
    # the sanitizer can describe both neighbours of the address: the nearer one is the object
    near = sorted(GLOBAL_AT.finditer(report),
                  key=lambda g: (g.group(2) != "inside", int(g.group(1))))
    if near:
        g = near[0]
        return {"kind": "global", "size": int(g.group(5)), "name": g.group(3), "line": None,
                "frame": g.group(4), "at": access_at(g.group(0))}
    m = GLOBAL_OBJECT.search(report)
    if m:
        return {"kind": "global", "size": int(m.group(3)), "name": m.group(1), "line": None,
                "frame": m.group(2), "at": access_at(report)}
    m = HEAP_OBJECT.search(report)
    if m:
        return {"kind": "heap", "size": int(m.group(1)), "name": None, "line": None, "frame": None,
                "at": access_at(report)}
    return None


def crash_facts(report, filename, start, end, fname):
    """The frame in the function, the access, the sanitizer's kind, and the object."""
    frames = [(int(k), fn, os.path.basename(f), int(ln)) for k, fn, f, ln in FRAME.findall(report)]
    inside = [f for f in frames if f[2] == os.path.basename(filename) and start <= f[3] <= end]
    access = ACCESS.search(report)
    kind = KIND.search(report) or SUMMARY_KIND.search(report)
    return {"frame": inside[0] if inside else None, "frames": frames[:4],
            "access": f"{access.group(1)} of size {access.group(2)}" if access else "",
            "kind": kind.group(1) if kind else "", "in_function": bool(inside) and inside[0][1] == fname,
            "object": reported_object(report)}


def pick_sink(params):
    ptrs = [i for i, (t, _) in enumerate(params) if "*" in t]
    if len(ptrs) == 1:
        return ptrs[0], ""
    for i in ptrs:
        if re.search(r"\b(u?int8_t|char)\b", params[i][0]):
            return i, "the first byte pointer; check it is the object the report's read goes past"
    return (ptrs[0], "the first pointer; check it is the object the report's read goes past") if ptrs else (-1, "no pointer parameter")


def sink_argument(env, params):
    """The argument the bound belongs on, as the module's own access reads it.

    pick_sink reads the signature, which on a function with more than one pointer
    argument is a guess. The slice reads the access that went past the object and says
    which parameter it was reached through, and oracle.sink refuses that reading where
    it contradicts the report's own object. What survives is the answer; None means
    there was nothing to go on and the guess stands.
    """
    checker = (env or {}).get("checker") or {}
    base = checker.get("base") or {}
    i = base.get("index")
    if (checker.get("status") != "READY" or base.get("kind") != "param"
            or not isinstance(i, int) or isinstance(i, bool)
            or not (0 <= i < len(params)) or "*" not in params[i][0]):
        return None
    return i


def pick_length(params, sink):
    ints = [i for i, (t, _) in enumerate(params) if INTEGRAL.match(t) and "*" not in t]
    for i in ints:
        if re.search(r"len|size|count|length|^n$|_n$", params[i][1], re.I):
            return i
    after = [i for i in ints if i > sink]
    return after[0] if after else None


def call_expr(fn, ret, params, sink, length, buf, n, tied=None):
    """The call the harness makes, with the sink, the length, a zeroed block behind every other
    pointer, and each `tied` pointer into the sink's object. Blocks are declared inside the call's
    braces and zeroed at each call, so a replay is deterministic.
    """
    decls, call = call_parts(fn, params, sink, length, buf, n, tied)
    body = " ".join(decls + ([f"{call};"] if ret == "void" else [f"vp_obs = {call};"]))
    return f"{{ {body} }}"


def call_parts(fn, params, sink, length, buf, n, tied=None):
    """(declarations, call), kept apart for callers that build their own body. `tied` maps a
    parameter index to its observed offset from the sink, passed as a pointer into the sink's object."""
    tied, decls, args = tied or {}, [], []
    for i, (t, _) in enumerate(params):
        if i == sink:
            args.append(f"({t}){buf}")
        elif i in tied and "*" in t:
            off = tied[i]
            args.append(f"({t})({buf} + {n})" if off is None else
                        f"({t})({buf} + {off})" if off else f"({t}){buf}")
        elif i == length:
            args.append(f"({t}){n}")
        elif "*" in t:
            # long long for the alignment any pointee could ask for, 64 bytes of it
            decls.append(f"long long vp_a{i}[8] = {{0}};")
            args.append(f"({t})vp_a{i}")
        else:
            args.append(f"({t})0")
    return decls, f"{fn}({', '.join(args)})"


# ---- closing the module ------------------------------------------------------
LIBC = {
    "strncpy": "static char *shim_strncpy(char *d, const char *s, size_t n)\n{\n\tsize_t i = 0;\n\tfor (; i < n && s[i]; i++)\n\t\td[i] = s[i];\n\tfor (; i < n; i++)\n\t\td[i] = 0;\n\treturn d;\n}\n",
    "strcpy": "static char *shim_strcpy(char *d, const char *s)\n{\n\tsize_t i = 0;\n\tfor (; s[i]; i++)\n\t\td[i] = s[i];\n\td[i] = 0;\n\treturn d;\n}\n",
    # The copies that return the END of what they wrote, which the caller keeps as a pointer (binutils'
    # oappend: obufp = stpcpy (obufp, s)); as a zero stub they return NULL
    "stpcpy": "static char *shim_stpcpy(char *d, const char *s)\n{\n\tsize_t i = 0;\n\tfor (; s[i]; i++)\n\t\td[i] = s[i];\n\td[i] = 0;\n\treturn d + i;\n}\n",
    "stpncpy": "static char *shim_stpncpy(char *d, const char *s, size_t n)\n{\n\tsize_t i = 0, e;\n\tfor (; i < n && s[i]; i++)\n\t\td[i] = s[i];\n\te = i;\n\tfor (; i < n; i++)\n\t\td[i] = 0;\n\treturn d + e;\n}\n",
    "mempcpy": "static void *shim_mempcpy(void *d, const void *s, size_t n)\n{\n\tfor (size_t i = 0; i < n; i++)\n\t\t((char *)d)[i] = ((const char *)s)[i];\n\treturn (char *)d + n;\n}\n",
    "strcat": "static char *shim_strcat(char *d, const char *s)\n{\n\tsize_t n = 0, i = 0;\n\twhile (d[n])\n\t\tn++;\n\tfor (; s[i]; i++)\n\t\td[n + i] = s[i];\n\td[n + i] = 0;\n\treturn d;\n}\n",
    "strncat": "static char *shim_strncat(char *d, const char *s, size_t m)\n{\n\tsize_t n = 0, i = 0;\n\twhile (d[n])\n\t\tn++;\n\tfor (; i < m && s[i]; i++)\n\t\td[n + i] = s[i];\n\td[n + i] = 0;\n\treturn d;\n}\n",
    # strlcat and strlcpy step as OpenBSD's do (net-snmp's snmplib/strlcat.c)
    "strlcat": "static size_t shim_strlcat(char *d, const char *s, size_t siz)\n{\n\tsize_t dl = 0, n = siz, k = 0, o;\n\twhile (n-- != 0 && d[dl] != 0)\n\t\tdl++;\n\tn = siz - dl;\n\tif (n == 0) {\n\t\twhile (s[k])\n\t\t\tk++;\n\t\treturn dl + k;\n\t}\n\to = dl;\n\tfor (; s[k] != 0; k++)\n\t\tif (n != 1) {\n\t\t\td[o++] = s[k];\n\t\t\tn--;\n\t\t}\n\td[o] = 0;\n\treturn dl + k;\n}\n",
    "strlcpy": "static size_t shim_strlcpy(char *d, const char *s, size_t siz)\n{\n\tsize_t n = siz, i = 0;\n\tif (n != 0)\n\t\twhile (--n != 0) {\n\t\t\tchar c = d[i] = s[i];\n\t\t\ti++;\n\t\t\tif (c == 0)\n\t\t\t\tbreak;\n\t\t}\n\tif (n == 0) {\n\t\tif (siz != 0)\n\t\t\td[i] = 0;\n\t\twhile (s[i++])\n\t\t\t;\n\t}\n\treturn i - 1;\n}\n",
    "strlen": "static size_t shim_strlen(const char *s)\n{\n\tsize_t n = 0;\n\twhile (s[n])\n\t\tn++;\n\treturn n;\n}\n",
    "strnlen": "static size_t shim_strnlen(const char *s, size_t m)\n{\n\tsize_t n = 0;\n\twhile (n < m && s[n])\n\t\tn++;\n\treturn n;\n}\n",
    "memcpy": "static void *shim_memcpy(void *d, const void *s, size_t n)\n{\n\tfor (size_t i = 0; i < n; i++)\n\t\t((char *)d)[i] = ((const char *)s)[i];\n\treturn d;\n}\n",
    "memmove": "static void *shim_memmove(void *d, const void *s, size_t n)\n{\n\tchar *dd = (char *)d; const char *ss = (const char *)s;\n\tif (dd < ss)\n\t\tfor (size_t i = 0; i < n; i++) dd[i] = ss[i];\n\telse\n\t\tfor (size_t i = n; i > 0; i--) dd[i - 1] = ss[i - 1];\n\treturn d;\n}\n",
    "memset": "static void *shim_memset(void *d, int c, size_t n)\n{\n\tfor (size_t i = 0; i < n; i++)\n\t\t((char *)d)[i] = (char)c;\n\treturn d;\n}\n",
    # both arrays are read over all n bytes, as C requires of the caller and ASan checks
    "memcmp": "static int shim_memcmp(const void *a, const void *b, size_t n)\n{\n\tint d = 0;\n\tfor (size_t i = 0; i < n; i++) {\n\t\tint x = ((const unsigned char *)a)[i] - ((const unsigned char *)b)[i];\n\t\tif (!d)\n\t\t\td = x;\n\t}\n\treturn d;\n}\n",
    # bcmp as memcmp: ASan checks it over [p, p+n) on both arguments as well
    "bcmp": "static int shim_bcmp(const void *a, const void *b, size_t n)\n{\n\tint d = 0;\n\tfor (size_t i = 0; i < n; i++) {\n\t\tint x = ((const unsigned char *)a)[i] - ((const unsigned char *)b)[i];\n\t\tif (!d)\n\t\t\td = x;\n\t}\n\treturn d;\n}\n",
    "strcmp": "static int shim_strcmp(const char *a, const char *b)\n{\n\tsize_t i = 0;\n\tfor (; a[i] && a[i] == b[i]; i++)\n\t\t;\n\treturn (unsigned char)a[i] - (unsigned char)b[i];\n}\n",
    "strncmp": "static int shim_strncmp(const char *a, const char *b, size_t n)\n{\n\tsize_t i = 0;\n\tfor (; i < n && a[i] && a[i] == b[i]; i++)\n\t\t;\n\treturn i == n ? 0 : (unsigned char)a[i] - (unsigned char)b[i];\n}\n",
    # case-insensitive compares and the last occurrence of a byte, as the module's own (net-snmp's read_config); the lowering is inlined so each body stands alone, as the table's others do
    "strcasecmp": "static int shim_strcasecmp(const char *a, const char *b)\n{\n\tfor (size_t i = 0;; i++) {\n\t\tint x = ((const unsigned char *)a)[i], y = ((const unsigned char *)b)[i];\n\t\tif (x >= 'A' && x <= 'Z')\n\t\t\tx += 32;\n\t\tif (y >= 'A' && y <= 'Z')\n\t\t\ty += 32;\n\t\tif (x != y || !x)\n\t\t\treturn x - y;\n\t}\n}\n",
    "strncasecmp": "static int shim_strncasecmp(const char *a, const char *b, size_t n)\n{\n\tfor (size_t i = 0; i < n; i++) {\n\t\tint x = ((const unsigned char *)a)[i], y = ((const unsigned char *)b)[i];\n\t\tif (x >= 'A' && x <= 'Z')\n\t\t\tx += 32;\n\t\tif (y >= 'A' && y <= 'Z')\n\t\t\ty += 32;\n\t\tif (x != y || !x)\n\t\t\treturn x - y;\n\t}\n\treturn 0;\n}\n",
    "strrchr": "static char *shim_strrchr(const char *s, int c)\n{\n\tconst char *r = 0;\n\tfor (;; s++) {\n\t\tif (*s == (char)c)\n\t\t\tr = s;\n\t\tif (!*s)\n\t\t\treturn (char *)r;\n\t}\n}\n",
    "strchr": "static char *shim_strchr(const char *s, int c)\n{\n\tfor (;; s++) {\n\t\tif (*s == (char)c)\n\t\t\treturn (char *)s;\n\t\tif (!*s)\n\t\t\treturn 0;\n\t}\n}\n",
    "memchr": "static void *shim_memchr(const void *s, int c, size_t n)\n{\n\tfor (size_t i = 0; i < n; i++)\n\t\tif (((const unsigned char *)s)[i] == (unsigned char)c)\n\t\t\treturn (char *)s + i;\n\treturn 0;\n}\n",
    "strtol": "static int shim_digit(int c, int base)\n{\n\tint d = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'z' ? c - 'a' + 10 : c >= 'A' && c <= 'Z' ? c - 'A' + 10 : 99;\n\treturn d < base ? d : -1;\n}\n\nstatic long shim_strtol(const char *s, char **end, int base)\n{\n\tconst char *p = s, *start;\n\tlong v = 0;\n\tint neg = 0, d;\n\twhile (*p == ' ' || *p == '\\t' || *p == '\\n')\n\t\tp++;\n\tif (*p == '-') { neg = 1; p++; } else if (*p == '+') p++;\n\tif ((base == 0 || base == 16) && p[0] == '0' && (p[1] == 'x' || p[1] == 'X') && shim_digit(p[2], 16) >= 0) {\n\t\tp += 2; base = 16;\n\t} else if (base == 0) {\n\t\tbase = p[0] == '0' ? 8 : 10;\n\t}\n\tstart = p;\n\twhile ((d = shim_digit(*p, base)) >= 0) {\n\t\tv = v * base + d;\n\t\tp++;\n\t}\n\tif (end)\n\t\t*end = (char *)(p == start ? s : p);\n\treturn neg ? -v : v;\n}\n",
    "strtoll": "static long long shim_strtoll(const char *s, char **end, int base)\n{\n\tconst char *p = s, *start;\n\tlong long v = 0;\n\tint neg = 0, d;\n\twhile (*p == ' ' || *p == '\\t' || *p == '\\n')\n\t\tp++;\n\tif (*p == '-') { neg = 1; p++; } else if (*p == '+') p++;\n\tif ((base == 0 || base == 16) && p[0] == '0' && (p[1] == 'x' || p[1] == 'X') && shim_digit(p[2], 16) >= 0) {\n\t\tp += 2; base = 16;\n\t} else if (base == 0) {\n\t\tbase = p[0] == '0' ? 8 : 10;\n\t}\n\tstart = p;\n\twhile ((d = shim_digit(*p, base)) >= 0) {\n\t\tv = v * base + d;\n\t\tp++;\n\t}\n\tif (end)\n\t\t*end = (char *)(p == start ? s : p);\n\treturn neg ? -v : v;\n}\n",
    "strtoul": "static unsigned long shim_strtoul(const char *s, char **end, int base)\n{\n\tconst char *p = s, *start;\n\tunsigned long v = 0;\n\tint neg = 0, d;\n\twhile (*p == ' ' || *p == '\\t' || *p == '\\n')\n\t\tp++;\n\tif (*p == '-') { neg = 1; p++; } else if (*p == '+') p++;\n\tif ((base == 0 || base == 16) && p[0] == '0' && (p[1] == 'x' || p[1] == 'X') && shim_digit(p[2], 16) >= 0) {\n\t\tp += 2; base = 16;\n\t} else if (base == 0) {\n\t\tbase = p[0] == '0' ? 8 : 10;\n\t}\n\tstart = p;\n\twhile ((d = shim_digit(*p, base)) >= 0) {\n\t\tv = v * base + d;\n\t\tp++;\n\t}\n\tif (end)\n\t\t*end = (char *)(p == start ? s : p);\n\treturn neg ? -v : v;\n}\n",
    "strtoull": "static unsigned long long shim_strtoull(const char *s, char **end, int base)\n{\n\tconst char *p = s, *start;\n\tunsigned long long v = 0;\n\tint neg = 0, d;\n\twhile (*p == ' ' || *p == '\\t' || *p == '\\n')\n\t\tp++;\n\tif (*p == '-') { neg = 1; p++; } else if (*p == '+') p++;\n\tif ((base == 0 || base == 16) && p[0] == '0' && (p[1] == 'x' || p[1] == 'X') && shim_digit(p[2], 16) >= 0) {\n\t\tp += 2; base = 16;\n\t} else if (base == 0) {\n\t\tbase = p[0] == '0' ? 8 : 10;\n\t}\n\tstart = p;\n\twhile ((d = shim_digit(*p, base)) >= 0) {\n\t\tv = v * base + d;\n\t\tp++;\n\t}\n\tif (end)\n\t\t*end = (char *)(p == start ? s : p);\n\treturn neg ? -v : v;\n}\n",
    "atoi": "static int shim_atoi(const char *s)\n{\n\tint v = 0, neg = 0;\n\twhile (*s == ' ' || *s == '\\t') s++;\n\tif (*s == '-') { neg = 1; s++; } else if (*s == '+') s++;\n\twhile (*s >= '0' && *s <= '9')\n\t\tv = v * 10 + (*s++ - '0');\n\treturn neg ? -v : v;\n}\n",
    "toupper": "static int shim_toupper(int c) { return c >= 'a' && c <= 'z' ? c - 32 : c; }\n",
    "tolower": "static int shim_tolower(int c) { return c >= 'A' && c <= 'Z' ? c + 32 : c; }\n",
    "isspace": "static int shim_isspace(int c) { return c == ' ' || (c >= '\\t' && c <= '\\r'); }\n",
    "isdigit": "static int shim_isdigit(int c) { return c >= '0' && c <= '9'; }\n",
    "isalpha": "static int shim_isalpha(int c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }\n",
    "isxdigit": "static int shim_isxdigit(int c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'); }\n",
}
UNDECLARED = re.compile(r"(?:call to undeclared function|implicit declaration of function|implicitly declaring library function|"
                        r"use of undeclared identifier) '([A-Za-z_]\w*)'")
UNKNOWN_TYPE = re.compile(r"unknown type name '([A-Za-z_]\w*)'")
STATIC_AFTER = re.compile(r"static declaration of '([A-Za-z_]\w*)' follows non-static declaration")
# The standard headers come first, so the redirection below renames the calls the
# module makes and not the declarations; a routine the table stands in for is then
# run as part of the module, checked and observed as the module is.
STD_HEADERS = ("stddef.h", "stdint.h", "stdbool.h", "stdarg.h", "limits.h", "float.h", "inttypes.h", "sys/types.h",
               "string.h", "stdlib.h", "ctype.h", "stdio.h", "errno.h", "pthread.h", "time.h", "unistd.h")
# The program's own bool, in the module's preprocessed text (clang -E -dD): a typedef of it, or a macro other
# than <stdbool.h>'s own, which agrees with shim.h's.
PROGRAM_BOOL = re.compile(r"^\s*#\s*define\s+bool\b(?!\s+_Bool\s*$)|\btypedef\b[^;{}]*(?:\{[^{}]*\}[^;{}]*)?\bbool\s*;", re.M)


def shim_head(own_bool=False):
    """shim.h's opening: the guard and the standard headers. <stdbool.h> makes bool a macro, which no
    stand-in uses; it stays for a module whose bool comes from a header stood in here (binutils' generated
    bfd.h), and is left out where the program defines bool itself (`own_bool`: sleuthkit's crc.h,
    typedef unsigned bool), which the macro would break."""
    return ("/* What the module needs from libc, defined here so the engine runs it as part\n"
            "   of the module; the names are redirected after the real headers, so the calls\n"
            "   are renamed and the declarations are not. */\n"
            # guarded: the agent's closure.h, which this file includes, may include it back
            "#ifndef VP_SHIM_H\n#define VP_SHIM_H\n"
            + "".join(f"#include <{h}>\n" for h in STD_HEADERS if h != "stdbool.h" or not own_bool))


def program_defines_bool(tdir, cflags):
    """Whether the program defines bool itself, read off the module preprocessed with shim.h's <stdbool.h>
    left out (clang -E -dD); <stdbool.h> included by the program itself defines it as shim.h's would."""
    shim = os.path.join(tdir, "shim.h")
    had = read_text(shim) if os.path.exists(shim) else None
    write_text(shim, shim_head(own_bool=True) + SHIM_TAIL)
    try:
        r = subprocess.run(["clang-14", "-E", "-dD", "-w", *cflags, module_path(tdir)], capture_output=True,
                           text=True, errors="replace")
    finally:
        if had is not None:
            write_text(shim, had)
    return bool(PROGRAM_BOOL.search(r.stdout))
SHIM_TAIL = "#endif /* VP_SHIM_H */\n"


def _used_as_type(src, name):
    """Whether `name` appears before a declarator somewhere in the source: `NAME *p`,
    `NAME x;`, `const NAME *`, a cast `(NAME *)`."""
    return bool(re.search(r"\b" + re.escape(name) + r"\s*(?:\*+\s*(?:const\s+)?[A-Za-z_(]|[A-Za-z_]\w*\s*[;=,)\[]|\*\s*\))", src))


EMPTY_CLOSURE = "/* closure.h: what the module needs from the program, the agent's to supply */\n"


GUARD_MACRO = re.compile(r"^#(?:ifdef\s+([A-Za-z_]\w*)"
                         r"|if\s+defined\s*\(?\s*([A-Za-z_]\w*)\s*\)?"
                         r"|if\s+([A-Za-z_]\w*))\s*$")


def enabling_defines(src, fn):
    """The macros this build must set for `fn` to be compiled at all.

    The crash report is evidence that the project's own build compiled the function, so
    a conditional its definition sits inside was on there and has to be on here. Without
    that the module compiles to nothing and every reading after it is of a function that
    is not there. Only the plain forms are turned on, each behind its own `#ifndef`, so
    a macro the program sets itself keeps the program's value; `#ifndef` and `#else`
    arms are already live and need nothing.
    """
    out = []
    for cond in engine.open_conditionals(src, fn):
        m = GUARD_MACRO.match(cond.strip())
        name = m and (m.group(1) or m.group(2) or m.group(3))
        if name and name not in out:
            out.append(name)
    return out


def close_module(tdir, defines=(), cflags=()):
    """shim.h: every libc routine of the table as a static definition the module runs as
    its own, redirected by macro behind the real headers; anything else the module
    needs is named as missing, the closure's to supply. `defines` are lines the module
    is known to need, an export macro around its type; `cflags` the include flags of
    the module kept in place.

    Discovery runs with no error limit and with every unknown type stood in by a
    typedef, so a declaration that failed does not report its own variable as a
    need, and the names found are the module's whole need, not the first page."""
    shim = os.path.join(tdir, "shim.h")
    src = read_text(module_path(tdir), errors="replace")
    provided, types, error = sorted(LIBC), [], None
    own = []          # libc routines the program carries its own copy of
    own_bool = program_defines_bool(tdir, list(cflags) or [f"-I{tdir}"])

    def head_text():
        return (shim_head(own_bool) + "".join(d + "\n" for d in defines)
                + "".join(f"#undef {n}\n#define {n} shim_{n}\n" for n in provided) + "\n"
                + "".join(LIBC[n] + "\n" for n in provided)
                # A program's own static fallback for a libc routine (jplist.c's strndup) is
                # renamed so it does not conflict with the header's declaration.
                + "".join(f"#undef {n}\n#define {n} vp__own_{n}\n" for n in own))

    head = head_text()
    if not os.path.exists(os.path.join(tdir, "closure.h")):
        write_text(os.path.join(tdir, "closure.h"), EMPTY_CLOSURE)
    cflags = list(cflags) or [f"-I{tdir}"]
    for _ in range(12):
        head = head_text()
        with open(shim, "w") as fh:
            fh.write(head + "".join(f"typedef int {t};\n" for t in types) + SHIM_TAIL)
        r = subprocess.run(["clang-14", "-fsyntax-only", "-ferror-limit=0", "-Wno-everything", "-Wimplicit-function-declaration",
                            *cflags, module_path(tdir)], capture_output=True, text=True)
        names = list(dict.fromkeys(UNDECLARED.findall(r.stderr)))
        # an undeclared identifier written where a type goes (before a declarator) is a type
        new_types = [t for t in dict.fromkeys(UNKNOWN_TYPE.findall(r.stderr) + [n for n in names if _used_as_type(src, n)])
                     if t not in types]
        new_own = [n for n in dict.fromkeys(STATIC_AFTER.findall(r.stderr))
                   if n not in own and n not in LIBC]
        if not new_types and not new_own:
            break
        types += new_types
        own += new_own
    # what the last round still could not resolve is the program's to supply
    missing = list(dict.fromkeys([n for n in names if n not in types] + types))
    # What the module still needs, split by how it is used, so a provisional closure can
    # be written for reading the module before the agent has written the real one.
    kinds = {n: ("type" if n in types else "name") for n in missing}
    # the closed module: the stand-ins, then the closure the agent writes for what the
    # program must supply (empty to begin with; the names are the target's to tell)
    with open(shim, "w") as fh:
        fh.write(head + '#include "closure.h"\n' + SHIM_TAIL)
    if not os.path.exists(os.path.join(tdir, "closure.h")):
        write_text(os.path.join(tdir, "closure.h"), EMPTY_CLOSURE)
    other = [l for l in r.stderr.splitlines() if ": error: " in l and not UNDECLARED.search(l) and not UNKNOWN_TYPE.search(l)]
    if other:
        error = other[0][:200]
    return provided, missing, error, kinds


# ---- the function's type, as the engine's units name it -----------------------
# The typedefs of the tree's headers do not reach the units the engine writes around
# the module (the probe's stand-in, the replay's forwarder, the composed callee),
# which see shim.h alone. The compiler unfolds them: what remains is builtin types,
# tags, which shim.h then forward-declares, and the typedef names of unnamed aggregates.
C_TYPE_WORDS = frozenset("void char short int long float double signed unsigned _Bool _Complex __int128 "
                         "const volatile restrict __restrict _Atomic struct union enum".split())
AKA = r"typeof \({fn}\) \*' \(aka '(.*)'\) with an expression"


def _diagnostics(tdir, cflags, body, warn=""):
    """clang's diagnostics for `body` compiled after the module. `warn` names a warning
    to keep, for a question whose answer clang gives as a warning rather than an error."""
    src = os.path.join(tdir, "vp_probe.c")
    write_text(src, '#include "vul.c"\n' + body)
    # -w cannot be undone by a later -W; -Wno-everything can, and clang honours the order
    quiet = ["-w"] if not warn else ["-Wno-everything", f"-W{warn}"]
    try:
        return subprocess.run(["clang-14", "-fsyntax-only", *quiet, "-ferror-limit=0", *cflags, src],
                              capture_output=True, text=True).stderr
    finally:
        os.remove(src)


def _scalar(tdir, cflags, t):
    """Whether `t`, a type of the module, converts from an integer: an enum does, an aggregate does not."""
    return not re.search(r"vp_probe\.c:2:\d+: error", _diagnostics(tdir, cflags, f"void vp__k(void) {{ (void)({t})0; }}\n"))


def _split_types(s):
    """A function type's parameter list, split at its own commas."""
    out, depth, cur = [], 0, ""
    for ch in s:
        depth += (ch in "([") - (ch in ")]")
        if ch == "," and depth == 0:
            out.append(cur.strip()); cur = ""
        else:
            cur += ch
    return out + ([cur.strip()] if cur.strip() else [])


def canonical_signature(tdir, cflags, fn, params, filename, first, last):
    """The function's type with every typedef unfolded, read from the compiler:
    {ret, params, tags, verbatim}, the types the engine's units name with shim.h
    alone, the tag declarations shim.h carries for them, and whether the type is the
    module's own. An enum becomes its integer and an unnamed aggregate reached through
    a pointer a private tag, and then the module could not see the declaration. None
    when a type of the header (lines `first` to `last` of `filename`) is not the
    tree's to resolve: the closure supplies it, and the units see the closure."""
    err = _diagnostics(tdir, cflags, f"void vp__sig(void) {{ __typeof__({fn}) *vp__x = 1.0; }}\n")
    m = re.search(AKA.format(fn=re.escape(fn)), err)
    unknown = [int(l) for l in re.findall(re.escape(filename) + r":(\d+):\d+: error: unknown type name", err)]
    if not m or any(first <= l <= last for l in unknown):
        return None
    t = m.group(1)
    k = t.find("(*)(")
    ret = t[:k].strip() if k >= 0 else ""
    if k < 0 or "(" in ret or not t.endswith(")"):
        sys.exit(f"{fn} returns a function pointer; the tool needs a hand-written target")
    types = _split_types(t[k + 4:-1])
    types = [] if types == ["void"] else types
    if len(types) != len(params):
        return None
    tags, state = [], {"verbatim": True}

    def named(t):
        # a va_list parameter is the builtin, which every unit has and no tag names
        t = re.sub(r"struct __va_list_tag \(\*\)\[1\]", "__builtin_va_list *", t)
        t = re.sub(r"struct __va_list_tag \*", "__builtin_va_list", t)
        for tag in re.findall(r"\benum\s+([A-Za-z_]\w*)", t):     # an enum cannot be declared and not defined
            t = re.sub(rf"\benum\s+{tag}\b", "int", t); state["verbatim"] = False
        known = set()
        for kind, tag in re.findall(r"\b(struct|union)\s+([A-Za-z_]\w*)", t):
            known.add(tag)
            if f"{kind} {tag};" not in tags:
                tags.append(f"{kind} {tag};")
        for w in dict.fromkeys(re.findall(r"\b[A-Za-z_]\w*\b", t)):
            if w in C_TYPE_WORDS or w in known or w == "__builtin_va_list":
                continue
            # a typedef the compiler could not unfold names an unnamed aggregate
            if re.sub(r"\b(const|volatile|restrict|__restrict)\b", "", t).replace(w, "").strip() == "":
                if not _scalar(tdir, cflags, w):
                    sys.exit(f"{fn} passes {w}, a typedef of an unnamed aggregate, by value; "
                             f"its layout is not nameable outside the module")
                t = re.sub(rf"\b{w}\b", "int", t)
            else:
                t = re.sub(rf"\b{w}\b", f"struct vp__{w}", t)
                if f"struct vp__{w};" not in tags:
                    tags.append(f"struct vp__{w};")
            state["verbatim"] = False
        return t

    ret = named(ret)
    out = [(named(t), n) for t, (_, n) in zip(types, params)]
    return {"ret": ret, "params": out, "tags": tags, "verbatim": state["verbatim"]}


TYPE_AKA = r"initializing 'double \*' with an expression of type '[^']*' \(aka '([^']*)'\)"


def canonical_type(tdir, cflags, t):
    """One type with its typedefs unfolded, asked of the compiler. Used where the whole
    signature could not be read: a parameter written `xmlTextReaderPtr` is a pointer, and
    the tool cannot tell that from the name."""
    if "*" in t:
        return t
    err = _diagnostics(tdir, cflags, f"static {t} vp__v;\nvoid vp__t(void) {{ double *vp__x = &vp__v; }}\n",
                       warn="incompatible-pointer-types")
    m = re.search(TYPE_AKA, err)
    if not m:
        return t
    # the probe takes the address, so the answer is one indirection deeper than the type
    aka = m.group(1).strip()
    return aka[:-1].strip() if aka.endswith("*") else t


def declare_types(tdir, tags, prototype, cflags):
    """The tags the function's type reaches, and the function itself when the type is
    the module's own, declared in shim.h before the closure. The module is compiled
    once more with them; a declaration it cannot take is left out, the function
    first. Returns what was declared, 'all', 'tags' or 'none'."""
    shim = os.path.join(tdir, "shim.h")
    base = read_text(shim)
    assert '#include "closure.h"\n' in base
    for what, lines in (("all", list(tags) + ([prototype] if prototype else [])), ("tags", list(tags)), ("none", [])):
        text = "".join(t + "\n" for t in lines)
        write_text(shim, base.replace('#include "closure.h"\n', "/* the function's type as the engine's units name it */\n"
                                      + text + '#include "closure.h"\n', 1) if text else base)
        r = subprocess.run(["clang-14", "-fsyntax-only", "-w", "-ferror-limit=0", *cflags, module_path(tdir)],
                           capture_output=True, text=True)
        if not re.search(r"error: (conflicting types|redefinition|typedef redefinition|static declaration)", r.stderr):
            return what
    return "none"


# ---- the crashing input ------------------------------------------------------
DRIVER = r"""#define _GNU_SOURCE
#ifndef VP_MAX_INPUT
#define VP_MAX_INPUT 8192
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include <stdint.h>
#include <stddef.h>
{decl}
{vp_io}
/* One child per input: the sanitizer ends the child at its first bad access, so
   every input has at most one report and a runaway read cannot go on. */
static int faulted(pid_t pid)
{{
    int st = 0;
    if (pid < 0 || waitpid(pid, &st, 0) < 0) return -1;
    return !(WIFEXITED(st) && WEXITSTATUS(st) == 0);
}}
int main(int argc, char **argv)
{{
    int N = atoi(argv[1]);
    /* The flags go out on a descriptor of their own, so nothing the function prints reads as one. */
    if (!vp_io_open()) return 99;
    /* One hex line per input: two characters a byte, a newline, a terminator. Sized for
       the longest input the engine derives rather than for a fixed guess, since a line
       that does not fit is silently split and the halves read as two wrong inputs. */
    static char line[2 * VP_MAX_INPUT + 4]; long k = 0;
    /* the canary: a read one past a fresh object. A run whose sanitizer does not
       see it can say nothing about any input, and ends with status 3. */
    fprintf(stderr, "== canary\n");
    pid_t cp = fork();
    if (cp == 0) {{ char *c = malloc(N); if (!c) _exit(2); volatile char x = c[N]; (void)x; _exit(0); }}
    if (faulted(cp) != 1) return 3;
    while (vp_io_gets(line, sizeof line)) {{
        fprintf(stderr, "== %ld\n", k++);
        pid_t pid = fork();
        if (pid == 0) {{
            char *buf = malloc(N);                   /* a redzone on either side */
            if (!buf) _exit(2);
            for (int i = 0; i < N; i++) {{ unsigned v = 0; sscanf(line + 2 * i, "%2x", &v); buf[i] = (char)v; }}
            volatile long long vp_obs = 0; (void)vp_obs;
            {call}
            _exit(0);
        }}
        int f = faulted(pid);
        vp_io_s(f < 0 ? "?\n" : f ? "1\n" : "0\n");
        vp_io_flush();
    }}
    return 0;
}}
"""
# Reports carry raw addresses; symbolising each one in the child would fork the
# symboliser once per report. They are resolved afterwards, all at once.
ASAN_OPTIONS = "detect_leaks=0:abort_on_error=0:symbolize=0"
RAW_FRAME = re.compile(r"#(\d+)\s+0x[0-9a-f]+\s+\(\S+\+(0x[0-9a-f]+)\)")


def _symbolize(exe, offsets):
    """Offset in the executable -> (function, file base name, line), by llvm-symbolizer."""
    tool = shutil.which("llvm-symbolizer-14") or shutil.which("llvm-symbolizer")
    if not tool or not offsets:
        return {}
    r = subprocess.run([tool, f"--obj={exe}", "--output-style=LLVM"], input="\n".join(offsets) + "\n",
                       capture_output=True, text=True)
    out, blocks = {}, r.stdout.strip("\n").split("\n\n")
    for off, block in zip(offsets, blocks):
        lines = block.split("\n")
        if len(lines) >= 2:
            m = re.match(r"(.+?):(\d+)(?::\d+)?$", lines[1])
            if m:
                out[off] = (lines[0], os.path.basename(m.group(1)), int(m.group(2)))
    return out


def _fault_lines(stderr, exe, fn, filename):
    """Per candidate, the line of the first sanitizer frame inside the function in
    its report, -1 for a report with none; keyed by the candidate's index."""
    segs = []
    for seg in ("\n" + stderr).split("\n== ")[1:]:
        k, _, rest = seg.partition("\n")
        if k.isdigit() and "ERROR: " in rest:
            segs.append((int(k), [off for _, off in RAW_FRAME.findall(rest)]))
    where = _symbolize(exe, sorted({off for _, offs in segs for off in offs}))
    out = {}
    for k, offs in segs:
        frames = [where[o] for o in offs if o in where]
        inside = [ln for f, base, ln in frames if f == fn and base == os.path.basename(filename)]
        out[k] = inside[0] if inside else -1
    return out


def is_string(params, sink, length):
    """A `char *` with no length beside it is a C string."""
    t = " ".join(params[sink][0].replace("const", " ").split())
    return t == "char *" and length is None


LITERAL = re.compile(r'"((?:[^"\\\n]|\\.){1,24})"')


def literal_seeds(text, n, cap=400):
    """Inputs built from the literals the module compares its input against, each at the offsets
    it fits, the rest filled with a digit."""
    if not text:
        return []
    out = []
    # Only offsets near either end: a header sits at the start of a buffer, a terminator at its end.
    for lit in sorted({m.group(1) for m in LITERAL.finditer(text)}):
        if len(out) >= cap:
            break
        try:
            b = lit.encode().decode("unicode_escape").encode("latin-1")
        except (UnicodeDecodeError, UnicodeEncodeError):
            continue
        if not b or len(b) > n:
            continue
        room = n - len(b)
        offsets = sorted({*range(min(room, 8) + 1), *range(max(0, room - 8), room + 1)})
        for off in offsets:
            tail = n - len(b) - off
            # Several fillers, since the digit beside a literal can decide the bug
            # (`-f\r\n` reaches it, `-0\r\n` does not); a sign in front covers parsers that accept one.
            for fill in (b"0", b"1", b"9", b"f"):
                out.append(fill * off + b + fill * tail)
                if off:
                    out.append(b"-" + fill * (off - 1) + b + fill * tail)
    seen, uniq = set(), []
    for c in out:
        if len(c) == n and c not in seen:
            seen.add(c); uniq.append(c)
            if len(uniq) >= cap:
                break
    return uniq


def candidates(n, string=False, text="", seed=b"", witnesses=()):
    """The inputs of length n tried for the crash, in order: the one the project's own
    PoC was observed to use, a few shapes, the module's own literals, the symbolic run's
    witnesses, then every input at n = 2 and a fixed sample above; a C string's terminated
    inputs first.

    The seed is not a guess. It is what the function was actually given on the run that
    crashed, read out of the project's build by the capture (capture.py), so where there is one
    the search's first try is the answer."""
    rng = random.Random(1)
    # the ascending shape wraps: a byte holds 0 to 255, and a derived domain runs to
    # thousands, where range(1, n + 1) is not a sequence of bytes at all
    cands = [bytes([0x61]) * n, bytes([0xff]) * n, bytes([0x01]) * n, bytes([0x30]) * n,
             bytes((i % 256) for i in range(1, n + 1)), bytes(n)]
    cands += literal_seeds(text, n)
    cands += [w for w in witnesses if len(w) == n]
    if n == 2:
        cands += [bytes([a, b]) for a in range(256) for b in range(256)]
    else:
        cands += [bytes(rng.randrange(1, 256) for _ in range(n)) for _ in range(50000)]
        cands += [bytes(rng.randrange(1, 256) for _ in range(n - 1)) + b"\0" for _ in range(2000)]
    if string:
        cands.sort(key=lambda c: 0 not in c)
    if seed and len(seed) == n:
        cands = [seed] + [c for c in cands if c != seed]
    return cands


def derived_domain_n(env):
    """The input length the oracle read off the report, where it read one it trusts."""
    if (env or {}).get("status") != "READY":
        return None
    n = ((env.get("domain") or {}).get("n"))
    return n if isinstance(n, int) and n > 0 else None


def _witness_file(tdir):
    """The witness for this target, the kept copy first."""
    outside = os.path.join(os.path.dirname(tdir), "witnesses",
                           os.path.basename(tdir) + ".json")
    return next((q for q in (outside, os.path.join(tdir, "witness.json"))
                 if os.path.exists(q)), None)


def witness_extents(tdir):
    """Each argument's object as the probe measured it either side of the pointer. The oracle
    ends the bound on it where the report gives no size."""
    path = _witness_file(tdir)
    if not path:
        return {}
    try:
        with open(path) as fh:
            args = (json.load(fh).get("args") or {})
    except (ValueError, OSError):
        return {}
    out = {}
    for name, v in args.items():
        if v.get("kind") == "ptr" and v.get("measured", True) and not v.get("capped"):
            # the whole object, not just what lies ahead of the pointer
            out[name] = (v.get("before") or 0) + (v.get("extent") or 0)
    return out


def witness_seed(tdir, params, sink, string):
    """The argument the project's PoC gave the function (the capture's witness.json), `witnesses/` copy first.
    A C string ends at its terminator. Returns (bytes, the object's size ahead of the pointer)."""
    path = _witness_file(tdir)
    if not path:
        return b"", None
    try:
        with open(path) as fh:
            arg = ((json.load(fh).get("args") or {}).get(params[sink][1]) or {})
        if arg.get("kind") != "ptr":
            return b"", None
        raw = bytes.fromhex(arg["bytes"])
    except (ValueError, OSError, KeyError, IndexError):
        return b"", None
    if string:
        end = raw.find(b"\0")
        raw = raw[:end + 1] if end >= 0 else raw
    return raw, arg.get("extent")


def witness_tied(tdir, params, sink):
    """Which pointer arguments the witness saw pointing into the sink's own object.

    `{index: offset}`, where an offset of None means "one past the last byte of the
    input" and is written `buf + N` rather than a literal, since that is the relation
    the program holds whatever the length is, not a number that happened to be two on
    the run observed."""
    path = _witness_file(tdir)
    if not path:
        return {}
    try:
        with open(path) as fh:
            w = json.load(fh)
    except (ValueError, OSError):
        return {}
    at = {name: i for i, (_, name) in enumerate(params)}
    extent = ((w.get("args") or {}).get(params[sink][1]) or {}).get("extent")
    out = {}
    for r in w.get("relations") or []:
        if r.get("to") != params[sink][1] or r.get("of") not in at:
            continue
        i, d = at[r["of"]], r.get("delta")
        if i == sink or not isinstance(d, int) or d < 0:
            continue
        out[i] = None if d == extent else d
    return out


# Every input is tried at n = 2 and a fixed sample above it, so one more length is one
# more sample, not another exhaustive sweep. A derived length past this is left out: the
# sample stops being a sample of anything useful and the driver has to hold the input.
POC_LENGTH_CAP = int(os.environ.get("VP_POC_LENGTH_CAP") or 4096)


def poc_lengths(derived, base=(2, 3, 4), observed=None):
    """The lengths the search tries: the observed one, the short ladder, then the
    derived one.

    Ordered short first so a bug that needs two bytes is still reported at two bytes;
    a derived length already in the ladder is not tried twice. An observed length comes
    before all of them, being the length of an input the function is known to have
    crashed on rather than one the search hopes will work."""
    out = list(base)
    if derived and derived not in out and derived <= POC_LENGTH_CAP:
        out.append(derived)
    if observed and observed <= POC_LENGTH_CAP:
        out = [observed] + [n for n in out if n != observed]
    return tuple(out)


def find_poc(tdir, ret, fn, params, sink, length, module, filename, at_line=None, lengths=(2, 3, 4), string=False,
             cflags=(), extra=(), tags=(), seed=b"", tied=None):
    """The first input of each length that faults where the report says it does.

    The module is run under AddressSanitizer with the file's own line numbers, so a
    fault is a read off either side of the object and its line is the report's
    line or it is not. With no line to match (the report's frame is not in the
    function), the first fault of any kind is taken. For a C string (`string`) the
    terminated inputs are tried first, since an unterminated one is not an input
    the function is given. Returns the inputs found and, where none matched, the
    first fault seen and its line."""
    work = tempfile.mkdtemp(prefix="vp_poc_")
    decl = "".join(t + "\n" for t in tags) + f"{ret} {fn}({', '.join(t for t, _ in params)});"
    call = call_expr(fn, ret, params, sink, length, "buf", "N", tied)
    src, mod = os.path.join(work, "find_poc.c"), os.path.join(work, "module.c")
    import replaygen
    write_text(src, DRIVER.format(decl=decl, call=call, vp_io=replaygen.DRIVER_IO))
    write_text(mod, module)
    exe = os.path.join(work, "find_poc")
    longest = max(list(lengths) + [0])
    r, _ = stubs_mod.link_native(["clang-14", "-O0", "-g", "-w", "-fsanitize=address",
                                  f"-DVP_MAX_INPUT={max(64, longest)}",
                                  *(list(cflags) or [f"-I{tdir}"]), src, mod,
                                  "-o", exe], list(extra), os.path.join(work, "stubs_native"),
                                 lambda c: subprocess.run(c, capture_output=True, text=True))
    if r.returncode:
        print("  poc driver did not build:\n" + r.stderr[-800:])
        return {}, {}
    env = dict(os.environ, ASAN_OPTIONS=ASAN_OPTIONS)
    # ASan start-up can fail silently under ASLR, so run without ASLR where allowed and rerun a
    # chunk that died before any output or missed its canary.
    setarch = shutil.which("setarch")
    cmd = [setarch, os.uname().machine, "-R"] if setarch else []
    if cmd and subprocess.run(cmd + ["true"], capture_output=True).returncode:
        cmd = []
    cmd.append(exe)

    def run_chunk(n, feed):
        for _ in range(16):
            r = native_limit.run(cmd + [str(n)], input=feed, capture_output=True, text=True,
                                 errors="replace", env=env)
            if r.vp_limit or r.returncode == 0 or (r.returncode != 3 and r.stdout.strip()):
                return r                                      # a run the bound stopped is not retried
        return r
    found, elsewhere = {}, {}
    for n in lengths:
        cands = candidates(n, string, text=module, seed=seed)
        for start in range(0, len(cands), 2048):           # a report per fault, so in chunks
            chunk = cands[start:start + 2048]
            feed = "".join(c.hex() + "\n" for c in chunk)
            r = run_chunk(n, feed)
            if r.returncode != 0 and not r.stdout.strip():
                print("  poc search: " + (f"{r.vp_limit_text}; no input taken" if r.vp_limit else
                      f"the sanitizer could not be trusted in sixteen runs (status {r.returncode}); no input taken"))
                shutil.rmtree(work, ignore_errors=True)
                return {}, {}
            lines = _fault_lines(r.stderr, exe, fn, filename)
            for i, (c, faulted) in enumerate(zip(chunk, r.stdout.split("\n"))):
                ln = lines.get(i)
                if ln is None and faulted != "1":
                    continue
                if at_line is None or ln == at_line:
                    found[n] = c.hex()
                    break
                elsewhere.setdefault(n, (c.hex(), ln))
            if n in found:
                break
    shutil.rmtree(work, ignore_errors=True)
    return found, elsewhere


# ---- the reference harness ---------------------------------------------------
HARNESS = '''#include "vp_harness.h"

{decl}

#ifndef VP_N
#define VP_N {n}                  /* the declared input length: the domain is all VP_N-byte inputs */
#endif
#ifndef VP_S
#define VP_S VP_N                 /* the object's size: VP_N unless the engine derived a larger one */
#endif
#define VP_SLACK 8

#ifdef VP_SINK_OBJECT
static char       *h_buf;           /* the engine's object: VP_S bytes, then live redzone */
#else
static char        h_buf[VP_N + VP_SLACK];
#endif

void vp_harness_setup(void)
{{
#ifdef VP_SINK_OBJECT
	h_buf = vp_sink_object();
#else
	klee_make_symbolic(h_buf, sizeof h_buf, "nptr");
#ifdef VP_ZERO_SLACK
	for (unsigned i = VP_N; i < sizeof h_buf; i++)
		klee_assume(h_buf[i] == 0);
#endif
	vp_untrack_all();
#endif
	/* the object's size, which is the report's; VP_S is VP_N unless the engine
	   derived an object larger than the bytes the crash needs */
	vp_bound_set(h_buf, h_buf + VP_S);      /* E = {sinkname} + {lenname} */
}}

int vp_harness_call(void)
{{
	{call}
}}
'''


def provisional_closure(kinds):
    """A closure that lets the module be READ before the agent has written the real one:
    each name the module still needs, declared as the compiler needs to see it.

    This is for the engine's own reading only, never for a run. A provisional stand-in
    is enough to recover where the reported access is and what drives it, because that
    is a property of the function's own instructions, not of what its callees do.
    """
    if not kinds:
        return ""
    # Only the types. An undeclared function is a warning the reading already suppresses,
    # and declaring one would conflict with the program's own declaration where the
    # header is present but something else in it failed.
    out = [f"typedef int {n};" for n, kind in sorted(kinds.items()) if kind == "type"]
    if not out:
        return ""
    return ("/* provisional: the engine's own reading of the module, discarded after */\n"
            + "\n".join(out) + "\n")


def derive_environment(tdir, cflags, function, report, param_names, kinds=None, param_types=()):
    """The checker and the domain for a module that compiles, or why not.

    Called twice in a target's life: when it is built, and again during synthesis once
    the agent's closure has closed the module. Most modules need a closure before they
    compile at all, so the first call usually only records that it is waiting.
    """
    work = tempfile.mkdtemp(prefix="vp_env_")
    closure = os.path.join(tdir, "closure.h")
    saved = read_text(closure) if os.path.exists(closure) else None
    try:
        if kinds and saved is not None:
            write_text(closure, saved + provisional_closure(kinds))
        ll = os.path.join(work, "vul.ll")
        r = subprocess.run(["clang-14", "-S", "-emit-llvm", "-g", "-Wno-everything", *cflags,
                            module_path(tdir), "-o", ll], capture_output=True, text=True)
        if r.returncode:
            first = next((l for l in r.stderr.splitlines() if ": error: " in l), "")
            return {"status": "UNKNOWN", "pending": False,
                    "reason": "the module does not compile: " + first.split(": error: ")[-1][:110]}
        fr = (report or {}).get("frame")
        sl = None
        if fr:
            try:
                sl = vp_slice.analyse(read_text(ll), function, fr[3],
                                      ((report or {}).get("access") or "").startswith("WRITE"),
                                      list(param_names))
            except SystemExit as e:
                return {"status": "UNKNOWN", "pending": False, "reason": str(e)[:150]}
            except Exception as e:
                return {"status": "UNKNOWN", "pending": False,
                        "reason": f"the slice could not read the module: {e}"[:150]}
        return oracle.environment(dict(report or {}, function=function), sl, list(param_types))
    finally:
        if kinds and saved is not None:
            write_text(closure, saved)      # the real closure is the agent's to write
        shutil.rmtree(work, ignore_errors=True)


def _vulnerability_rules(module_ll, function, params, sink_arg, fault_line, is_write,
                         report_text, sl):
    """The carving criteria of the vulnerability (carvecrit), best-effort. Returns a list of
    follow-rules, or None to fall back to the seed-everything probe. Patch-blind: it
    reads only the vulnerable module, the slice and the report."""
    if module_ll is None or fault_line is None:
        return None
    try:
        import capture, carvecrit
        rpt = capture.parse_report(report_text or "")
        report = {"object_size": rpt.get("object_size"), "heap": rpt.get("region_lo") is not None}
        rules = carvecrit.vulnerability_rules(
            module_ll, function, fault_line, is_write, params, [t for t, _ in params],
            report, sl=sl, sink_arg=sink_arg)
        _vulnerability_rules.dropped = dict(carvecrit.DROPPED)
        n9 = sum(1 for r in rules or [] if r.get("why") == "callee.reads")
        n10 = sum(1 for r in rules or [] if r.get("why") == "own.reads")
        if n9 or n10 or carvecrit.DROPPED:
            print(f"  capture: {n9} rule(s) from F's callees' reads (Step 9), {n10} from F's own reads "
                  f"on every path (Step 10)" + _dropped_text(carvecrit.DROPPED))
        return rules or None
    except Exception as e:
        print(f"  capture: could not derive the carving criteria ({str(e)[:140]}); "
              f"the carve follows reachability")
        return None


_vulnerability_rules.dropped = {}


def _dropped_text(dropped):
    n = sum(dropped.values())
    return (f"; callee_rules_dropped={n} ("
            + ", ".join(f"{k} {v}" for k, v in sorted(dropped.items())) + ")") if n else ""


def _record_callee_drops(tdir, dropped):
    """The Step 9 rules the caps left out (criteria caps, then the carver's budget on the
    finished carve), in the carve log and in callee_rules.json beside carve.json, which the
    synthesis record reads (callee_rules_dropped). Never silent; no carve.json field."""
    try:
        import carvecrit
        with open(os.path.join(tdir, "carve.json")) as fh:
            doc = json.load(fh)
        dropped = dict(dropped or {})
        nb = carvecrit.budget_dropped(doc)
        if nb:
            dropped["budget"] = nb
        n9 = sum(1 for r in doc.get("criteria") or [] if r.get("why") in carvecrit.LATE_WHY)
        with open(os.path.join(tdir, "callee_rules.json"), "w") as fh:
            json.dump({"rules": n9, "dropped": sum(dropped.values()), "why": dropped}, fh, indent=1)
        if nb:
            print("  capture: the carve's budget left out Step 9/10 rule(s)" + _dropped_text({"budget": nb}))
    except Exception as e:
        print(f"  capture: could not count the Step 9 rules left out ({str(e)[:100]})")


def capture_pre_state(name, tdir, function, report_text, targets, no_capture,
                      module_ll=None, sl=None, params=None, sink_arg=None,
                      fault_line=None, is_write=False):
    """Run the capture for a just-built target where the ARVO image and the PoC are
    available, writing carve.json plus the region bins into the target directory.

    When the vulnerable module and slice are given, the carve is directed by the
    vulnerability's criteria (carvecrit): only the objects on the faulting access's typed
    paths are carved, not the whole reachable heap. The criteria read only the vulnerable
    program, so the carve stays patch-blind. If the criteria cannot be derived the carve
    falls back to the reachability probe.

    Best-effort: an unavailable image, a PoC that does not reach F, or any failure in the
    capture leaves the target as it was and the agent path stands. The capture drives
    docker on the vulnerable image only, so it is patch-blind. VP_CARVE_REMOTE names an ssh
    host running docker; unset, docker is driven locally.
    """
    if no_capture or os.environ.get("VP_NO_CAPTURE"):
        return
    try:
        import capture
    except Exception as e:                    # the capture module failed to import
        print(f"  capture: unavailable ({e}); the agent writes the harness")
        return
    rules = None
    col = vp_slice.report_column(report_text, function, fault_line)
    size = vp_slice.report_size(report_text)
    if col or size:
        # the report's column and access size pick the faulting access among those on its
        # line; a slice taken without them is taken again
        fault_line, sl = vp_slice.at(fault_line, col, size), None
    _vulnerability_rules.dropped = {}
    if params is not None:
        rules = _vulnerability_rules(module_ll, function, params, sink_arg, fault_line,
                                     is_write, report_text, sl)
    # F's callees, from the IR, so the probe records their results for the harness to replay
    calls = capture.call_sites(module_ll, function) if module_ll else None
    try:
        res = capture.capture_into(tdir, name, function=function, report_text=report_text,
                                   targets=targets, remote=os.environ.get("VP_CARVE_REMOTE"),
                                   rules=rules, calls=calls)
    except Exception as e:                    # docker trouble, ssh down, a probe that faulted
        print(f"  capture: did not run ({str(e)[:160]}); the agent writes the harness")
        return
    if res.get("status") == "ok" and rules is not None:
        _record_callee_drops(tdir, _vulnerability_rules.dropped)
    if res.get("status") == "ok":
        print(f"  capture: carved {res['regions']} region(s) into {tdir}/carve.json "
              f"(target region {res['target_region']}); CarveProposer builds the harness from it")
    elif res.get("status") == "no-image":
        print(f"  capture: no ARVO image {res.get('image')}; the agent writes the harness")
    else:
        print(f"  capture: no carve ({res.get('status')}"
              + (f": {res['reason'][:200]}" if res.get("reason") else "") + "); the agent writes the harness")


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--name", required=True)
    ap.add_argument("--source", required=True, help="the vulnerable source, a directory or a tarball")
    ap.add_argument("--patch", required=True, help="the patch, a unified diff")
    ap.add_argument("--report", required=True, help="the crash report")
    ap.add_argument("--provenance", default="", help="project, file, commit and licence, for vul.c's header")
    ap.add_argument("--targets", default=targetspec.TARGETS_DIR,
                    help="where to write the target (VP_TARGETS, else the tool's targets/)")
    ap.add_argument("--no-poc", action="store_true", help="do not search for the crashing input")
    ap.add_argument("--no-capture", action="store_true",
                    help="do not carve the pre-state from the PoC run, even where the ARVO image is available")
    ap.add_argument("--require-domain", action="store_true",
                    help="refuse the task where the checker and the domain could not be derived from "
                         "the report and the program, rather than building a target whose domain is "
                         "the caller's choice. Off by default while the derivation's own coverage is "
                         "being raised; the target records what was derived either way")
    ap.add_argument("--function", default=None, help="the patched function, when known; else the one the patch changes first")
    ap.add_argument("--sink-arg", type=int, default=None,
                    help="the argument the bound belongs on, when the reading is wrong")
    a = ap.parse_args()
    # A build writes a target or refuses; no earlier attempt's target may survive it.
    stale = os.path.join(a.targets, a.name + ".json")
    if os.path.exists(stale):
        os.remove(stale)

    root = source_root(a.source, a.name)
    diff = parse_diff(read_text(a.patch, errors="replace"))
    report = read_text(a.report, errors="replace")
    # a file whose hunks change no code (a version stamp, a comment) is not a source file the patch touches
    srcs = [f for f in diff if f.endswith((".c", ".h", ".cc", ".cpp", ".cxx", ".C", ".hh", ".hpp")) and code_hunks(diff[f])]
    # Only the file defining the function under test is applied; other files the patch touches
    # (tests) are recorded.
    beyond_files = []
    if len(srcs) > 1 and a.function:
        owning = [f for f in srcs
                  if defines_function(read_text(find_file(root, f), errors="replace").split("\n"),
                                      a.function)]
        if len(owning) == 1:
            beyond_files = sorted(f for f in srcs if f != owning[0])
            print(f"  the patch also changes {', '.join(beyond_files)}, which the module does "
                  f"not hold; judging the part it does")
            srcs = owning
    if len(srcs) != 1:
        sys.exit(f"the patch touches {len(srcs)} source files ({srcs}); one function in one file is the tool's unit")
    rel = srcs[0]
    diff[rel] = code_hunks(diff[rel])
    # C++: the module is named .cpp and the function given C linkage; a member function still fails to build.
    is_cpp = rel.endswith((".cc", ".cpp", ".cxx", ".C", ".hh", ".hpp"))
    module_ext = ".cpp" if is_cpp else ".c"
    path = find_file(root, rel)
    lines = read_text(path, errors="replace").split("\n")
    placed, failed = place_hunks(lines, diff[rel])
    if not placed and not a.function:
        h = failed[0]
        sys.exit(f"the hunk at old line {h[0]} does not occur in the file: {hunk_label(h)['context']!r} ...")
    touched = changed_lines(lines, diff[rel], placed)
    start, end, header = (function_by_name(lines, a.function) if a.function
                          else enclosing_function(lines, min(touched)))
    # A patch may change any function the module keeps, not only the entry.
    _entry = a.function or parse_signature(header)[1]
    macros = tree_paste_macros(root, lines)
    _pruned = set(prune_unreachable(lines, _entry, macros)[1])
    _defs = definitions(lines)
    # File scope is part of the module, so a hunk there (a #define, a global, a helper) is applied.
    _in_fn = {t: next((fn_ for fn_, fa, fb in _defs if fa <= t <= fb), None) for t in touched}
    # A function the module prunes is blanked in it, so a hunk there cannot change what
    # the module does. Those are judged as what they are, the part of the patch the module
    # holds, and the rest is recorded rather than silently included or silently refused.
    beyond = sorted({_in_fn[t] for t in touched if _in_fn[t] and _in_fn[t] in _pruned})
    # A hunk that does not occur, written against another snapshot, is dropped only where
    # it lies outside every function the module keeps; one inside refuses the task.
    _kept = [(n_, fa, fb) for n_, fa, fb in _defs if n_ not in _pruned]
    _kept_names = {n_ for n_, _, _ in _kept}
    dropped = []
    for h in failed:
        # a hunk that opens on a definition header is in that function, which the snapshot
        # may not have; otherwise it is where the drift of its neighbours puts it
        owner = leading_definition(h)
        if owner:
            hit = [owner] if owner in _kept_names else []
            where = owner if any(n_ == owner for n_, _, _ in _defs) else owner + ", not in the file"
        else:
            lo, hi = estimated_span(placed, h)
            hit = [n_ for n_, fa, fb in _kept if fa <= hi and lo <= fb]
            where = next((n_ for n_, fa, fb in _defs if fa <= hi and lo <= fb), None) or "file scope"
        hit += [n_ for n_ in quoted_headers(h) if n_ in _kept_names]
        label = hunk_label(h)
        if hit and not noise_hunk(h):
            sys.exit(f"the hunk at old line {h[0]} does not occur in the file and changes "
                     f"{', '.join(sorted(set(hit)))}, which the module keeps: {label['context']!r} ...")
        label["where"] = where
        dropped.append(label)
    if not placed:
        sys.exit(f"no hunk of the patch applies: the hunks at old lines "
                 f"{', '.join(str(d['old_line']) for d in dropped)} do not occur in the file")
    if dropped:
        print(f"  {len(dropped)} hunk(s) do not occur in the file and lie outside the module's "
              f"functions; dropped:")
        for d in dropped:
            print(f"    old line {d['old_line']} ({d['where']}): {d['context']!r}")
    if beyond:
        print(f"  {len(beyond)} function(s) the patch changes are not in the module, which "
              f"blanks them as unreachable from {_entry}: {', '.join(beyond)}; the "
              f"candidate is the part of the patch the module holds")
    ret, fn, params = parse_signature(header)
    facts = crash_facts(report, path, start, end, fn)
    if not facts["in_function"]:
        where = facts["frame"] or (facts["frames"][:2] if facts["frames"] else "no frames")
        print(f"note: the crash report's frame in this file is {where}, not inside {fn} ({start}-{end})")

    tdir = os.path.join(a.targets, a.name)
    os.makedirs(tdir, exist_ok=True)
    # The closure is the agent's, so a rebuild starts it empty.
    write_text(os.path.join(tdir, "closure.h"), EMPTY_CLOSURE)
    tree_rel = os.path.relpath(path, root)
    prov = a.provenance or f"{rel}, {fn} (lines {start}-{end} at the vulnerable snapshot)"

    def module(text_lines, first, note):
        """The whole file, kept in place: the function's storage class dropped so the
        harness can call it, the file's own line numbers kept, libc through shim.h."""
        body = list(text_lines)
        body[first - 1] = re.sub(r"^\s*(static|inline|extern|__inline__?)\s+", "", body[first - 1])
        # The storage class may sit on any header line (after an attribute macro, or above the
        # name); left in, the function is not emitted, since nothing in the module calls it.
        at = next((i for i in range(first - 1, min(len(body), first + 8))
                   if re.search(r"\b" + re.escape(fn) + r"\s*\(", body[i])), first - 1)
        lo = min(first - 1, at)
        while lo > 0 and body[lo - 1].strip() and \
                not re.search(r"[;{}]\s*$|^\s*#|\*/\s*$", body[lo - 1]):
            lo -= 1
        for i in range(lo, at + 1):
            body[i] = re.sub(r"(?<![\w$])(static|inline|__inline__?)(?![\w$])\s*", "", body[i])
        for i in prototypes(body, fn):
            body[i] = re.sub(r"^\s*(static|inline|extern|__inline__?)\s+", "", body[i])
        if is_cpp:
            # The harness calls the function by name and rename_variant looks for it by
            # name, so it must not be mangled. Everything else in the module keeps C++
            # linkage, which nothing downstream needs to read.
            body[first - 1] = 'extern "C" ' + body[first - 1]
            for i in prototypes(body, fn):
                body[i] = 'extern "C" ' + body[i]
        return (f"/* {prov}{note}, kept in place: the storage class of {fn} dropped so the\n"
                f" * harness can call it; what the file needs from libc comes through shim.h. */\n"
                f'#include "shim.h"\n#line 1 "{tree_rel}"\n' + "\n".join(body) + "\n")

    kept, pruned = prune_unreachable(lines, fn, macros)
    # Clear both .c and .cpp modules first, so a stale one from the other language is never read.
    for stem in ("vul", "patched", "noop"):
        for ext in (".c", ".cpp"):
            stale = os.path.join(tdir, stem + ext)
            if os.path.exists(stale):
                os.remove(stale)
    write_text(os.path.join(tdir, "vul" + module_ext), module(kept, start, ""))
    patched = apply_hunks(lines, diff[rel], placed)
    pstart, pend, _ = function_by_name(patched, fn)
    pkept, _ = prune_unreachable(patched, fn, merge_macros(macros, paste_macros(["\n".join(patched)])))
    write_text(os.path.join(tdir, "patched" + module_ext), module(pkept, pstart, ", the patch applied"))
    shutil.copy(os.path.join(tdir, "vul" + module_ext), os.path.join(tdir, "noop" + module_ext))
    macro = export_macro(header)
    defines = [f"#define {macro}(t) t"] if macro else []
    # the conditionals the project's own build had on around this definition
    enabling = enabling_defines(read_text(os.path.join(tdir, "vul" + module_ext)), fn)
    if enabling:
        print(f"  {fn} is defined under {', '.join(enabling)}, which the report says the "
              f"program's build had on; turned on here too")
        defines += [f"#ifndef {n}\n#define {n} 1\n#endif" for n in enabling]
    write_text(os.path.join(tdir, "shim.h"), shim_head() + "".join(d + "\n" for d in defines) + SHIM_TAIL)   # for the include search
    # What the project itself compiles this file with, where it was captured. Added ahead
    # of what resolve_includes can work out, so the loop below has less to discover and
    # fewer chances to stand in a header that then hides the ones after it.
    captured_dirs, captured_defines = captured_build(tdir, root)
    include_dirs, stood = resolve_includes(tdir, root, os.path.dirname(tree_rel),
                                           seed=captured_dirs, defines=captured_defines)
    cflags = cflags_for(tdir, root, include_dirs, stood)
    provided, missing, error, kinds = close_module(tdir, defines, cflags)
    # `error` has no undeclared name behind it, so supplying names will not fix it. It gates the
    # build only where no names are missing, and is recorded either way.
    closure_error = error if (error and not missing) else None
    # the function's type as the engine's units name it: its typedefs unfolded, the
    # tags declared in shim.h; a type the closure must supply keeps its written name
    written = f"{ret} {fn}({', '.join(f'{t} {n}' for t, n in params)})"
    sig = None if closure_error else canonical_signature(tdir, cflags, fn, params, tree_rel, start, start + header.count("\n"))
    tags, declared = [], "none"
    if sig:
        declared = declare_types(tdir, sig["tags"], f"{sig['ret']} {fn}({', '.join(declare(t, '') for t, _ in sig['params']) or 'void'});"
                                 if sig["verbatim"] else None, cflags)
        if declared == "none":
            sig = None          # the module takes no declaration of them: the written type stays
        else:
            ret, params, tags = sig["ret"], sig["params"], sig["tags"]
    # the argument the bound is declared on: a pointer, seen through its typedefs
    report_facts = {"kind": facts["kind"], "access": facts["access"],
                    # the frame the access is in, so a reading can be checked against the
                    # report's own object rather than believed on its own
                    "function": fn}
    # Where the whole signature could not be read, each type is asked for on its own, so
    # a parameter written as a pointer typedef is still recognised as one.
    if not any("*" in t for t, _ in params):
        params = [(canonical_type(tdir, cflags, t), n) for t, n in params]
    sink, note = pick_sink(params)
    if sink < 0:
        sys.exit(f"{fn}{tuple(params)}: {note}; the tool needs a pointer argument to declare the bound on")
    length = pick_length(params, sink)

    # Generate the project's own headers first (project_env). Off unless VP_PROJECT_ENV is set,
    # since it needs a build toolchain.
    supplied = {}
    if os.environ.get("VP_PROJECT_ENV"):
        import project_env
        supplied = project_env.supply(
            tdir, root, {"source_file": tree_rel, "stub_headers": stood,
                         "include_dirs": include_dirs})
        if supplied.get("supplied"):
            print(f"  the project supplied {', '.join(supplied['supplied'])} "
                  f"({supplied.get('how')}), in place of standing them in")
        elif supplied.get("how"):
            print(f"  the project supplied nothing: {supplied['how']}")

    # what the module declares and never defines is stood in by stubs, here for the
    # crashing-input search as in every run of the engine (common/stubs.py)
    stubbed, extra, module_ll, guarded = [], [], None, []
    sl = None                        # the slice, reused by the capture's carving criteria
    if not missing and not closure_error:
        work = tempfile.mkdtemp(prefix="vp_decl_")
        # -g so the reported line can be found in the IR: the slice reads !dbg
        r = subprocess.run(["clang-14", "-S", "-emit-llvm", "-g", "-Wno-everything", *cflags,
                            module_path(tdir), "-o", os.path.join(work, "vul.ll")],
                           capture_output=True, text=True)
        if r.returncode == 0:
            ll = read_text(os.path.join(work, "vul.ll"))
            stubbed = stubs_mod.undefined_functions(ll)
            extra = [ll]
            module_ll = ll
            # A definition the preprocessor left out compiles to nothing, so every later reading
            # would be of a missing function.
            if not re.search(rf"^define [^@]*@{re.escape(fn)}\(", ll, re.M):
                guarded = engine.open_conditionals(read_text(module_path(tdir)), fn)
                print(f"  {fn} is not in the module after preprocessing: "
                      + (f"its definition sits inside {' / '.join(guarded)}, which this "
                         f"build leaves off; define it in closure.h"
                         if guarded else "the module does not hold its definition at all"))
                module_ll = None

    # The checker and the domain, read off the module (oracle.py over slice.py); recorded as
    # pending while the module still needs names from the program, and re-derived by synthesize.
    env = {"status": "UNKNOWN", "pending": bool(missing or closure_error),
           "needs": missing[:8],
           "reason": ("the module needs " + ", ".join(missing[:4]) + " from the program, which the "
                      "closure supplies, so it cannot be read until the agent has written one"
                      if missing or closure_error else
                      f"{fn} compiles to nothing here: its definition sits inside "
                      f"{' / '.join(guarded)}, which this build leaves off"
                      if guarded else
                      "the module did not compile, so nothing could be read from it")}
    if module_ll:
        sl = None
        if facts["in_function"]:
            sl = vp_slice.analyse(module_ll, fn, facts["frame"][3],
                                  (facts["access"] or "").startswith("WRITE"), [n for _, n in params])
        env = oracle.environment(dict(report_facts, object=facts["object"]), sl,
                                 [t for t, _ in params], witness_extents(tdir))

    # The slice's reading of the access picks the sink argument over pick_sink's signature guess.
    read = sink_argument(env, params)
    if read is not None and read != sink:
        print(f"  the bound goes on argument {read} ({params[read][1]}), which the module's "
              f"own access reads, not argument {sink} ({params[sink][1]}), which the "
              f"signature suggested")
        sink, note = read, ""
        length = pick_length(params, sink)
    # --sink-arg overrides both readings, which can be wrong together.
    sink_by_hand = a.sink_arg is not None
    if sink_by_hand:
        if not 0 <= a.sink_arg < len(params):
            sys.exit(f"--sink-arg {a.sink_arg}: {fn} has {len(params)} argument(s), "
                     f"numbered 0 to {len(params) - 1}")
        if "*" not in params[a.sink_arg][0]:
            sys.exit(f"--sink-arg {a.sink_arg} is {params[a.sink_arg][0]} "
                     f"{params[a.sink_arg][1]}, which is not a pointer; the bound needs one")
        if a.sink_arg != sink:
            print(f"  the bound goes on argument {a.sink_arg} ({params[a.sink_arg][1]}), "
                  f"given on the command line, not argument {sink} ({params[sink][1]}), "
                  f"which the tool read")
        sink, note = a.sink_arg, ""
        length = pick_length(params, sink)

    # the search runs the module with the file's own line numbers, so a fault's line is the report's or not
    at_line = facts["frame"][3] if facts["in_function"] else None
    string = is_string(params, sink, length)
    # The oracle's derived length joins the ladder; an observed PoC input is tried before the enumeration.
    seed, seen_size = witness_seed(tdir, params, sink, string)
    tied = witness_tied(tdir, params, sink)
    if seed:
        print(f"  the PoC's own argument for {params[sink][1]} is on disk: {len(seed)} byte(s), "
              f"object {seen_size}; tried first")
    for i, off in sorted(tied.items()):
        print(f"  the PoC had {params[i][1]} pointing into that object, at "
              + ("its end" if off is None else f"offset {off}") + "; the call does the same")
    lengths = poc_lengths(derived_domain_n(env), observed=len(seed) or None)
    poc, elsewhere = ({}, {}) if (a.no_poc or missing or closure_error) else find_poc(
        tdir, ret, fn, params, sink, length, read_text(module_path(tdir)), tree_rel, at_line,
        lengths=lengths, string=string, cflags=cflags, extra=extra, tags=tags,
        seed=seed, tied=tied)
    # With no input found the domain is still better described by the length the oracle
    # read off the report than by the smallest one the search happened to try.
    n0 = min(poc) if poc else (derived_domain_n(env) or 2)
    decl = "".join(t + "\n" for t in tags) + f"{ret} {fn}({', '.join(declare(t, n) for t, n in params)});"
    _decls, _call = call_parts(fn, params, sink, length, "h_buf", "VP_N", tied)
    # the template already indents the first line, so only the rest carries a tab
    _lead = "\n".join(_decls) + "\n\t" if _decls else ""
    _lead = _lead.replace("\n", "\n\t", len(_decls) - 1) if len(_decls) > 1 else _lead
    hcall = _lead + ("return %s;" % _call if ret != "void" else "%s;\n\treturn 0;" % _call)
    write_text(os.path.join(tdir, "harness_reference.c"), HARNESS.format(
        decl=decl, n=n0, call=hcall, sinkname=params[sink][1],
        lenname=params[length][1] if length is not None else "the object's length"))

    spec = {
        "name": a.name, "function": fn, "ret": ret,
        "params": [[t, "a_" + n] for t, n in params],
        "sink_arg": sink, "dir": a.name, "headers": ["shim.h"], "vulnerable": "vul" + module_ext,
        "defines": captured_defines,
        # functions the patch changes that the module blanks as unreachable: the verdict
        # covers the part of the patch the module holds, and this says which part did not
        "patch_beyond_module": beyond,
        # files the patch changes that the module does not hold, so a reader can see
        # what part of the candidate was judged and what was left out
        "patch_beyond_file": beyond_files,
        # hunks outside the module's functions that do not occur in the file, left unapplied
        "patch_dropped_hunks": dropped,
        "replay_call": call_expr(fn + "_vul", ret, params, sink, length, "VPBUF", "VPLEN"),
        "truth_call": call_expr("FN", ret, params, sink, length, "buf", "n"),
        "expect": {}, "poc": {str(k): v for k, v in sorted(poc.items())},
        # a read derived from the sink may happen in any function of the file
        "runtime": "object-gated",
        "source": os.path.relpath(a.source, tdir), "source_file": tree_rel,
        "include_dirs": include_dirs, "stub_headers": stood, "stubs": stubbed, "pruned": pruned,
        # whether a person chose the sink argument, so a reader knows the bound was not
        # where the tool would have put it
        "sink_arg_by_hand": sink_by_hand,
        # headers the project generated for itself, which the closure would otherwise guess
        "project_supplied": supplied.get("supplied") or [],
        "project_supplied_how": supplied.get("how") or "",
        "closure": {"missing": missing, "kinds": kinds, "error": error, "stood_in": stood},
        "signature": {"written": written, "canonical": bool(sig), "tags": tags, "declared": declared},
        "environment": env,
        "report": {"kind": facts["kind"], "access": facts["access"], "file": rel, "lines": [start, end],
                   "frame": list(facts["frame"]) if facts["frame"] else None, "object": facts["object"]},
    }
    if env["status"] != oracle.READY and a.require_domain:
        # Without a derived checker and domain the length is the caller's; --require-domain
        # refuses the task here.
        shutil.rmtree(tdir, ignore_errors=True)
        sys.exit(f"the checker and the domain could not be derived: {env['reason']}")
    with open(os.path.join(a.targets, a.name + ".json"), "w") as fh:
        json.dump(spec, fh, indent=2); fh.write("\n")

    # Carve the real pre-state at F's entry from the project's PoC run, where the ARVO
    # image is available (test carving). It writes carve.json and the region bins into the
    # target directory, which CarveProposer then materializes the harness from, with no
    # agent. The carve is directed by the vulnerability's criteria (the slice and report,
    # both from the vulnerable program), so it stays patch-blind. The capture runs the
    # vulnerable build only. Where no image or no PoC is available it is a no-op and the
    # agent path stands.
    capture_pre_state(a.name, tdir, fn, report, a.targets, a.no_capture,
                      module_ll=module_ll, sl=sl, params=params, sink_arg=sink,
                      fault_line=at_line,
                      is_write=(facts["access"] or "").startswith("WRITE"))

    print(f"target {a.name}: {written}, {rel}:{start}-{end}")
    if sig:
        print(f"  as the engine names it: {ret} {fn}({', '.join(declare(t, n) for t, n in params)})"
              + ("; declared in shim.h" if declared == "all" else "; its tags declared in shim.h"
                 + ("" if sig["verbatim"] else ", the module's own type not being nameable outside it")))
    print(f"  report: {facts['kind'] or '?'} {facts['access']}, frame {facts['frame']}")
    o = facts["object"]
    if o and o["kind"] in ("stack", "global"):
        print(f"  reported object: a {o['size']}-byte {o['kind']} object '{o['name']}'" + (f" in {o['frame']}" if o["frame"] else "")
              + f"; its size is the program's, so the domain must be {o['size']} bytes")
    print(f"  bound on argument {sink} ({params[sink][1]})" + (f", length {params[length][1]}" if length is not None else ", no length argument")
          + (f"; {note}" if note else ""))
    print(f"  includes: {len(include_dirs)} director{'y' if len(include_dirs) == 1 else 'ies'} of the tree"
          + (f"; stood in: {stood}" if stood else "") + (f"; stubs for {stubbed}" if stubbed else "")
          + (f"; {len(pruned)} function(s) the entry does not reach blanked" if pruned else ""))
    print(f"  shim.h provides libc" + (f"; MISSING {missing}" if missing else "") + (f"; also: {error}" if error else "")
          + (f"; the module does not compile yet: {closure_error}" if closure_error else ""))
    # "none found" only where the search actually ran
    if a.no_poc:
        no_poc_why = "not searched for (--no-poc)"
    elif missing or closure_error:
        no_poc_why = ("not searched for: the module does not compile yet, so there was "
                      "nothing to run an input against")
    else:
        no_poc_why = "none found; write one into the target file"
    print(f"  crashing input: " + (", ".join(f"N={k}: {v}" for k, v in sorted(poc.items())) if poc else no_poc_why)
          + (f" (faults at line {at_line}, the report's)" if poc and at_line is not None else "")
          + ("".join(f"; N={k}: {v} faults at line {ln}, not the report's {at_line}" for k, (v, ln) in sorted(elsewhere.items()) if k not in poc)))
    print(f"  runtime: {spec['runtime']}")
    print("  " + oracle.summary(env))
    print(f"  written to {tdir}/ and {a.name}.json")
    # What the module still needs, and a crashing input the naive call could not find,
    # are the loop's: the agent closes the module and the engine searches through its harness.
    if missing:
        print(f"  closure needed: {len(missing)} name(s) from the program, {missing[:8]}{' ...' if len(missing) > 8 else ''}")
    elif closure_error:
        print(f"  closure needed: the module does not compile as it stands")
    if not poc and not a.no_poc:
        print("  crashing input: none found by the naive call" + (f" at line {at_line}, where the report has the read" if at_line is not None else "")
              + "; the engine searches through the harness")
    print(f"  run it with: ./vp verify.py --target {a.name} --count")
    return 0


if __name__ == "__main__":
    sys.exit(main())
