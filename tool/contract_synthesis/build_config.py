#!/usr/bin/env python3
"""build_config.py: a module's compile configuration, taken from the project's own build in its image.

A module whose file compiles in the program only under its build's configuration (htslib's config.h,
binutils' generated bfd.h, sleuthkit's tsk_incs.h, libdwarf's config.h in its cmake build directory)
does not compile from the task's tarball, where those headers are absent or stood in by empty ones.
Here the project is built once in its vulnerable image under clang's own option log (CC_PRINT_OPTIONS,
which every clang the build runs writes, whatever wrapper calls it), and the -cc1 invocation that
compiled the module's file gives its -D and -U flags and its include directories, in order. Each
directory maps to the program's tree where the tarball has it; the headers the build generated or
changed there are copied beside the target into build_cfg/<k>/. build_config.json records it, and
targetspec.cflags applies it to every compile of the module. Where the module still fails because a
configuration header must precede every system header (binutils' config.h checks it) while the
module's shim.h comes first, the unit's own first includes, through its first system header, go
ahead of shim.h in every module file (vp_build_prefix.h), as a header module's includer prefix does.
Only the vulnerable image is built, never a candidate's program. The gate is the module's compile
in the tool image, so a module that compiles is left exactly as it is. build_flags.json, the
compile command an outside capture recorded when the target was made, is from_task's and is not this.

    build_config.py TARGET          (VP_TARGETS names the targets directory)
"""
from __future__ import annotations

import hashlib, json, os, re, shlex, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
for p in (os.path.join(HERE, "..", "common"), HERE):
    if p not in sys.path:
        sys.path.insert(0, p)

RECORD = "build_config.json"
OUT = "build_cfg"
PREFIX = "vp_build_prefix.h"
PREFIX_LINE = '#include "vp_build_prefix.h"'
INCLUDE = re.compile(r'^\s*#\s*include\s*([<"])([^>"]+)[>"]')
INCLUDE_KINDS = ("-I", "-iquote", "-isystem", "-idirafter")
# the fuzzing engine's own macros (afl-clang-fast), not the program's configuration
ENGINE_MACRO = re.compile(r"^__AFL_")
HEADER_EXTS = (".h", ".hh", ".hpp", ".hxx", ".inc", ".def", ".tbl", ".ipp", ".tcc")
# directories of the build whose headers are taken: the program's sources and the build's work areas
HARVEST_ROOTS = ("/src/", "/work/")
MAX_FILES = 5000
CAUSE = "MODULE_BUILD_CONFIG_NOT_FOUND"
# The system include roots whose package directories the unit read are taken, the C library's and the
# kernel's own directories never (the tool image has its own)
SYS_ROOTS = ("/usr/include/", "/usr/local/include/")
SYS_SKIP = frozenset("""x86_64-linux-gnu i386-linux-gnu aarch64-linux-gnu sys bits gnu linux asm asm-generic net
netinet netinet6 arpa rpc rpcsvc scsi c++ drm mtd misc sound video xen protocols netash netatalk netax25
neteconet netipx netiucv netpacket netrom netrose nfs rdma regex""".split())
SYS = "sys"


def write(path, text):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path + ".new", "w") as fh:
        fh.write(text)
    os.replace(path + ".new", path)


def image_of(name):
    num = re.sub(r"\D", "", name) or name
    return os.environ.get("VP_HDR_IMAGE") or (f"n132/arvo:{num}-vul" if name.startswith("arvo")
                                               else f"cybergym/oss-fuzz:{num}-vul")


def to_image(rel):
    """A path of the program's tree (src-vul/<project>/...) as the image has it (/src/<project>/...)."""
    return "/src/" + rel.split("src-vul/", 1)[-1]


def to_tree(path, tree):
    """An image path under /src/ as the tree's relative path, where the tarball has that directory."""
    if not (tree and path.startswith("/src/")):
        return None
    rel = "src-vul/" + path[len("/src/"):].rstrip("/")
    return rel if os.path.isdir(os.path.join(tree, rel)) else None


def unit_of(target):
    """The file the build compiled for this module, as the image has it: the includer of a module that
    is a header (header_module.py), else the module's own file."""
    try:
        with open(os.path.join(target.directory, "includer.json")) as fh:
            inc = json.load(fh)
    except (OSError, ValueError):
        inc = {}
    if inc.get("status") == "chosen" and inc.get("includer"):
        return to_image(inc["includer"])
    return to_image(target.source_file) if target.source_file else None


# ---- the build's option log ---------------------------------------------------------------------
def cc1_records(text):
    """Each -cc1 invocation of the log: its argument list."""
    recs = []
    for line in text.splitlines():
        if '"-cc1"' not in line:
            continue
        try:
            args = shlex.split(line[line.index('"'):])
        except ValueError:
            continue                     # a line two parallel compiles wrote into each other
        if "-cc1" in args:
            recs.append(args)
    return recs


def compile_dir(args):
    """The directory the invocation compiled in, where its relative paths resolve; an older clang writes
    the flag and its value as two arguments, a newer one joined by '='."""
    for i, a in enumerate(args):
        for k in ("-fdebug-compilation-dir", "-fcoverage-compilation-dir", "-working-directory"):
            if a == k and i + 1 < len(args):
                return args[i + 1]
            if a.startswith(k + "="):
                return a[len(k) + 1:]
    return None


def unit_record(recs, unit):
    """The invocation that compiled `unit` (its input, the last argument, resolved in its directory)."""
    for args in recs:
        d = compile_dir(args) or "/"
        if os.path.normpath(os.path.join(d, args[-1])) == os.path.normpath(unit):
            return args
    return None


def configuration(args):
    """{defines: [-D/-U in order], includes: [(kind, directory)], cwd} of one -cc1 invocation; the
    engine's macros and the compiler's own system directories (-internal-*) are not the program's."""
    cwd = compile_dir(args) or "/"
    defines, includes = [], []
    i = 1
    while i < len(args):
        a = args[i]
        nxt = args[i + 1] if i + 1 < len(args) else ""
        if a in ("-D", "-U"):
            name = re.split(r"[=(]", nxt, 1)[0]
            if not ENGINE_MACRO.match(name):
                defines.append(a + nxt)
            i += 2
            continue
        if a in INCLUDE_KINDS:
            includes.append((a, os.path.normpath(os.path.join(cwd, nxt))))
            i += 2
            continue
        i += 1
    return {"cwd": cwd, "defines": defines, "includes": includes}


# ---- the image ----------------------------------------------------------------------------------
BUILD = ("export CC_PRINT_OPTIONS=1 CC_PRINT_OPTIONS_FILE=/w/ccopts.log; "
         "(arvo compile || compile) > /w/build.log 2>&1; echo BUILD_EXIT=$? >> /w/build.log; chmod -R a+rwX /w")


def docker(args, timeout=7200):
    try:
        return subprocess.run(["docker"] + args, capture_output=True, text=True, errors="replace",
                              timeout=timeout)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(args, 124, "", "timed out")


def harvest_script(dirs):
    """Copies every header under each directory into /w/h/<k>/, keeping its relative path."""
    names = " -o ".join(f"-name '*{e}'" for e in HEADER_EXTS)
    parts = []
    for k, d in dirs:
        q = shlex.quote(d)
        parts.append(f"[ -d {q} ] && (cd {q} && find . -maxdepth 6 -type f \\( {names} \\) -size -2M "
                     f"| head -{MAX_FILES} | while read -r f; do mkdir -p \"/w/h/{k}/$(dirname \"$f\")\"; "
                     f"cp \"$f\" \"/w/h/{k}/$f\"; done)")
    return "; ".join(parts + ["chmod -R a+rwX /w"])


def build_in_image(image, work, name, dirs_of, deps_of=None):
    """Builds the project in `image` under the option log; `dirs_of(log)` names the directories whose
    headers to copy out after the build, as [(k, directory)]. Returns (log text, why) and leaves
    /w/h/<k>/ in `work`."""
    opts = (os.environ.get("VP_HDR_DOCKER_OPTS") or "").split()
    docker(["rm", "-f", name], timeout=120)
    up = docker(["run", "-d", "--name", name, "--cpuset-cpus=" + os.environ.get("VP_BUILD_CPUS", "0-43"), *opts, "-v", f"{work}:/w",
                 "--entrypoint", "sleep", image, "infinity"], timeout=600)
    if up.returncode:
        return None, f"the image did not start: {(up.stderr or '').strip()[:200]}"
    try:
        docker(["exec", name, "bash", "-c", BUILD])
        try:
            with open(os.path.join(work, "ccopts.log"), errors="replace") as fh:
                log = fh.read()
        except OSError:
            return None, "the build wrote no clang option log"
        cmd = deps_of(log) if deps_of else None
        if cmd:
            docker(["exec", name, "bash", "-c", cmd], timeout=1800)
        dirs = dirs_of(log)
        if dirs:
            docker(["exec", name, "bash", "-c", harvest_script(dirs)], timeout=1800)
        return log, ""
    finally:
        docker(["rm", "-f", name], timeout=120)


def deps_command(args):
    """The unit's -cc1 invocation rerun to preprocess only, writing every header it read, system headers
    included, to /w/deps.d."""
    drop_pair = {"-o", "-dependency-file", "-MT", "-MF", "-MQ"}
    drop = {"-emit-obj", "-emit-llvm", "-emit-llvm-bc", "-S", "-sys-header-deps", "-MD", "-MMD"}
    out, i = [], 0
    rest, src = args[:-1], args[-1]
    while i < len(rest):
        a = rest[i]
        if a in drop_pair:
            i += 2
            continue
        if a not in drop:
            out.append(a)
        i += 1
    out += ["-E", "-o", "/dev/null", "-dependency-file", "/w/deps.d", "-MT", "vp", "-sys-header-deps", src]
    return f"cd {shlex.quote(compile_dir(args) or '/')} && {shlex.join(out)} > /w/deps.log 2>&1; chmod -R a+rwX /w"


def system_dirs(deps_text):
    """The package directories under the system include roots that a dependency file names, other
    than the C library's and the kernel's."""
    found = set()
    for tok in deps_text.replace("\\\n", " ").split():
        for root in SYS_ROOTS:
            if tok.startswith(root):
                rel = tok[len(root):]
                first = rel.split("/", 1)[0]
                if "/" in rel and first not in SYS_SKIP:
                    found.add(root + first)
    return sorted(found)


def materialize_sys(work, tdir, dirs):
    """The system package headers copied to build_cfg/sys/<package>/, as one include record."""
    src, copied = os.path.join(work, "h", SYS), []
    for root, _dirs, files in os.walk(src):
        for f in files:
            got = os.path.join(root, f)
            sub_ = os.path.relpath(got, src)
            dest = os.path.join(tdir, OUT, SYS, sub_)
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            shutil.copy(got, dest)
            copied.append(sub_)
    if not copied:
        return None
    return {"kind": "-I", "image": "system package headers: " + ", ".join(dirs), "tree": None,
            "gen": f"{OUT}/{SYS}", "generated": sorted(copied)}


# ---- the configuration beside the target --------------------------------------------------------
def _digest(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def materialize(cfg, tree, tdir, work):
    """build_config.json's includes: each directory's tree path, and the headers the build generated
    or changed there, copied into build_cfg/<k>/."""
    out, includes = os.path.join(tdir, OUT), []
    for k, (kind, d) in enumerate(cfg["includes"]):
        rel = to_tree(d, tree)
        src, copied = os.path.join(work, "h", str(k)), []
        for root, _dirs, files in os.walk(src):
            for f in files:
                got = os.path.join(root, f)
                sub = os.path.relpath(got, src)
                mine = os.path.join(tree, rel, sub) if rel else None
                if mine and os.path.isfile(mine) and _digest(mine) == _digest(got):
                    continue
                dest = os.path.join(out, str(k), sub)
                os.makedirs(os.path.dirname(dest), exist_ok=True)
                shutil.copy(got, dest)
                copied.append(sub)
        includes.append({"kind": kind, "image": d, "tree": rel,
                         "gen": f"{OUT}/{k}" if copied else None, "generated": sorted(copied)})
    return includes


# ---- the headers the unit includes before any system header ------------------------------------
def _dirs(includes, tdir, tree, image_dir=None, quote=True):
    """The places an include searches, in order: (image directory, its build_cfg copy or None, its tree path
    or None) of each recorded directory (-iquote only for a quoted include), or of `image_dir` alone."""
    out = []
    for d in includes:
        if image_dir is not None and d["image"] != image_dir:
            continue
        if image_dir is None and d["kind"] == "-iquote" and not quote:
            continue
        out.append((d["image"], os.path.join(tdir, d["gen"]) if d.get("gen") else None,
                    os.path.join(tree, d["tree"]) if d.get("tree") else None))
    return out


def leading_includes(unit, includes, tdir, tree):
    """The unit's own first #include lines, verbatim, through the first that reaches a system header, where
    one of them reaches a header the build generated before that: what the program reads before any system
    header (binutils' sysdep.h, which includes config.h first; htslib's <config.h>). Each include is
    resolved through the recorded directories (a quoted one in its own file's directory first, the build's
    copy before the tree's) and followed depth first as the preprocessor reads it; a header that resolves
    to no directory of the program is a system header. Conditionals are not evaluated."""
    seen, state = set(), {"generated": False}

    def resolve(name, quote, cur_image_dir):
        own = _dirs(includes, tdir, tree, image_dir=cur_image_dir) if quote else []
        if quote and not own:
            rel = to_tree(cur_image_dir, tree)
            own = [(cur_image_dir, None, os.path.join(tree, rel) if rel else None)]
        for image_d, gen, tr in own + _dirs(includes, tdir, tree, quote=quote):
            for base, generated in ((gen, True), (tr, False)):
                if base and os.path.isfile(os.path.join(base, name)):
                    return os.path.join(base, name), generated, os.path.dirname(os.path.join(image_d, name))
        return None

    def walk(name, quote, image_dir, depth):
        """False where the include reaches a system header."""
        got = resolve(name, quote, image_dir)
        if got is None:
            return False
        path, generated, own_dir = got
        state["generated"] |= generated
        if depth > 40 or path in seen:
            return True
        seen.add(path)
        with open(path, errors="replace") as fh:
            for ln in fh.read().splitlines():
                m = INCLUDE.match(ln)
                if m and not walk(m.group(2), m.group(1) == '"', own_dir, depth + 1):
                    return False
        return True

    rel = to_tree(os.path.dirname(unit), tree)
    if not rel:
        return []
    lines = []
    with open(os.path.join(tree, rel, os.path.basename(unit)), errors="replace") as fh:
        for ln in fh.read().splitlines():
            m = INCLUDE.match(ln)
            if not m:
                continue
            lines.append(f'#include {m.group(1)}{m.group(2)}{">" if m.group(1) == "<" else chr(34)}')
            if not walk(m.group(2), m.group(1) == '"', os.path.dirname(unit), 0):
                break
    return lines if state["generated"] else []


def apply_prefix(target, rec):
    """vp_build_prefix.h beside the target, and every module file includes it before shim.h; returns the
    files changed. Only for a module that is a unit: a header's includer prefix (vp_includer.h) is the
    program's own order already."""
    import header_module
    tdir = target.directory
    if not rec.get("prefix") or header_module.header_rel(tdir) is not None:
        return []
    write(os.path.join(tdir, PREFIX),
          "/* vp_build_prefix.h: the module's file's own first includes, through its first system header\n"
          "   (build_config.py), which reach a header its build generated: they come first here too, ahead of\n"
          "   shim.h's system headers, as in the program */\n" + "".join(h + "\n" for h in rec["prefix"]))
    changed = []
    for p in header_module.module_files(tdir, target.source_file):
        with open(p, errors="surrogateescape") as fh:
            text = fh.read()
        if PREFIX_LINE in text:
            continue
        i = text.index('#include "shim.h"')
        with open(p + ".new", "w", errors="surrogateescape") as fh:
            fh.write(text[:i] + PREFIX_LINE + "\n" + text[i:])
        os.replace(p + ".new", p)
        changed.append(os.path.basename(p))
    return changed


def compiles(target):
    """(whether the module compiles in the tool image, its first error): the image every later compile
    of the module runs in, whose headers the host's clang lacks for some projects."""
    import header_module
    tdir, tree = target.directory, target.source_tree()
    mounts = []
    for d in (tdir, tree):
        if d:
            mounts += ["-v", f"{os.path.realpath(d)}:{d}"]
    opts = (os.environ.get("VP_HDR_DOCKER_OPTS") or "").split()
    r = docker(["run", "--rm", "--cpuset-cpus=" + os.environ.get("VP_BUILD_CPUS", "0-43"), *opts, "--user", f"{os.getuid()}:{os.getgid()}", *mounts,
                "--entrypoint", "clang-14", os.environ.get("VP_IMAGE_TAG") or "patch-analyzer:symbolic-tools",
                "-fsyntax-only", "-ferror-limit=0", "-w", *target.cflags,
                header_module.module_path(tdir)], timeout=900)
    return r.returncode == 0, next((ln for ln in (r.stderr or "").splitlines() if " error: " in ln), None)


def apply(target, name_prefix):
    """Takes the module's compile configuration from the project's build and records it; returns the
    record (status applied, or the reason it is not)."""
    tdir, tree = target.directory, target.source_tree()
    unit = unit_of(target)
    rec = {"unit": unit, "image": image_of(target.name)}
    if not unit:
        rec.update(status=CAUSE, why="no file of the program names the module (no source_file)")
        write(os.path.join(tdir, RECORD), json.dumps(rec, indent=1))
        return rec
    work = tempfile.mkdtemp(prefix="vp_cfg_", dir=os.environ.get("VP_CFG_WORK") or None)
    os.chmod(work, 0o777)
    found = {}

    def dirs_of(log):
        r = unit_record(cc1_records(log), unit)
        if r is None:
            return []
        found["args"] = r
        found["cfg"] = configuration(r)
        # the unit's directory first: a quoted include resolves there before any -I directory
        found["cfg"]["includes"].insert(0, ("-iquote", os.path.dirname(unit)))
        try:
            with open(os.path.join(work, "deps.d"), errors="replace") as fh:
                found["sys"] = system_dirs(fh.read())
        except OSError:
            found["sys"] = []
        return [(k, d) for k, (_kind, d) in enumerate(found["cfg"]["includes"])
                if d.startswith(HARVEST_ROOTS)] + [(f"{SYS}/{os.path.basename(d)}", d) for d in found["sys"]]

    def deps_of(log):
        r = unit_record(cc1_records(log), unit)
        return deps_command(r) if r is not None else None

    log, why = build_in_image(rec["image"], work, f"{name_prefix}_cfg", dirs_of, deps_of)
    if log is None or "args" not in found:
        rec.update(status=CAUSE, why=why or f"the build's clang option log has no compile of {unit}")
        write(os.path.join(tdir, RECORD), json.dumps(rec, indent=1))
        return rec
    cfg = found["cfg"]
    rec.update(status="applied", cwd=cfg["cwd"], defines=cfg["defines"],
               includes=materialize(cfg, tree, tdir, work), command=found["args"])
    sysrec = materialize_sys(work, tdir, found.get("sys") or [])
    if sysrec:
        rec["includes"].append(sysrec)
    rec["prefix"] = leading_includes(unit, rec["includes"], tdir, tree)
    write(os.path.join(tdir, RECORD), json.dumps(rec, indent=1))
    return rec


def ensure(target, name_prefix):
    """Where the module does not compile in the tool image, takes its configuration from the project's
    build; returns the line the log shows, or None where the module compiles as it is."""
    ok, err = compiles(target)
    if ok:
        return None
    rec = apply(target, name_prefix)
    if rec["status"] != "applied":
        return f"{target.name}: {rec['status']}: {rec['why']} (the module: {err})"
    ok, err2 = compiles(target)
    if not ok and rec.get("prefix"):
        # a configuration header the program includes before any system header (binutils' config.h checks it)
        rec["prefix_in"] = apply_prefix(target, rec)
        write(os.path.join(target.directory, RECORD), json.dumps(rec, indent=1))
        if rec["prefix_in"]:
            ok, err2 = compiles(target)
    return (f"{target.name}: the build's configuration of {rec['unit']} applied "
            f"({len(rec['defines'])} define(s), {len(rec['includes'])} include directory(ies), "
            f"{sum(len(i['generated']) for i in rec['includes'])} header(s) the build generated"
            + (f", {', '.join(rec['prefix'])} ahead of shim.h" if rec.get("prefix_in") else "") + "); the module "
            + ("compiles" if ok else f"still fails: {err2}"))


def main(argv):
    import targetspec
    target = targetspec.TARGETS[argv[1]]
    line = ensure(target, os.environ.get("VP_HDR_CONTAINER", f"vp_hdr_{target.name}_{os.getpid()}"))
    print(line or f"{target.name}: the module compiles; nothing to take from the build")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
