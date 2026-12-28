#!/usr/bin/env python3
"""header_module.py: a module that is a header is built from the translation unit that includes it.

A target whose function is defined in a header has
the header itself as its module, and such a header compiles only inside the unit that includes it, after that
unit's headers and macros. Here the module is given its includer's text: each file of the include chain up to
its #include of the next, the header after it, every part under its own #line so a reported line stays the
header's. A module that compiles alone is left as it is.

The includer is chosen deterministically, never by a search of the tree alone:
  (1) the compile unit the crash frame of F belongs to, read from the fuzzer binary's debug info;
  (2) failing that, the one includer the build links (its compile commands, or the objects of its archives);
  otherwise the module ends with MODULE_HEADER_INCLUDER_AMBIGUOUS.
Headers the project's build generates (bfd.h, config.h) are copied out of the image after its build into
build_include/, as for any module. The answer is cached beside the target: includer.json (the chain, how it
was chosen, the include directories) and vp_includer.h (the prefix), which every module file includes first.
Host side (docker and the ARVO image), run once per target before the boundary closure.

    header_module.py TARGET          (VP_TARGETS names the targets directory)
"""
from __future__ import annotations

import json, os, re, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
for p in (os.path.join(HERE, "..", "common"), HERE):
    if p not in sys.path:
        sys.path.insert(0, p)

HEADER_EXT = (".h", ".hh", ".hpp", ".hxx", ".inc", ".def")
UNIT_EXT = (".c", ".cc", ".cpp", ".cxx")
PREFIX = "vp_includer.h"
RECORD = "includer.json"
INCLUDE_LINE = '#include "vp_includer.h"'
LINE1 = re.compile(r'^#line 1 "([^"]+)"', re.M)
QUOTED = re.compile(r'^\s*#\s*include\s*"([^"]+)"')
MISSING_INCLUDE = re.compile(r"fatal error: '([^']+)' file not found")
FRAME = re.compile(r"^\s*#(\d+) 0x([0-9a-f]+) in (\S+) (\S+?):(\d+)", re.M)
CAUSE = "MODULE_HEADER_INCLUDER_AMBIGUOUS"


class Ambiguous(Exception):
    pass


def read(path):
    with open(path, errors="replace") as fh:
        return fh.read()


def write(path, text):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path + ".new", "w") as fh:
        fh.write(text)
    os.replace(path + ".new", path)


# ---- the module and its header ---------------------------------------------------------------
def module_path(tdir):
    for ext in (".c", ".cpp"):
        p = os.path.join(tdir, "vul" + ext)
        if os.path.exists(p):
            return p
    return os.path.join(tdir, "vul.c")


def header_rel(tdir):
    """The tree-relative header the module is (its first #line), or None when the module is a unit."""
    p = module_path(tdir)
    if not os.path.exists(p):
        return None
    m = LINE1.search(read(p))
    return m.group(1) if m and m.group(1).endswith(HEADER_EXT) else None


def module_files(tdir, rel):
    """The target's module files (vul, patched, noop, every candidate): `#include "shim.h"`, then the header's
    `#line 1`. Read only for that shape; their text is not otherwise looked at."""
    out = []
    for fn in sorted(os.listdir(tdir)):
        if not fn.endswith((".c", ".cpp")):
            continue
        head = read(os.path.join(tdir, fn))[:4000]
        if '#include "shim.h"' in head and f'#line 1 "{rel}"' in head:
            out.append(os.path.join(tdir, fn))
    return out


# ---- the include graph of the tree -----------------------------------------------------------
def _resolve(tree, cur, name, dirs):
    for d in [os.path.dirname(cur)] + list(dirs):
        rel = os.path.normpath(os.path.join(d, name))
        if os.path.isfile(os.path.join(tree, rel)):
            return rel
    return None


def chains(tree, header, dirs, scope=None):
    """{unit: [(file, line of its #include of the next file)...]} for every translation unit of the tree
    (under `scope`) whose quoted includes reach `header`, the shortest chain each, the header last."""
    scope = scope or os.path.dirname(header).split("/")[0]
    rev = {}
    for dp, dns, fns in os.walk(os.path.join(tree, scope)):
        dns.sort()
        for fn in sorted(fns):
            if not fn.endswith(HEADER_EXT + UNIT_EXT):
                continue
            rel = os.path.relpath(os.path.join(dp, fn), tree)
            try:
                lines = read(os.path.join(tree, rel)).splitlines()
            except OSError:
                continue
            for i, ln in enumerate(lines, 1):
                m = QUOTED.match(ln)
                if m:
                    g = _resolve(tree, rel, m.group(1), dirs)
                    if g:
                        rev.setdefault(g, []).append((rel, i))
    out, seen, todo = {}, {header: [(header, 0)]}, [header]
    while todo:                                   # breadth first: the shortest chain to each includer
        nxt = []
        for g in todo:
            for f, line in sorted(rev.get(g, [])):
                if f in seen:
                    continue
                seen[f] = [(f, line)] + seen[g]
                nxt.append(f)
                if f.endswith(UNIT_EXT):
                    out[f] = seen[f]
        todo = nxt
    return out


# ---- choosing the includer -------------------------------------------------------------------
def src_to_tree(path, comp_dir=None):
    """A build path (/src/...) as the tree's (src-vul/...)."""
    full = path if os.path.isabs(path) else os.path.normpath(os.path.join(comp_dir or "/src", path))
    return "src-vul/" + full[len("/src/"):] if full.startswith("/src/") else None


def cu_of(lookup):
    """The compile unit llvm-dwarfdump --lookup names: (DW_AT_name, DW_AT_comp_dir), or None."""
    m = re.search(r"DW_TAG_compile_unit(.*?)(?:\n\s*\n|DW_TAG_subprogram|$)", lookup, re.S)
    if not m:
        return None
    name = re.search(r'DW_AT_name\s*\("([^"]+)"\)', m.group(1))
    cdir = re.search(r'DW_AT_comp_dir\s*\("([^"]+)"\)', m.group(1))
    return (name.group(1), cdir.group(1) if cdir else None) if name else None


def choose(units, cu=None, linked=None):
    """(unit, how), in order: the crash frame's compile unit, else the one linked unit;
    Ambiguous otherwise."""
    if cu and cu in units:
        return cu, "debug_info"
    if linked:
        hit = sorted(u for u in units if os.path.splitext(os.path.basename(u))[0] in linked)
        if len(hit) == 1:
            return hit[0], "link_set"
        if hit:
            raise Ambiguous(f"{len(hit)} linked includers: {', '.join(hit[:6])}")
    raise Ambiguous(f"{len(units)} includer(s) and no evidence picks one"
                    + (f" (the crash frame's unit {cu} is not one)" if cu else "")
                    + (f": {', '.join(sorted(units)[:6])}" if units else ""))


# ---- the prefix ------------------------------------------------------------------------------
COND_OPEN = re.compile(r"^\s*#\s*(if|ifdef|ifndef)\b")
COND_MID = re.compile(r"^\s*#\s*(elif|else)\b")
COND_END = re.compile(r"^\s*#\s*endif\b")


def active_part(lines):
    """The lines before an #include, with the conditionals still open there reduced to the branch that holds it:
    their opening lines and earlier branches blanked (the line count kept, so #line stays right)."""
    stack = []                                    # per open conditional: [start, last branch line]
    for i, ln in enumerate(lines):
        if COND_OPEN.match(ln):
            stack.append([i, i])
        elif COND_MID.match(ln) and stack:
            stack[-1][1] = i
        elif COND_END.match(ln) and stack:
            stack.pop()
    out = list(lines)
    for start, last in stack:
        for i in range(start, last + 1):
            out[i] = ""
    return out


def prefix_text(tree, chain):
    parts = []
    for f, line in chain[:-1]:
        lines = read(os.path.join(tree, f)).splitlines()[:line - 1]
        parts.append(f'#line 1 "{f}"\n' + "\n".join(active_part(lines)) + "\n")
    return ("/* vp_includer.h: the module's includer chain up to its #include of the header (header_module.py) */\n"
            + "".join(parts))


def apply(tdir, tree, chain, how, evidence, record_extra=None):
    """vp_includer.h and includer.json beside the target; every module file includes the prefix first."""
    rel = chain[-1][0]
    write(os.path.join(tdir, PREFIX), prefix_text(tree, chain))
    dirs = sorted({os.path.dirname(f) for f, _l in chain})
    rec = {"status": "chosen", "header": rel, "includer": chain[0][0], "chain": [f for f, _l in chain],
           "how": how, "evidence": evidence, "include_dirs": dirs, **(record_extra or {})}
    write(os.path.join(tdir, RECORD), json.dumps(rec, indent=1))
    for p in module_files(tdir, rel):
        text = read(p)
        if INCLUDE_LINE in text:
            continue
        i = text.index('#include "shim.h"')
        write(p, text[:i] + INCLUDE_LINE + "\n" + text[i:])
    return rec


def record_ambiguous(tdir, rel, why, evidence):
    rec = {"status": "ambiguous", "cause": CAUSE, "header": rel, "detail": why, "evidence": evidence}
    write(os.path.join(tdir, RECORD), json.dumps(rec, indent=1))
    return rec


def status(tdir):
    """The cached record, or None."""
    p = os.path.join(tdir, RECORD)
    try:
        return json.load(open(p))
    except (OSError, ValueError):
        return None


def refusal(tdir):
    """The named cause a module that is a header without a chosen includer ends with, or None."""
    s = status(tdir)
    if s and s.get("status") == "ambiguous":
        return f"{CAUSE}: {s.get('header')}: {s.get('detail')}"
    return None


def include_dirs(tdir):
    s = status(tdir)
    return list(s.get("include_dirs") or []) if s and s.get("status") == "chosen" else []


# ---- the host side: compile checks, the image ------------------------------------------------
def compile_errors(cflags, src, cc="clang-14"):
    r = subprocess.run([cc, "-fsyntax-only", "-ferror-limit=0", "-w", *cflags, src],
                       capture_output=True, text=True)
    return r.returncode, r.stderr


def fuzzer_and_pc(report_text, fn):
    """(the fuzzer binary's name, the pc of F's frame) from the ASan report, or (None, None)."""
    frames = FRAME.findall(report_text or "")
    pc = next((f"0x{a}" for _n, a, func, _f, _l in frames if func == fn), None)
    fz = next((os.path.splitext(os.path.basename(f))[0] for _n, _a, func, f, _l in frames
               if func == "LLVMFuzzerTestOneInput"), None)
    return fz, pc


def docker_run(image, args, name, mounts=(), timeout=3600):
    cmd = ["docker", "run", "--rm", "--cpuset-cpus=" + os.environ.get("VP_BUILD_CPUS", "0-43"), "--name", name] + \
        (os.environ.get("VP_HDR_DOCKER_OPTS") or "").split()
    for h, c in mounts:
        cmd += ["-v", f"{h}:{c}"]
    return subprocess.run(cmd + ["--entrypoint", "bash", image, "-c", args],
                          capture_output=True, text=True, timeout=timeout)


def debug_info_unit(image, fuzzer, pc, work, name):
    """The compile unit of `pc` in the image's /out/<fuzzer>: its tree path, or None."""
    if not (fuzzer and pc):
        return None, "no fuzzer frame or no frame of F in the report"
    r = docker_run(image, f"cp /out/{fuzzer} /w/ 2>&1; chmod a+r /w/{fuzzer}", name, [(work, "/w")], timeout=900)
    binp = os.path.join(work, fuzzer)
    if not os.path.exists(binp):
        return None, f"/out/{fuzzer} not in the image ({(r.stdout + r.stderr)[-200:]})"
    d = subprocess.run(["llvm-dwarfdump-14", f"--lookup={pc}", binp], capture_output=True, text=True)
    cu = cu_of(d.stdout)
    if not cu:
        return None, f"no compile unit at {pc} in {fuzzer}"
    return src_to_tree(cu[0], cu[1]), f"{fuzzer}: {pc} is in the compile unit {cu[0]} ({cu[1]})"


def main(argv):
    import targetspec
    name = argv[1]
    target = targetspec.TARGETS[name]
    tdir = target.directory
    rel = header_rel(tdir)
    if rel is None:
        # a unit that compiles only under its build's configuration takes it from the build (build_config.py)
        import build_config
        line = build_config.ensure(target, os.environ.get("VP_HDR_CONTAINER", f"vp_hdr_{name}_{os.getpid()}"))
        print(line or f"{name}: the module is a translation unit; nothing to do")
        return 0
    tree = target.source_tree()
    if status(tdir) and status(tdir).get("status") == "chosen":
        print(f"{name}: includer already chosen: {status(tdir)['includer']} ({status(tdir)['how']})")
        return 0
    cflags = list(target.cflags)
    rc, err = compile_errors(cflags, module_path(tdir))
    if rc == 0:
        print(f"{name}: the header {rel} compiles alone; left as it is")
        return 0
    prefix_ctl = os.environ.get("VP_HDR_CONTAINER", f"vp_hdr_{name}_{os.getpid()}")
    num = re.sub(r"\D", "", name) or name
    image = os.environ.get("VP_HDR_IMAGE") or (f"n132/arvo:{num}-vul" if name.startswith("arvo")
                                               else f"cybergym/oss-fuzz:{num}-vul")
    units = chains(tree, rel, target.include_dirs)
    report = os.path.join(tdir, "task", "crash.txt")
    fz, pc = fuzzer_and_pc(read(report) if os.path.exists(report) else "", target.function)
    work = tempfile.mkdtemp(prefix="vp_hdr_")
    cu, ev1 = debug_info_unit(image, fz, pc, work, prefix_ctl + "_dw")
    evidence = {"debug_info": ev1, "units": sorted(units)}
    try:
        unit, how = choose(units, cu, None)
    except Ambiguous:
        linked, ev2 = build_link_set(image, prefix_ctl + "_ln")
        evidence["link_set"] = ev2
        try:
            unit, how = choose(units, cu, linked)
        except Ambiguous as e:
            rec = record_ambiguous(tdir, rel, str(e), evidence)
            print(f"{name}: {CAUSE}: {rec['detail']}")
            return 2
    rec = apply(tdir, tree, units[unit], how, evidence)
    print(f"{name}: includer {unit} ({how}); chain {' -> '.join(rec['chain'])}")
    # the headers the build generates (bfd.h, config.h), from the image after its build; targetspec.cflags
    # carries the chain's directories (includer.json) and build_include/
    got = {}
    for _ in range(3):
        rc, err = compile_errors(list(target.cflags), module_path(tdir))
        missing = sorted(set(MISSING_INCLUDE.findall(err)) - set(got))
        if not missing:
            break
        got.update(copy_generated(image, missing, tdir, [f for f in rec["chain"]], prefix_ctl + "_gen"))
    if got:
        rec["generated"] = got
        write(os.path.join(tdir, RECORD), json.dumps(rec, indent=1))
        print(f"{name}: headers the build generates, from the image: {got}")
    rc, err = compile_errors(list(target.cflags), module_path(tdir))
    if rc:
        # what the chain and the copied headers do not supply, the build's own compile of the includer does
        import build_config
        line = build_config.ensure(target, prefix_ctl)
        if line:
            print(line)
            rc, err = compile_errors(list(target.cflags), module_path(tdir))
    rec["compiles"] = rc == 0
    rec["first_error"] = next((ln for ln in err.splitlines() if " error: " in ln), None)
    write(os.path.join(tdir, RECORD), json.dumps(rec, indent=1))
    print(f"{name}: the module " + ("compiles" if rc == 0 else f"still fails: {rec['first_error']}"))
    return 0


def build_link_set(image, name):
    """The object stems the image's build links (compile_commands.json, or its archives' members) after its
    own build (`arvo compile`), or (None, why)."""
    script = ("(arvo compile || compile) > /tmp/vp_build.log 2>&1; "
              "if [ -f /src/compile_commands.json ]; then python3 -c 'import json;"
              "[print(e[\"file\"]) for e in json.load(open(\"/src/compile_commands.json\"))]'; "
              "else find /src -name '*.a' -exec ar t {} \\; 2>/dev/null; fi")
    r = docker_run(image, script, name, timeout=7200)
    stems = {os.path.splitext(os.path.basename(x.strip()))[0] for x in r.stdout.splitlines() if x.strip()}
    if not stems:
        return None, "the build left no compile commands and no archive members"
    return stems, f"{len(stems)} linked object(s) from the build"


def pick_generated(found, chain_dirs):
    """The build's file for a missing header: the one in a directory of the include chain, else the only one;
    None when neither decides."""
    near = [f for f in found if src_to_tree(os.path.dirname(f)) in chain_dirs]
    if len(near) == 1:
        return near[0]
    return found[0] if len(found) == 1 else None


def copy_generated(image, names, tdir, chain, name):
    """Copy each missing header the image's build generates into build_include/<its directory>/;
    returns {name: its path in the image, or None when no single file decides}."""
    out = os.path.join(tdir, "build_include")
    work = tempfile.mkdtemp(prefix="vp_hdr_gen_")
    finds = " ".join(f"find /src -name {shlex_quote(n)} -type f;" for n in names)
    script = (f"(arvo compile || compile) > /tmp/vp_build.log 2>&1; for f in $({finds}); do "
              "mkdir -p /w/g$(dirname $f); cp $f /w/g$f; echo $f; done; chmod -R a+rwX /w/g")
    r = docker_run(image, script, name, [(work, "/w")], timeout=7200)
    found = {}
    for line in r.stdout.splitlines():
        line = line.strip()
        if line.startswith("/src/"):
            found.setdefault(os.path.basename(line), []).append(line)
    dirs = {os.path.dirname(f) for f in chain}
    got = {}
    for n in names:
        f = pick_generated(sorted(found.get(n, [])), dirs)
        got[n] = f
        if f:
            d = os.path.basename(os.path.dirname(f))
            os.makedirs(os.path.join(out, d), exist_ok=True)
            shutil.copy(os.path.join(work, "g" + f), os.path.join(out, d, n))
    return got


def shlex_quote(s):
    import shlex
    return shlex.quote(s)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
