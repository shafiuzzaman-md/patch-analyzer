"""own_boundary.py -- the analysis boundary extended for one candidate's judgment.

A candidate's own run can reach program functions the module does not define, through exact function
entries in a block only its run carved.
Their definitions are brought in as boundary.py brings F's callees, and given to BOTH versions for that
candidate's judgment, so f and f_p keep one boundary: a call into the added code is analyzed code in both
versions, where M checks its accesses, not an output. A definition that compiles in the module is appended
to it (boundary._chunk); one that needs its own file's private types and helpers (a static allocator proc)
brings that whole file in as a second translation unit, linked into each version's module before it is
instrumented. The files on disk stay as they are, so the contract's source digests do not move; the
extension is applied where the judgment compiles a version (engine.emit_instrumented, extend.emit_plain)
and recorded in the candidate's own-harness record."""
from __future__ import annotations
import json, os, re, subprocess

ENV = "VP_OWN_BOUNDARY"
MARK = "/* vp own boundary: definitions a candidate's own run reaches, appended to both versions */"
# a file of the program compiled alone may need what its build's forced includes give; tried second
UNIT_FALLBACK = ("-include", "stdint.h", "-include", "stddef.h")


def _unit_ir(target, path, extra=()):
    r = subprocess.run(["clang-14", "-S", "-emit-llvm", "-O0", "-g", "-w", *target.cflags, *extra,
                        "-I" + os.path.dirname(path), path, "-o", "-"], capture_output=True, text=True)
    if r.returncode:
        raise RuntimeError(next((ln for ln in r.stderr.splitlines() if "error" in ln), r.stderr[-200:]))
    return r.stdout


def _defined(ll):
    return set(re.findall(r'^define\b[^@\n]*@([\w.$]+)\(', ll, re.M))


def extension(target, names):
    """{"text", "units", "added", "missing"}: the definitions of `names` from the program's tree. Each one is
    appended where it compiles in the vulnerable module; otherwise its file comes in whole as a unit, if that
    file compiles alone and defines nothing the module defines."""
    import boundary
    vul = target.path(target.vulnerable)
    with open(vul, errors="replace") as fh:
        base = fh.read()
    files, tree = boundary._project_files(target), target.source_tree()
    own = os.path.basename(target.source_file or "")
    chunks, origin, added, missing, units = [], [], [], [], []

    def compiles(cs):
        tmp = vul + ".own_boundary_check.c"
        with open(tmp, "w") as fh:
            fh.write(base.rstrip("\n") + "\n" + MARK + "\n" + "".join(cs))
        try:
            return boundary._ir(target, tmp)
        except RuntimeError as e:
            return e
        finally:
            os.remove(tmp)
    mod = compiles([])
    mod_defs = _defined(mod) if isinstance(mod, str) else set()
    unit_defs = set()
    for g in names:
        if g in unit_defs:
            added.append(g)
            continue
        hit = boundary._find(files, g, own, names) or boundary._find_expanded(files, g, own, target, names)
        if hit is None:
            missing.append(f"{g} (no single definition in the project)")
            continue
        ch = boundary._chunk(hit[0], hit[1], hit[2], tree, hit[3] if len(hit) > 3 else None)
        got = compiles(chunks + [ch])
        if not isinstance(got, Exception):
            chunks.append(ch)
            origin.append(hit[0])
            added.append(g)
            continue
        # its own file's private types or static helpers: the file whole, as a second translation unit
        why, unit = str(got)[:120], None
        for extra in ((), UNIT_FALLBACK):
            try:
                ll = _unit_ir(target, hit[0], extra)
            except RuntimeError as e:
                why = f"its file does not compile alone either: {str(e)[:120]}"
                continue
            clash = sorted(_defined(ll) & mod_defs)
            if clash:
                why = f"its file defines what the module defines: {', '.join(clash[:4])}"
                break
            unit = {"path": hit[0], "flags": list(extra),
                    "rel": os.path.relpath(hit[0], tree) if tree else hit[0]}
            unit_defs |= _defined(ll)
            break
        if unit is None or g not in unit_defs:
            missing.append(f"{g} ({why})")
            continue
        units.append(unit)
        added.append(g)
    # a file that came in whole brings every definition it has: its appended chunks would be second copies
    whole = {u["path"] for u in units}
    chunks = [c for c, o in zip(chunks, origin) if o not in whole]
    return {"text": ("\n" + MARK + "\n" + "".join(chunks)) if chunks else "", "units": units,
            "added": added, "missing": missing}


def spec():
    """The extension in force (ENV), or None."""
    p = os.environ.get(ENV)
    if not p or not os.path.exists(p):
        return None
    with open(p) as fh:
        return json.load(fh)


def source(src, out_dir):
    """The version's source to compile: `src` itself, or, under a candidate's extension, a copy in out_dir with
    the appended definitions (src's own lines and file name kept; -I its directory)."""
    s = spec()
    if not s or not (s.get("text") or "").strip():
        return src, ()
    with open(src, errors="replace") as fh:
        text = fh.read()
    out = os.path.join(out_dir, os.path.basename(src) + ".own_boundary.c")
    with open(out, "w") as fh:
        fh.write('#line 1 "%s"\n' % src + text.rstrip("\n") + "\n" + s["text"])
    return out, ("-I" + os.path.dirname(os.path.abspath(src)),)


def link_units(target, out_ll, compile_args=()):
    """Under a candidate's extension with whole-file units: each unit compiled with the version's flags
    (`compile_args`: what goes before the flags, such as the instrumentation) and linked into out_ll."""
    s = spec()
    units = (s or {}).get("units") or []
    if not units:
        return
    parts = []
    for i, u in enumerate(units):
        o = f"{out_ll}.unit{i}.ll"
        r = subprocess.run(["clang-14", "-O0", "-g", "-S", "-emit-llvm", "-w", *compile_args, *target.cflags,
                            *u.get("flags", ()), "-I" + os.path.dirname(u["path"]), u["path"], "-o", o],
                           capture_output=True, text=True)
        if r.returncode:
            raise RuntimeError(f"the boundary's unit {u.get('rel')} does not compile: {r.stderr[-200:]}")
        parts.append(o)
    r = subprocess.run(["llvm-link-14", "-S", out_ll, *parts, "-o", out_ll + ".linked.ll"],
                       capture_output=True, text=True)
    if r.returncode:
        raise RuntimeError(f"the boundary's units do not link into the module: {r.stderr[-200:]}")
    os.replace(out_ll + ".linked.ll", out_ll)
