#!/usr/bin/env python3
"""facts.py -- what the analysis knows about the vulnerable access, written for the agent.

    build_facts(target, work) -> dict      writes <work>/facts/facts.json and facts.md

work is the synthesis directory (synth_<target>_N<n>). The keys: report (the sanitizer's class, site, object and
access), poc (the input and its locations), carve (regions, target region, pointer and frontier words), calls (the
recorded calls), slice (the backward slice of the access: lines, variables, guards), patches (every candidate's diff
and its impacted lines on the vulnerable version), f (the function under test) and objects (the carve's objects with
the PoC-run census and the bound recommendation). A line is an int in f.file, or "file:line" in another file.

    python3 facts.py <target> <synth dir> [--harness H] [--n N]
"""
from __future__ import annotations
import difflib, hashlib, json, os, re, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
sys.path.insert(0, HERE)

FACTS_DIR = "facts"
DIFF_CONTEXT = 3
MD_DIFF_BUDGET = 6000
MD_BUDGET = 40000
# the environment a draft run must reproduce, recorded for the CLI (klee_feedback.py)
KNOBS = ("VP_SINK_OBJECT", "VP_RZ", "VP_MAX_MEMORY", "VP_LOCAL_OBJECT", "VP_REPLAY_TIME", "VP_N", "VP_TARGETS",
         "VP_SYMBOLIC_INDEX_CAP", "VP_ESCALATE_TIME", "VP_PRUNE")
# names of the engine's runtime and KLEE's, never the program's
RUNTIME_PREFIXES = ("vp_", "vp__", "klee_", "__sanitizer", "__vp", "llvm.")
HEADER = "<header>"          # vul.c's own lines before its first #line directive


def read_text(path):
    with open(path, errors="replace") as fh:
        return fh.read()


# ------------------------------------------------------------------ IR and debug information
_DEFINE = re.compile(r"^define [^\n]*?@\"?([\w.$-]+)\"?\(", re.M)
_DIFILE = re.compile(r'^(![0-9]+) = !DIFile\(filename: "([^"]*)"', re.M)
_SCOPE = re.compile(r"^(![0-9]+) = (?:distinct )?!(DISubprogram|DILexicalBlock|DILexicalBlockFile)\((.*)\)\s*$", re.M)
_DILOC = re.compile(r"^(![0-9]+) = !DILocation\(line: (\d+)(?:, column: (\d+))?, scope: (![0-9]+)", re.M)
_DBG = re.compile(r"!dbg (![0-9]+)")


def compile_ir(target, src, out):
    """The module as plain IR, as materialize.analyse compiles it; raises RuntimeError with the first error."""
    r = subprocess.run(["clang-14", "-S", "-emit-llvm", "-g", "-Wno-everything", *target.cflags,
                        f"-I{L.klee_include()}", src, "-o", out], capture_output=True, text=True)
    if r.returncode:
        first = next((ln for ln in r.stderr.splitlines() if ": error:" in ln), r.stderr[-300:])
        raise RuntimeError(first.strip()[:300])
    return read_text(out)


class Dbg:
    """!dbg ids of one module mapped to (file, line), and the functions' own scopes."""

    def __init__(self, ll):
        files = dict(_DIFILE.findall(ll))
        self.scope_file, self.subprogram = {}, {}
        for sid, kind, body in _SCOPE.findall(ll):
            m = re.search(r"\bfile: (![0-9]+)", body)
            p = re.search(r"\bscope: (![0-9]+)", body)
            self.scope_file[sid] = files.get(m.group(1)) if m else None
            if kind == "DISubprogram":
                n = re.search(r'\bname: "([^"]+)"', body)
                ln = re.search(r"\bline: (\d+)", body)
                if n:
                    self.subprogram.setdefault(n.group(1), (self.scope_file[sid], int(ln.group(1)) if ln else None))
            if not self.scope_file[sid] and p:
                self.scope_file[sid] = ("@", p.group(1))           # resolved below, through the parent scope
        for sid in list(self.scope_file):
            f, seen = self.scope_file[sid], set()
            while isinstance(f, tuple) and f[1] not in seen:
                seen.add(f[1])
                f = self.scope_file.get(f[1])
            self.scope_file[sid] = f if isinstance(f, str) else None
        self.loc = {i: (self.scope_file.get(s), int(ln)) for i, ln, _c, s in _DILOC.findall(ll)}

    def of(self, text):
        """(file, line) of an instruction's !dbg, or None."""
        m = _DBG.search(text)
        return self.loc.get(m.group(1)) if m else None


def functions_of(ll):
    """{name: [instruction lines]} of every function the module defines."""
    out = {}
    for m in _DEFINE.finditer(ll):
        end = ll.find("\n}\n", m.end())
        out[m.group(1)] = ll[m.end():end if end >= 0 else len(ll)].split("\n")
    return out


def same_file(a, b):
    """Whether two debug file names name one file (a path given relative and absolute, or by a #line name)."""
    if not a or not b:
        return False
    if a == b or a.endswith("/" + b) or b.endswith("/" + a):
        return True
    return os.path.basename(a) == os.path.basename(b)


class Lines:
    """Line keys: an int in the module's file, "file:line" elsewhere."""

    def __init__(self, main):
        self.main = main

    def key(self, fl):
        if fl is None or not fl[1]:
            return None                  # line 0: code the compiler made, at no source line
        f, ln = fl
        return ln if same_file(f, self.main) or f is None else f"{os.path.basename(f)}:{ln}"


def line_map(path):
    """vul.c's physical lines -> (logical file, logical line) through its #line directives, and the text of each."""
    phys2log, text = {}, {}
    cur_file, cur = HEADER, 1
    if not re.search(r'^\s*#\s*line\s', read_text(path), re.M):
        cur_file = path
    for i, ln in enumerate(read_text(path).split("\n"), 1):
        m = re.match(r'\s*#\s*(?:line\s+)?(\d+)(?:\s+"([^"]*)")?', ln)
        if m and re.match(r"\s*#\s*(?:line\b|\d)", ln):
            cur = int(m.group(1))
            cur_file = m.group(2) or cur_file
            continue
        phys2log[i] = (cur_file, cur)
        text[(cur_file, cur)] = ln
        cur += 1
    return phys2log, text


def call_tree(ll, root):
    """The functions the module defines that `root` can reach: direct calls and any defined function it names."""
    fns = functions_of(ll)
    out, work = set(), [root]
    while work:
        f = work.pop()
        if f in out or f not in fns:
            continue
        out.add(f)
        for g in set(re.findall(r"@\"?([\w.$-]+)\"?", "\n".join(fns[f]))):
            if g in fns and g not in out:
                work.append(g)
    return out


# ------------------------------------------------------------------ report, F, PoC, carve, calls
def report_facts(target, carve):
    rep = dict(target.report or {})
    frame = rep.get("frame") or []
    obj = dict(rep.get("object") or {})
    crash = target.path(os.path.join("task", "crash.txt"))
    column, alloc = None, []
    if os.path.exists(crash):
        import slice as vp_slice
        rtext = read_text(crash)
        column = vp_slice.report_column(rtext, target.function, frame[3] if len(frame) > 3 else None)
        tail = rtext.split("allocated by thread", 1)
        if len(tail) > 1:
            alloc = [f"{m.group(1)} {m.group(2)}" for m in
                     re.finditer(r"#\d+ 0x[0-9a-f]+ in (\S+) (\S+)", tail[1].split("\n\n", 1)[0])][:3]
    acc = rep.get("access") or ""
    m = re.match(r"(READ|WRITE) of size (\d+)", acc)
    cr = (carve.d.get("crash") if carve else None) or {}
    return {"class": rep.get("kind") or cr.get("kind"),
            "site": {"file": rep.get("file") or cr.get("file"), "function": frame[1] if len(frame) > 1 else target.function,
                     "line": frame[3] if len(frame) > 3 else cr.get("line"), "column": column},
            "object": dict(obj, allocated_at=alloc),
            "access": {"kind": m.group(1) if m else ("WRITE" if cr.get("write") else "READ"),
                       "size": int(m.group(2)) if m else cr.get("access_bytes")}}


def f_facts(target, dbg, ll, lines):
    fn = target.function
    file, decl = dbg.subprogram.get(fn, (None, None))
    body = functions_of(ll).get(fn) or []
    own = [loc[1] for loc in (dbg.of(x) for x in body) if loc and same_file(loc[0], file)]
    rl = (target.report or {}).get("lines") or []
    first = rl[0] if len(rl) == 2 else (decl or (min(own) if own else None))
    last = rl[1] if len(rl) == 2 else (max(own) if own else None)
    return {"name": fn, "file": file, "path": target.vulnerable, "lines": [first, last],
            "params": [list(p) for p in target.params]}


def poc_facts(target, n, harness=None):
    poc = target.poc_for(n)
    declared = None
    if harness and os.path.exists(harness):
        m = re.search(r"/\*\s*vp_poc:\s*([0-9a-fA-F]+)\s*\*/", read_text(harness))
        declared = m.group(1).lower() if m else None
    leaves = getattr(target, "leaves", None) or {}
    return {"n": n, "input": declared or (bytes(poc).hex() if poc is not None else None),
            "input_from": "the harness's vp_poc" if declared else ("the carved values at the input locations"
                                                                      if poc is not None else None),
            "input_locations": leaves.get("parts")}


def carve_facts(carve):
    if carve is None:
        return {"regions": [], "target_region": None, "pointers": [], "frontier": [], "args": [],
                "file": None}
    regions, pointers, frontier = [], [], []
    for rid in sorted(carve.regions):
        r = carve.regions[rid]
        regions.append({k: r.get(k) for k in ("id", "role", "size", "alloc_size", "alloc_kind", "global_name",
                                               "truncated", "bytes_file")})
        for p in r.get("pointers") or []:
            pointers.append({"region": rid, "off": p["off"], "to_region": p["to_region"], "to_off": p.get("to_off", 0)})
        for p in r.get("functions") or []:
            pointers.append({"region": rid, "off": p["off"], "function": p.get("function")})
        for p in r.get("unresolved_pointers") or []:
            frontier.append({"region": rid, "off": p["off"], "kind": "unresolved pointer"})
        if r.get("truncated"):
            frontier.append({"region": rid, "off": r.get("size"), "kind": "truncated by the capture"})
    return {"regions": regions, "target_region": carve.target_region, "pointers": pointers, "frontier": frontier,
            "args": carve.d.get("args") or [], "blocks": sorted(carve.blocks),
            "file": os.path.join(carve.root, "carve.json") if getattr(carve, "root", None) else None}


def calls_facts(carve):
    out = []
    recs = ((carve.d.get("calls") or {}).get("records") or {}) if carve else {}
    for nm in sorted(recs):
        for r in recs[nm]:
            out.append({"callee": nm, "seq": r.get("seq"), "line": r.get("line"), "ret": r.get("ret"),
                        "writes": [{"arg": w.get("arg"), "off": w.get("off"), "bytes": len(w.get("hex") or "") // 2}
                                   for w in r.get("writes") or []],
                        "block_bytes": (r.get("block") or {}).get("size"),
                        "args": {k: int.from_bytes(bytes.fromhex(v), "little") for k, v in (r.get("args") or {}).items()
                                 if v and len(v) % 2 == 0 and len(v) <= 16}})
    return out


def calls_on(facts):
    """calls[].on: a recorded call is on the slice where its line is a slice line or its callee is one of the slice's
    calls, and on patch P's impacted lines where its line is one. A call that writes nothing through its arguments
    is off otherwise (the slice's closure would hold it had a line used its result); one that writes stays unknown,
    since a slice line may read what it wrote."""
    sl = facts.get("slice") or {}
    lines, callees = set(sl.get("lines") or []), set(sl.get("calls") or [])
    for c in facts.get("calls") or []:
        quiet = not c.get("writes") and not c.get("block_bytes")
        off = False if quiet else "unknown"
        on = {"slice": True if (c.get("line") in lines or c["callee"] in callees) else off, "patches": {}}
        for p in facts.get("patches") or []:
            on["patches"][p["name"]] = True if c.get("line") in set(p.get("impacted_lines") or []) else off
        c["on"] = on


# ------------------------------------------------------------------ the slice
def guards_of(lines, access_index):
    """[(branch index, condition, excludes)] of the branches on the paths from F's entry to the access: slice.guards,
    with the entry block named as the IR refers to it (an unnamed module numbers it, %1 after one parameter) and
    with switch terminators read too."""
    preds, labels, blocks, block = {}, set(), {}, None
    for i, ln in enumerate(lines):
        m = re.match(r"^([\w.$-]+):(?:\s+; preds = (.*))?\s*$", ln)
        if m:
            block = m.group(1)
            labels.add(block)
            if m.group(2):
                preds[block] = [p.strip().lstrip("%") for p in m.group(2).split(",")]
            continue
        blocks[i] = block
    entry = next(iter(sorted({p for ps in preds.values() for p in ps} - labels)), "entry")
    blocks = {i: (b if b is not None else entry) for i, b in blocks.items()}
    reach, work = set(), [blocks.get(access_index)]
    while work:
        b = work.pop()
        if b in reach or b is None:
            continue
        reach.add(b)
        work.extend(preds.get(b, []))
    out = []
    for i, ln in enumerate(lines):
        if blocks.get(i) not in reach:
            continue
        m = re.match(r"^\s*br i1 (%[\w.$-]+), label %([\w.$-]+), label %([\w.$-]+)", ln)
        if m:
            out.append((i, m.group(1), (m.group(2) in reach) != (m.group(3) in reach)))
            continue
        m = re.match(r"^\s*switch \S+ (%[\w.$-]+), label %([\w.$-]+) \[", ln)
        if m:
            succ = [m.group(2)] + re.findall(r"label %([\w.$-]+)", ln[m.end():])
            j = i + 1
            while "]" not in ln[m.end():] and j < len(lines):      # the cases, one per line
                succ += re.findall(r"label %([\w.$-]+)", lines[j])
                if "]" in lines[j]:
                    break
                j += 1
            ins = {x in reach for x in succ}
            out.append((i, m.group(1), len(ins) == 2))
    return out


def slice_facts(target, carve, ll, lk, dbg, rep):
    """slice.analyse's reading of the access, and the lines and variables of the backward slice: the access, its
    address and index closure (slice.backward), and every branch that decides whether the access is reached, with
    the closure of its condition."""
    import slice as vp_slice
    fn = target.function
    frame = (target.report or {}).get("frame") or []
    cr = (carve.d.get("crash") if carve else None) or {}
    line = frame[3] if len(frame) > 3 else cr.get("line")
    write = (rep["access"]["kind"] == "WRITE")
    crash = target.path(os.path.join("task", "crash.txt"))
    if os.path.exists(crash) and line:
        rtext = read_text(crash)
        import local_rewrite
        col = local_rewrite.module_column(target.path(target.vulnerable), line, vp_slice.report_column(rtext, fn, line))
        line = vp_slice.at(line, col, vp_slice.report_size(rtext))
    names = [n[2:] if n.startswith("a_") else n for _, n in target.params]
    sl = vp_slice.analyse(ll, fn, line, write, names) if line else None
    if sl is None:
        return {"access": None, "lines": [], "vars": [], "guards": [], "origin": None, "index": None,
                "length": [], "calls": [], "oracle": oracle_line(target),
                "error": f"the slice found no access at line {line} in {fn}"}
    ssa = vp_slice.ssa_form(ll)
    params, lines, _types = vp_slice._function(ssa, fn)
    sdbg = Dbg(ssa)
    at = {i: sdbg.of(x) for i, x in enumerate(lines)}
    acc = vp_slice.crash_access(lines, {i: v[1] for i, v in at.items() if v}, line, write,
                                vp_slice.cols_of(lines, ssa))
    defs, _blocks = vp_slice._defs(lines)
    index_of = {}
    for i, x in enumerate(lines):
        m = re.match(r"^\s*(%[\w.$-]+) = ", x)
        if m:
            index_of[m.group(1)] = i
    pnames = dict(zip(params, sl.get("param_names") or names))
    seen, keep, guards = set(), set(), []
    if acc is not None:
        i_acc, _kind, ptr, _size = acc
        keep.add(i_acc)
        vp_slice.backward(defs, params, ptr, seen)
        for i_br, c, excludes in guards_of(lines, i_acc):
            if not excludes:
                continue
            d = vp_slice.backward(defs, params, c, seen)
            keep.add(i_br)
            rhs = re.sub(r",?\s*!dbg ![0-9]+", "", defs.get(c, ("", ""))[0])
            m = re.match(r"(?:icmp|fcmp) (\w+) ", rhs)
            guards.append({"line": lk.key(at[i_br]) if at.get(i_br) else None, "cond": rhs[:120],
                           "pred": m.group(1) if m else "", "constants": sorted(d["constants"])[:8],
                           "params": sorted(pnames.get(p, p) for p in d["params"]),
                           "calls": sorted({x[0] for x in d["calls"]}), "excludes": True})
    keep |= {index_of[v] for v in seen if v in index_of}
    out_lines = sorted({lk.key(at[i]) for i in keep if at.get(i)} - {None}, key=_line_order)
    lnames = vp_slice.local_names(lines, ssa)
    vars_ = {}
    for v in seen:
        if v in pnames:
            nm, kind = pnames[v], "param"
        elif v.startswith("@") and not v.startswith("@.str") and not v.startswith("@__"):
            nm, kind = v[1:], "global"
        elif v in lnames:
            nm, kind = lnames[v], "local"
        else:
            continue
        rec = vars_.setdefault(nm, {"name": nm, "kind": kind, "lines": set()})
        if v in index_of and lk.key(at.get(index_of[v])) is not None:
            rec["lines"].add(lk.key(at[index_of[v]]))
    return {"access": {"line": int(line), "column": getattr(line, "column", None), "kind": sl["access"]["kind"],
                       "write": sl["access"]["write"]},
            "lines": out_lines,
            "vars": sorted(({"name": r["name"], "kind": r["kind"], "lines": sorted(r["lines"], key=_line_order)}
                            for r in vars_.values()), key=lambda r: r["name"]),
            "guards": guards, "origin": sl["sink"]["origin"],
            "index": {"params": [pnames.get(p, p) for p in sl["sink"]["index_params"]],
                      "constants": sl["sink"]["index_constants"][:8], "loop": sl["sink"]["index_loop"]},
            "length": sl.get("length") or [], "calls": sl["input"]["calls"], "oracle": oracle_line(target)}


def oracle_line(target):
    env = getattr(target, "environment", None) or {}
    if not env:
        return None
    ck, dm, sk = env.get("checker") or {}, env.get("domain") or {}, env.get("sink") or {}
    if env.get("status") == "READY" and ck.get("reads"):
        return f"READY: {ck.get('reads')}; domain {dm.get('n')} bytes, {dm.get('rule')}"
    if env.get("status") == "READY":
        return f"READY: the object through {sk.get('origin')}, {sk.get('size')} bytes"
    return f"{env.get('status')}: {(env.get('reason') or '')[:300]}"


def _line_order(k):
    return (0, k, "") if isinstance(k, int) else (1, 0, str(k))


# ------------------------------------------------------------------ the patches
def candidate_names(target):
    """Every candidate of the task, the developer's included (synthesize.patches_text's listing)."""
    names = [c for c in (os.environ.get("VP_G_CANDIDATES") or os.environ.get("VP_CANDIDATES") or "").split(",")
             if c and c != "noop"]
    if not names:
        names = sorted(f[:-2] for f in os.listdir(target.directory)
                       if f.endswith(".c") and f not in ("vul.c", "noop.c") and not f.startswith("harness")
                       and f != os.path.basename(target.vulnerable))
    return [c for c in names if os.path.exists(target.path(c + ".c"))]


def diff_lines(diff, phys2log, lk):
    """The vulnerable lines a unified diff changes, and for an insertion the line it follows."""
    out, v = set(), 0
    for ln in diff.split("\n"):
        m = re.match(r"@@ -(\d+)(?:,(\d+))? \+\d+(?:,\d+)? @@", ln)
        if m:
            v = int(m.group(1)) - (0 if (m.group(2) or "1") != "0" else -1)
            continue
        if not v:
            continue                     # the file header, before the first hunk
        if ln.startswith("-"):
            out.add(v); v += 1
        elif ln.startswith("+"):
            out.add(max(v - 1, 1))
        elif ln.startswith(" "):
            v += 1
    keys = {lk.key(phys2log[p]) for p in out if p in phys2log}
    hdr = {lk.key(phys2log[p]) for p in phys2log if phys2log[p][0] == HEADER}
    return sorted(keys - hdr - {None}, key=_line_order)


_STR = re.compile(r"@\.str[.\d]*")


def _shapes(ll, g):
    import regiondiff as rd
    return [b.norm for b in rd.blocks_of_ll(ll, g)]


def fn_range(dbg, g, body, file):
    """[first, last] line of function g in `file`: its DISubprogram line through its last instruction's."""
    ls = [loc[1] for loc in (dbg.of(x) for x in body) if loc and same_file(loc[0], file)]
    sp = dbg.subprogram.get(g)
    if sp and sp[1] and same_file(sp[0], file):
        ls.append(sp[1])
    return (min(ls), max(ls)) if ls else None


def block_lines(dbg, lk, insns):
    return {lk.key(loc) for loc in (dbg.of(x) for x in insns) if loc} - {None}


def patch_facts(target, name, vul_ll, vdbg, lk, phys2log, tree, work):
    """One candidate: its diff, the functions it changes and the vulnerable lines its changed blocks map to."""
    import controldeps, regiondiff as rd
    vul_path, cnd_path = target.path(target.vulnerable), target.path(name + ".c")
    diff = "".join(difflib.unified_diff(read_text(vul_path).splitlines(True), read_text(cnd_path).splitlines(True),
                                        os.path.basename(vul_path), name + ".c", n=DIFF_CONTEXT))
    dl = diff_lines(diff, phys2log, lk)
    rec = {"name": name, "diff": diff, "diff_lines": dl, "impacted_lines": [], "impacted_functions": [],
           "outside_f": [], "depends_on": None, "method": "ir", "error": None}
    if not diff:
        return rec
    try:
        cnd_ll = compile_ir(target, cnd_path, os.path.join(work, f"cand_{name}.ll"))
    except RuntimeError as e:
        rec.update(method="text", impacted_lines=dl, error=str(e))
        return rec
    vm, cm = _STR.sub("@.str", vul_ll), _STR.sub("@.str", cnd_ll)
    vf, cf = functions_of(vul_ll), functions_of(cnd_ll)
    cdbg = Dbg(cnd_ll)
    # the module's own functions: a closure's or a header's is emitted only where something calls it
    own = lambda g: same_file((vdbg.subprogram.get(g) or cdbg.subprogram.get(g) or (None,))[0], lk.main)
    touched = set(dl)
    lines, funcs = set(), []
    for g in sorted(set(vf) | set(cf)):
        if g.startswith(RUNTIME_PREFIXES) or not own(g):
            continue
        if g in vf and g not in cf:
            ls = block_lines(vdbg, lk, vf[g])
            funcs.append({"name": g, "change": "removed", "in_f_tree": g in tree})
            lines |= ls
            continue
        if g in cf and g not in vf:
            funcs.append({"name": g, "change": "added", "in_f_tree": None})
            continue
        try:
            if _shapes(vm, g) == _shapes(cm, g):
                continue
        except ValueError:
            continue
        rng = fn_range(vdbg, g, vf[g], lk.main)
        if rng and not any(isinstance(t, int) and rng[0] - 1 <= t <= rng[1] + 1 for t in touched) \
                and not any(not isinstance(t, int) for t in touched):
            continue                     # differs only where the diff touches nothing (a shifted __LINE__)
        vb = rd.blocks_of_ll(vul_ll, g)
        idx = controldeps.delta_vul_blocks(vm, cm, g)
        ls = set()
        for i in idx:
            if i < len(vb):
                ls |= block_lines(vdbg, lk, vb[i].raw)
        funcs.append({"name": g, "change": "changed", "in_f_tree": g in tree, "blocks": idx})
        lines |= ls
    rec["impacted_functions"] = funcs
    rec["impacted_lines"] = sorted({x for x in lines if x is not None}, key=_line_order)
    outside = {f["name"] for f in funcs if f["in_f_tree"] is False}
    if outside:
        out_lines = set()
        for g in outside:
            if g in vf:
                out_lines |= block_lines(vdbg, lk, vf[g])
        rec["outside_f"] = sorted(set(rec["impacted_lines"]) & out_lines, key=_line_order)
    try:
        import patchdeps
        d = patchdeps.dependencies(vul_ll, cnd_ll, target.function, target.sink_arg or 0)
        if d is not None:
            rec["depends_on"] = {"needs": d["needs"], "pretty": d.get("pretty") or {},
                                 "calls": dict(d.get("calls") or {})}
    except Exception as e:                      # a reading the IR does not allow is recorded, not raised
        rec["depends_on"] = {"error": str(e)[:200]}
    return rec


# ------------------------------------------------------------------ objects
def objects_facts(carve, facts):
    """One entry per carved region and per block a recorded call returned, then "other"; counts from the census."""
    out = []
    if carve is not None:
        for rid in sorted(carve.regions):
            r = carve.regions[rid]
            out.append({"region": rid, "size": r.get("size"), "alloc_size": r.get("alloc_size"),
                        "alloc_kind": r.get("alloc_kind"), "role": r.get("role"),
                        "target": rid == carve.target_region})
        for bid in sorted(carve.blocks):
            b = carve.blocks[bid]
            out.append({"region": bid, "size": len(b["hex"]) // 2, "alloc_size": len(b["hex"]) // 2,
                        "alloc_kind": "call result", "role": f"returned by {b['callee']}", "target": False})
    out.append({"region": "other", "size": None, "alloc_size": None, "alloc_kind": None,
                "role": "memory outside the carve (F's locals, blocks F allocates)", "target": False})
    for o in out:
        # the reported access is the slice's and touches the target object, whatever reaches it
        o.update(accesses_on_poc=None, symbolic_offset_accesses_on_poc=None, writes_on_poc=None, sites=[],
                 on={"slice": True if o["target"] else "unknown", "patches": {}}, bound_recommended=None, why=None)
    return out


CENSUS_NOTE = "counts are lower bounds: input dependence found by flipping input bytes on the PoC run"


def recommender():
    """contract_synthesis/bounded.py's recommend(obj, facts) -> (bool, why), or None. Loaded by its path: common/ comes
    first on sys.path, so a plain `import bounded` would find a common/bounded.py first."""
    import importlib.util
    p = os.path.join(HERE, "bounded.py")
    if os.path.exists(p):
        spec = importlib.util.spec_from_file_location("vp_cs_bounded", p)
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        return getattr(m, "recommend", None)
    try:
        import bounded
        return getattr(bounded, "recommend", None)
    except ImportError:
        return None


def recommend(objects, facts):
    """bound_recommended and why per object, from contract_synthesis/bounded.py where present."""
    try:
        rec = recommender()
    except Exception:
        rec = None
    for o in objects:
        if rec is None:
            o["bound_recommended"], o["why"] = None, "no recommendation: contract_synthesis/bounded.py is not present"
            continue
        try:
            b, why = rec(o, facts)
            o["bound_recommended"] = bool(b)
            o["why"] = why + ("" if o.get("accesses_on_poc") is None else f" ({CENSUS_NOTE})")
        except Exception as e:
            o["bound_recommended"], o["why"] = None, f"bounded.recommend failed: {str(e)[:200]}"


# ------------------------------------------------------------------ the whole
def facts_dir(work):
    return os.path.join(work, FACTS_DIR)


def call_site_facts(target, ll, out):
    """Each callee F calls outside the analyzed code, tagged once per task: what its results reach in F (the
    forward counterpart of the slice, stubinfluence over F's SSA IR: vulnerability, functionality or none, with the
    evidence), its call lines, the results the PoC run recorded for it, and, only for an influencing callee with no
    recorded result, the values its definition's returns can take (calleefx, cached per callee)."""
    import time
    import slice as S
    import stubinfluence as SI
    import calleefx
    t0 = time.time()
    ssa = S.ssa_form(ll)
    locs = SI.dbg_lines(ssa)
    line = ((out.get("report") or {}).get("site") or {}).get("line")
    line = int(line) if line else None
    defined = set(functions_of(ll))
    _p, body, _t = S._function(ssa, target.function)
    callees = {}
    for ln in body or []:
        m = SI._CALL.search(ln)
        if m and not m.group(1).startswith(SI._SKIP) and m.group(1) not in defined and not m.group(1).startswith(("vp_", "klee_")):
            callees.setdefault(m.group(1), set()).add(SI._line(ln, locs))
    rec = {}
    for c in out.get("calls") or []:
        if isinstance(c.get("ret"), int):
            rec.setdefault(c["callee"], set()).add(c["ret"])
    sites = []
    for nm in sorted(callees):
        inf = SI.influence(ssa, target.function, nm, sink_line=line, locs=locs) or {"class": "unknown", "evidence": []}
        e = {"callee": nm, "lines": sorted(x for x in callees[nm] if x), "class": inf["class"],
             "evidence": inf.get("evidence", [])[:4], "out_params": inf.get("out_params", []),
             "recorded": sorted(rec.get(nm, ()))}
        if inf["class"] != "none" and not rec.get(nm):
            st = calleefx.static_effects_cached(target, nm)
            e["static_returns"] = (st.get("returns") or {}) if st.get("defined_in") else None
        sites.append(e)
    return {"sites": sites, "seconds": round(time.time() - t0, 2)}


def build_facts(target, work, *, harness=None, n=None, census=True):
    """facts.json and facts.md under <work>/facts; returns the dict. A part that cannot be read is recorded
    under "errors" with its reason, and its key keeps its shape."""
    import materialize, engine
    d = facts_dir(work)
    os.makedirs(d, exist_ok=True)
    errors = {}
    n = n or L.DEFAULT_N or (max(target.poc) if target.poc else None) or 2
    try:
        carve = materialize.Carve.load(target.directory) if os.path.exists(target.path("carve.json")) else None
    except Exception as e:
        carve, errors["carve"] = None, str(e)[:300]
    vul = target.path(target.vulnerable)
    ll = compile_ir(target, vul, os.path.join(d, "vul.ll"))
    vdbg = Dbg(ll)
    main = (vdbg.subprogram.get(target.function) or (None,))[0] or vul
    lk = Lines(main)
    phys2log, text = line_map(vul)
    out = {"format": "facts/v1", "target": target.name}
    out["report"] = report_facts(target, carve)
    out["f"] = f_facts(target, vdbg, ll, lk)
    out["poc"] = poc_facts(target, n, harness)
    out["carve"] = carve_facts(carve)
    out["calls"] = calls_facts(carve)
    try:
        out["slice"] = slice_facts(target, carve, ll, lk, vdbg, out["report"])
    except Exception as e:
        errors["slice"] = str(e)[:300]
        out["slice"] = {"access": None, "lines": [], "vars": [], "guards": [], "error": str(e)[:300]}
    tree = call_tree(ll, target.function)
    out["f"]["call_tree"] = sorted(f for f in tree if not f.startswith("shim_"))    # shim.h's routines are the engine's
    out["patches"] = []
    for c in candidate_names(target):
        try:
            out["patches"].append(patch_facts(target, c, ll, vdbg, lk, phys2log, tree, d))
        except Exception as e:
            errors["patch " + c] = str(e)[:300]
            out["patches"].append({"name": c, "diff": "", "diff_lines": [], "impacted_lines": [],
                                   "impacted_functions": [], "outside_f": [], "method": "none", "error": str(e)[:300]})
    calls_on(out)
    try:
        out["call_sites"] = call_site_facts(target, ll, out)
    except Exception as e:
        errors["call_sites"] = str(e)[:300]
        out["call_sites"] = {"sites": [], "error": str(e)[:300]}
    out["objects"] = objects_facts(carve, out)
    if census and harness and carve is not None:
        try:
            import census as cs
            out["census"] = cs.apply(target, carve, harness, n, out, d)
        except ImportError:
            out["census"] = None
        except Exception as e:
            errors["census"] = str(e)[:300]
            out["census"] = {"error": str(e)[:300]}
    if carve is not None:
        try:
            import census as cs
            out["on_static"] = cs.apply_static(target, carve, ll, out)
        except Exception as e:
            errors["on_static"] = str(e)[:300]
    recommend(out["objects"], out)
    out["lines_text"] = lines_text(out, text, lk)
    out["context"] = {"target": target.name, "targets_dir": os.environ.get("VP_TARGETS") or L.TARGETS, "n": n,
                      "synth": os.path.abspath(work), "rz": engine.RZ, "harness": harness,
                      "knobs": {k: os.environ[k] for k in KNOBS if os.environ.get(k)}}
    out["errors"] = errors
    with open(os.path.join(d, "facts.json"), "w") as fh:
        json.dump(out, fh, indent=1, default=_json_default)
        fh.write("\n")
    with open(os.path.join(d, "facts.md"), "w") as fh:
        fh.write(render_md(out))
    return json.loads(json.dumps(out, default=_json_default))


def _json_default(o):
    if isinstance(o, (set, frozenset)):
        return sorted(o, key=str)
    if isinstance(o, bytes):
        return o.hex()
    return str(o)


def lines_text(facts, text, lk):
    """The source text of every line facts.json names."""
    want = set(facts["slice"].get("lines") or [])
    if facts["slice"].get("access"):
        want.add(facts["slice"]["access"]["line"])
    for g in facts["slice"].get("guards") or []:
        if g.get("line") is not None:
            want.add(g["line"])
    for p in facts["patches"]:
        want |= set(p.get("impacted_lines") or []) | set(p.get("diff_lines") or [])
    for o in facts.get("objects") or []:
        want |= {s.get("line") for s in o.get("sites") or [] if s.get("line") is not None}
    out = {}
    for (f, ln), t in text.items():
        k = lk.key((f, ln))
        if k in want:
            out[str(k)] = t.rstrip()[:200]
    return out


def load(work):
    """facts.json of a synthesis directory, or None."""
    p = os.path.join(facts_dir(work), "facts.json")
    try:
        with open(p) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


# ------------------------------------------------------------------ facts.md
def _ls(lines, text, limit=40):
    out = []
    for k in list(lines)[:limit]:
        out.append(f"    {k:>6}  {text.get(str(k), '')}")
    if len(lines) > limit:
        out.append(f"    ... and {len(lines) - limit} more")
    return out


def render_md(f):
    """The agent's reading of facts.json."""
    t = f.get("lines_text") or {}
    r, fn, sl = f["report"], f["f"], f["slice"]
    o = [f"# Facts: {f['target']}", ""]
    o.append("## The crash")
    site = r["site"]
    o.append(f"{r['class']}: {r['access']['kind']} of {r['access']['size']} byte(s) at {site.get('file')}:"
             f"{site.get('line')}" + (f":{site['column']}" if site.get("column") else "")
             + f" in {site.get('function')}.")
    ob = r.get("object") or {}
    o.append(f"Object: {ob.get('kind')} {ob.get('size')} bytes" + (f" ({ob['name']})" if ob.get("name") else "")
             + (f", the access {ob['at'].get('bytes')} byte(s) to the {ob['at'].get('side')}" if ob.get("at") else "")
             + (f"; allocated at {', '.join(ob['allocated_at'])}" if ob.get("allocated_at") else "") + ".")
    o += ["", "## F, the function under test",
          f"{fn['name']} in {fn['file']}, lines {fn['lines'][0]}-{fn['lines'][1]}. Its call tree in the module: "
          + (", ".join(fn.get("call_tree") or []) or "-") + "."]
    p = f["poc"]
    o += ["", "## The PoC",
          f"{p['n']}-byte input {p['input']} ({p.get('input_from')}). Input locations: "
          + (json.dumps(p["input_locations"])[:800] if p.get("input_locations") else "not placed yet") + "."]
    c = f["carve"]
    o += ["", "## The carve (the state at F's entry on the PoC run)",
          f"Target region {c['target_region']}. carve.json: {c.get('file')}"]
    for g in c["regions"]:
        o.append(f"- region {g['id']}: {g.get('role')}, {g.get('size')} bytes ({g.get('alloc_kind')}"
                 + (f", global {g['global_name']}" if g.get("global_name") else "")
                 + (", truncated" if g.get("truncated") else "") + ")")
    if c["pointers"]:
        o.append("Pointer words: " + ", ".join(
            (f"r{x['region']}+{x['off']}->r{x['to_region']}+{x['to_off']}" if "to_region" in x
             else f"r{x['region']}+{x['off']}={x.get('function')}") for x in c["pointers"][:40]))
    if c["frontier"]:
        o.append("Frontier: " + ", ".join(f"r{x['region']}+{x['off']} ({x['kind']})" for x in c["frontier"][:40]))
    if c.get("args"):
        o.append("Arguments: " + ", ".join(
            f"{a.get('index')} {a.get('name')}=" + (f"r{a['to_region']}+{a.get('to_off', 0)}" if a.get("kind") == "ptr"
                                                    else str(a.get("value"))) for a in c["args"]))
    cs = (f.get("call_sites") or {}).get("sites") or []
    if cs:
        o.append("")
        o.append("## Calls outside the analyzed code: what their results reach (stub plan)")
        for x in cs[:40]:
            ev = "; ".join(x.get("evidence") or [])
            more = []
            if x.get("recorded"):
                more.append(f"recorded returns {x['recorded']}")
            if x.get("static_returns"):
                r = x["static_returns"]
                more.append(f"its definition returns {r.get('values')}" + (" and values it cannot place" if r.get("open") else ""))
            if x.get("out_params"):
                more.append("writes locals F reads later: " + ", ".join(str(p.get("local")) for p in x["out_params"]))
            o.append(f"- {x['callee']} (line(s) {', '.join(map(str, x.get('lines') or []))}): {x['class']}"
                     + (f": {ev}" if ev else "") + (f" ({'; '.join(more)})" if more else ""))
    if f["calls"]:
        o += ["", "## The calls F made on the PoC run (recorded)"]
        for x in f["calls"][:40]:
            o.append(f"- {x['callee']} #{x['seq']} at line {x.get('line')}: ret {x.get('ret') or '-'}"
                     + (f", called with " + ", ".join(f"arg {k} = {v}" for k, v in sorted(x["args"].items(),
                                                                                    key=lambda kv: int(kv[0])))
                        if x.get("args") else "")
                     + (f", {len(x['writes'])} write(s)" if x["writes"] else "")
                     + (f", returned a {x['block_bytes']}-byte block" if x.get("block_bytes") else "")
                     + "; on the slice: " + str((x.get("on") or {}).get("slice")))
    o += ["", "## The slice of the access"]
    if sl.get("error"):
        o.append(sl["error"])
    else:
        a = sl["access"]
        o.append(f"The access: a {a['kind']} ({'write' if a['write'] else 'read'}) at line {a['line']}"
                 + (f", column {a['column']}" if a.get("column") else "") + f"; it goes through {sl.get('origin')}.")
        o.append(f"Index: params {sl['index']['params']}, constants {sl['index']['constants']}, "
                 f"loop {sl['index']['loop']}; calls on the slice: {', '.join(sl.get('calls') or []) or '-'}.")
        o.append("Lines:")
        o += _ls(sl["lines"], t)
        o.append("Variables: " + ", ".join(f"{v['name']} ({v['kind']})" for v in sl["vars"]))
        for g in sl["guards"]:
            o.append(f"- guard at line {g['line']}: {g.get('cond')} (constants {g.get('constants')}"
                     + (", decides whether the access is reached" if g.get("excludes") else "") + ")")
        if sl.get("oracle"):
            o.append(f"Checker and domain: {sl['oracle']}")
    o += ["", "## The patches (every candidate, the developer's included)",
          "Impacted lines are the vulnerable lines of the blocks each patch changes (an insertion counts at the "
          "block it is entered from). Lines outside F's call tree are outside the contract's scope."]
    for pt in f["patches"]:
        o.append(f"### {pt['name']}")
        if pt.get("error"):
            o.append(f"(the IR could not be read: {pt['error']}; impacted lines from the diff)")
        o.append("Functions: " + (", ".join(f"{x['name']} ({x['change']}"
                                            + (", outside F's call tree" if x.get("in_f_tree") is False else "") + ")"
                                            for x in pt["impacted_functions"]) or "-"))
        o.append("Diff lines:")
        o += _ls(pt["diff_lines"], t, 20)
        o.append("Impacted lines:")
        o += _ls(pt["impacted_lines"], t, 40)
        if pt.get("outside_f"):
            o.append("Outside F's call tree: " + ", ".join(map(str, pt["outside_f"])))
        dep = pt.get("depends_on") or {}
        if dep.get("needs"):
            o.append("The changed code also reads or writes: " + ", ".join(
                f"{dep['pretty'].get(x)} ({x})" if dep.get("pretty", {}).get(x) else x for x in dep["needs"]))
        dtext = pt["diff"][:MD_DIFF_BUDGET] + ("\n... (cut)\n" if len(pt["diff"]) > MD_DIFF_BUDGET else "")
        o += ["```diff", dtext.rstrip("\n"), "```"]
    o += ["", "## The objects"]
    for ob in f["objects"]:
        cnt = ("not measured" if ob.get("accesses_on_poc") is None else
               f"{ob['accesses_on_poc']} access(es) on the PoC run, {ob['symbolic_offset_accesses_on_poc']} at an "
               f"offset that follows the input, {ob['writes_on_poc']} write(s) that follow the input")
        o.append(f"- {ob['region']}: {ob.get('size')} bytes, {ob.get('alloc_kind')}, {ob.get('role')}"
                 + (" (the target object)" if ob.get("target") else "") + f"; {cnt}; on the slice: "
                 f"{ob['on'].get('slice')}" + (f"; bound recommended: {ob['bound_recommended']}"
                                                if ob.get("bound_recommended") is not None else "")
                 + (f" ({ob['why']})" if ob.get("why") else ""))
        for s in (ob.get("sites") or [])[:8]:
            o.append(f"    line {s.get('line')}: {s.get('count')} access(es) that follow the input")
    if f.get("errors"):
        o += ["", "## Not read", *[f"- {k}: {v}" for k, v in f["errors"].items()]]
    text = "\n".join(o) + "\n"
    return text[:MD_BUDGET] + ("\n... (cut)\n" if len(text) > MD_BUDGET else "")


def main():
    import argparse
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("target")
    ap.add_argument("work")
    ap.add_argument("--harness")
    ap.add_argument("--n", type=int)
    a = ap.parse_args()
    import targetspec
    t = targetspec.TARGETS[a.target]
    f = build_facts(t, a.work, harness=a.harness, n=a.n)
    print(f"facts: {os.path.join(facts_dir(a.work), 'facts.json')} ({len(json.dumps(f))} bytes), "
          f"slice {len(f['slice'].get('lines') or [])} line(s), {len(f['patches'])} patch(es)"
          + (f"; not read: {', '.join(f['errors'])}" if f.get("errors") else ""))


if __name__ == "__main__":
    main()
