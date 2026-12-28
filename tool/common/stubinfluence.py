"""stubinfluence.py -- what a stubbed callee's results reach in F, for the stub plan's tool check.

Forward data dependence over F's SSA IR (slice.ssa_form) from every call to the callee: its return value and
the locals it writes through pointer arguments. The callee influences the vulnerability when its results reach
the vulnerable statement or a branch that decides reaching it; the functionality when they reach any other
branch, F's return, a store to memory that outlives F, or an argument of another call; otherwise nothing.
Flow-insensitive and intraprocedural: a value is tainted if any of its operands is. Pure text over LLVM IR.
"""
from __future__ import annotations
import re

import controldeps as cd
import slice as S

_DEF = re.compile(r"^(%[\w.$-]+) = (.*)$")
_VAR = re.compile(r"%[\w.$-]+")
_DBGREF = re.compile(r"!dbg (![0-9]+)")
_LOC = re.compile(r"^(![0-9]+) = !DILocation\(line: (\d+)", re.M)
_CALL = re.compile(r"\bcall\b[^@]*@([\w.$-]+)\s*\(")
_SKIP = ("llvm.dbg.", "llvm.lifetime.")


def dbg_lines(ll):
    """!dbg id -> source line."""
    return {m.group(1): int(m.group(2)) for m in _LOC.finditer(ll)}


def _line(ln, locs):
    m = _DBGREF.search(ln)
    return locs.get(m.group(1)) if m else None


def _strip_dbg(ln):
    return re.sub(r",?\s*!(?:dbg|tbaa|range|nonnull)\s+![0-9]+", "", ln)


def _call_args(ln):
    """The argument operands of a call line, as text."""
    m = _CALL.search(ln)
    if not m:
        return []
    i, depth, cur, out = m.end(), 1, "", []
    while i < len(ln) and depth:
        ch = ln[i]
        depth += (ch in "([{<") - (ch in ")]}>")
        if depth == 0:
            break
        if ch == "," and depth == 1:
            out.append(cur)
            cur = ""
        else:
            cur += ch
        i += 1
    return out + ([cur] if cur.strip() else [])


def _root(defs, v, depth=0):
    """The base a pointer value is computed from, through getelementptr and casts (not through loads)."""
    while depth < 64 and v in defs:
        rhs = defs[v]
        m = re.match(r"(?:getelementptr(?: inbounds)?)\s+(.*)$", rhs)
        if m:
            parts = S._split_top(m.group(1))
            if len(parts) > 1:
                v = S._value(parts[1])
                depth += 1
                continue
        m = re.match(r"(?:bitcast|addrspacecast)\s+\S.*?\s(%[\w.$-]+)\s+to\b", rhs)
        if m:
            v = m.group(1)
            depth += 1
            continue
        break
    return v


def influence(ssa, fn, callee, sink_line=None, locs=None):
    """{"class": "vulnerability"|"functionality"|"none", "evidence": [...], "out_params": [...],
    "calls": int}, or None when F is not in the IR. out_params lists each pointer argument that points into a
    local of F which F reads after the call: {"arg": k, "local": name}."""
    params, lines, _ = S._function(ssa, fn)
    if lines is None:
        return None
    locs = locs if locs is not None else dbg_lines(ssa)
    names = S.local_names(lines, ssa)
    bl = cd.blocks(lines)
    defs = {}
    for _, body in bl:
        for ln in body:
            m = _DEF.match(ln)
            if m:
                defs[m.group(1)] = m.group(2)
    values, mem, out_params, calls = set(), set(), [], 0
    for _, body in bl:
        for ln in body:
            m = _CALL.search(ln)
            if not m or m.group(1) != callee:
                continue
            calls += 1
            d = _DEF.match(ln)
            if d:
                values.add(d.group(1))
            for k, a in enumerate(_call_args(ln)):
                v = S._value(a)
                if not v.startswith("%"):
                    continue
                r = _root(defs, v)
                if defs.get(r, "").startswith("alloca"):
                    mem.add(r)
                    out_params.append({"arg": k, "local": names.get(r, r), "root": r})
    if not calls:
        return {"class": "none", "evidence": [], "out_params": [], "calls": 0}
    branches, observable, at_sink, at_addr = {}, [], [], []
    changed = True
    while changed:
        changed = False
        for i, (_, body) in enumerate(bl):
            for ln in body:
                x = _strip_dbg(ln)
                m = _CALL.search(x)
                if m and m.group(1).startswith(_SKIP):
                    continue
                if m and m.group(1) == callee:
                    continue
                d = _DEF.match(x)
                if d and d.group(1) not in values:
                    rhs = d.group(2)
                    hit = False
                    if rhs.startswith("load "):
                        parts = S._split_top(rhs[5:])
                        addr = S._value(parts[1]) if len(parts) > 1 else ""
                        hit = _root(defs, addr) in mem or addr in values
                    hit = hit or any(v in values for v in _VAR.findall(rhs))
                    if hit:
                        values.add(d.group(1))
                        changed = True
                if x.startswith("store "):
                    parts = S._split_top(x[6:])
                    if len(parts) > 1:
                        v, p = S._value(parts[0]), S._value(parts[1])
                        if v in values:
                            r = _root(defs, p)
                            if defs.get(r, "").startswith("alloca"):
                                if r not in mem:
                                    mem.add(r)
                                    changed = True
    for i, (_, body) in enumerate(bl):
        for ln in body:
            x = _strip_dbg(ln)
            L = _line(ln, locs)
            used = [v for v in _VAR.findall(x.split("=", 1)[-1] if _DEF.match(x) else x) if v in values]
            if x.startswith(("br i1 ", "switch ")):
                c = re.match(r"(?:br i1|switch \S+) (%[\w.$-]+),", x)
                if c and c.group(1) in values:
                    branches[i] = L
            if sink_line is not None and L == sink_line and used:
                at_sink.append(L)
                # the address of a load or store on the vulnerable line: where the access lands, not what it reads
                rhs = x.split("=", 1)[-1].strip() if _DEF.match(x) else x
                if rhs.startswith("load "):
                    parts = S._split_top(rhs[5:])
                    if len(parts) > 1 and S._value(parts[1]) in values:
                        at_addr.append(L)
                elif x.startswith("store "):
                    parts = S._split_top(x[6:])
                    if len(parts) > 1 and S._value(parts[1]) in values:
                        at_addr.append(L)
            if x.startswith("ret ") and used:
                observable.append(f"line {L}: {fn}'s return value")
            if x.startswith("store "):
                parts = S._split_top(x[6:])
                if len(parts) > 1 and S._value(parts[0]) in values:
                    r = _root(defs, S._value(parts[1]))
                    if not defs.get(r, "").startswith("alloca"):
                        observable.append(f"line {L}: a store to memory that outlives {fn}")
            m = _CALL.search(x)
            if m and not m.group(1).startswith(_SKIP) and m.group(1) != callee and used:
                observable.append(f"line {L}: an argument of the call to {m.group(1)}")
    deciding = set()
    if sink_line is not None:
        delta = {i for i, (_, body) in enumerate(bl) if any(_line(ln, locs) == sink_line for ln in body)}
        deciding = _deciding(bl, delta) if delta else set()
    later = {r for r in mem if any(_root(defs, S._value(S._split_top(defs[v][5:])[1])) == r
                                    for v in defs if defs[v].startswith("load ")
                                    and len(S._split_top(defs[v][5:])) > 1)}
    outs = [{"arg": o["arg"], "local": o["local"]} for o in out_params if o["root"] in later]
    vul = [f"line {branches[i]}: a branch that decides reaching the vulnerable statement" for i in branches
           if i in deciding] + [f"line {L}: the vulnerable statement" for L in sorted(set(at_sink))]
    fun = [f"line {L}: a branch" for i, L in branches.items() if i not in deciding] + observable
    cls = "vulnerability" if vul else ("functionality" if fun else "none")
    ev = vul + fun
    seen = []
    for e in ev:
        if e not in seen:
            seen.append(e)
    # decides: the results reach a branch that decides reaching the vulnerable statement, or the address it accesses
    return {"class": cls, "evidence": seen[:12], "out_params": outs, "calls": calls,
            "decides": bool(at_addr) or any(i in deciding for i in branches), "address": sorted(set(at_addr))}


def _deciding(bl, delta):
    """Block indices of the branches with one successor that can reach a block of delta and one that cannot
    (controldeps.deciding_branches without its branches inside delta, which decide what of it runs)."""
    succ = cd.successors(bl)
    reach, grew = set(delta), True
    while grew:
        grew = False
        for i, ss in enumerate(succ):
            if i not in reach and any(x in reach for x in ss):
                reach.add(i)
                grew = True
    return {i for i, ss in enumerate(succ) if len(ss) > 1 and any(x in reach for x in ss)
            and not all(x in reach for x in ss)}
