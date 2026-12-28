"""controldeps.py -- the changed region in the vulnerable version, and what decides reaching it.

Reads a candidate (engine side, for the impact extension C); never used by C_vul's derivation.
Pure text over LLVM IR: blocks are taken by position, which mem2reg keeps, so a block index of
the plain module is the same block in its SSA form.
"""
from __future__ import annotations
import re

import regiondiff as rd

_LABEL = re.compile(r"^([\w.$-]+):")
_LBLREF = re.compile(r"label\s+%([\w.$-]+)")
_VAR = re.compile(r"%[\w.$-]+")
_LOAD = re.compile(r"^load (?:volatile )?([^,]+), \S+\*? (%[\w.$-]+|@[\w.$-]+)")
_DBG = re.compile(r",?\s*!dbg ![0-9]+")


def blocks(lines):
    """[(label, [lines])] of one function body, the unlabeled entry first."""
    out, label, cur = [], "entry", []
    for ln in lines:
        m = _LABEL.match(ln.strip())
        if m and not ln.strip().startswith("%"):
            out.append((label, cur))
            label, cur = m.group(1), []
            continue
        if ln.strip():
            cur.append(ln.strip())
    out.append((label, cur))
    # clang's first block carries no label; one that does is not preceded by an empty entry
    return [b for i, b in enumerate(out) if i or b[1]]


def successors(bl):
    """Block index -> successor indices, from every `label %x` in the block."""
    pos = {lab: i for i, (lab, _) in enumerate(bl)}
    return [sorted({pos[m] for ln in body for m in _LBLREF.findall(ln) if m in pos})
            for _, body in bl]


def delta_vul_blocks(vul_ll, cnd_ll, fn):
    """Indices of the vulnerable function's blocks the change maps to: the blocks it removes or
    rewrites, and for an added block the aligned vulnerable block it is entered from."""
    vb, pb = rd.blocks_of_ll(vul_ll, fn), rd.blocks_of_ll(cnd_ll, fn)
    pairs = rd._lcs_align(vb, pb)
    v_of = {j: i for i, j in pairs}
    out = {i for i in range(len(vb)) if i not in {a for a, _ in pairs}}
    psucc = successors([(b.label.lstrip("%"), b.raw) for b in pb])
    preds = {}
    for j, ss in enumerate(psucc):
        for s in ss:
            preds.setdefault(s, set()).add(j)
    for j in range(len(pb)):
        if j in v_of:
            continue
        seen, todo = set(), [j]
        while todo:                          # back through added blocks to an aligned one
            k = todo.pop()
            for q in preds.get(k, ()):
                if q in seen:
                    continue
                seen.add(q)
                if q in v_of:
                    out.add(v_of[q])
                else:
                    todo.append(q)
    return sorted(out)


def deciding_branches(bl, delta):
    """[(block index, condition value)] of the branches with one successor that can reach the
    changed region and one that cannot, so the condition decides whether it runs, and of the
    branches inside the changed region, which decide what of it runs."""
    succ = successors(bl)
    reach = set(delta)
    changed = True
    while changed:                           # the blocks from which some changed block is reachable
        changed = False
        for i, ss in enumerate(succ):
            if i not in reach and any(s in reach for s in ss):
                reach.add(i)
                changed = True
    out = []
    for i, ss in enumerate(succ):
        if len(ss) < 2 or (i not in delta and (not any(s in reach for s in ss)
                                               or all(s in reach for s in ss))):
            continue
        term = next((ln for ln in reversed(bl[i][1]) if ln.startswith(("br ", "switch "))), "")
        m = re.match(r"(?:br i1|switch \S+) (%[\w.$-]+),", term)
        if m:
            out.append((i, m.group(1)))
    return out


def condition_loads(defs, v, params=(), depth=64):
    """(loads, params): the (type, pointer) loads and the parameters condition `v` is computed
    from, through arithmetic, casts, compares, selects and phis; a call's result ends the walk."""
    loads, ps, seen, todo = [], [], set(), [v]
    while todo and len(seen) < depth * 8:
        x = todo.pop()
        if x in seen:
            continue
        seen.add(x)
        if x in params:
            ps.append(x)
            continue
        rhs = _DBG.sub("", defs.get(x, ""))
        if not rhs or rhs.startswith(("call ", "tail call ", "invoke ")):
            continue
        m = _LOAD.match(rhs)
        if m:
            loads.append((m.group(1).strip(), m.group(2)))
            continue
        if rhs.startswith("phi "):
            todo += [_VAR.findall(e)[0] for e in re.findall(r"\[\s*([^,\]]+),", rhs)
                     if _VAR.findall(e)]
            continue
        todo += _VAR.findall(rhs)
    return loads, ps


def added_blocks(vul_ll, cnd_ll, fn):
    """Indices of the candidate function's blocks the alignment leaves unmatched."""
    vb, pb = rd.blocks_of_ll(vul_ll, fn), rd.blocks_of_ll(cnd_ll, fn)
    matched = {j for _, j in rd._lcs_align(vb, pb)}
    return [j for j in range(len(pb)) if j not in matched]


def removed_blocks(vul_ll, cnd_ll, fn):
    """Indices of the vulnerable function's blocks the alignment leaves unmatched."""
    vb, pb = rd.blocks_of_ll(vul_ll, fn), rd.blocks_of_ll(cnd_ll, fn)
    matched = {i for i, _ in rd._lcs_align(vb, pb)}
    return [i for i in range(len(vb)) if i not in matched]


def compares(bl, idx):
    """(lhs, rhs) operands of every integer compare in the blocks `idx`."""
    out = []
    for i in idx:
        for ln in bl[i][1] if i < len(bl) else ():
            m = re.match(r"%[\w.$-]+ = icmp \w+ i\d+ (%[\w.$-]+|-?\d+), (%[\w.$-]+|-?\d+)", ln)
            if m:
                out.append((m.group(1), m.group(2)))
    return out


_GDEF = re.compile(r"^(@[\w.$-]+) = ([\w ]*?)(?:global|constant) ([^,]+?)(?:,|$| zeroinitializer| \d)", re.M)
_STRUCT = re.compile(r"^(%struct\.[\w.$-]+) = type (.+)$", re.M)


def introduced_variables(vul_ll, cnd_ll, fn):
    """What the candidate brings that the vulnerable version has no counterpart for: globals its
    function uses that the vulnerable module does not define (whether the function reads them,
    writes them, and their linkage), and structs whose layout it changes."""
    body = rd._func_body(cnd_ll, fn)
    vg = {m.group(1) for m in _GDEF.finditer(vul_ll)}
    out = []
    for m in _GDEF.finditer(cnd_ll):
        g, pre, ty = m.group(1), m.group(2), m.group(3).strip()
        if g in vg or g.startswith("@.") or not re.search(re.escape(g) + r"\b", body):
            continue
        out.append({"kind": "global", "name": g[1:], "type": ty,
                    "linkage": "internal" if re.search(r"\b(internal|private)\b", pre) else "external",
                    "reads": bool(re.search(r"load [^\n]*" + re.escape(g) + r"\b", body)),
                    "writes": bool(re.search(r"store [^\n]*" + re.escape(g) + r"\b", body))})
    vs = dict(_STRUCT.findall(vul_ll))
    out += [{"kind": "struct", "name": n[len("%struct."):], "type": t.strip()}
            for n, t in _STRUCT.findall(cnd_ll) if n in vs and vs[n] != t and n in body]
    return out


def block_loads(bl, idx):
    """(type, pointer) of every load in the blocks `idx`: what that code reads."""
    out = []
    for i in idx:
        for ln in bl[i][1] if i < len(bl) else ():
            m = re.match(r"%[\w.$-]+ = " + _LOAD.pattern[1:], _DBG.sub("", ln))
            if m:
                out.append((m.group(1).strip(), m.group(2)))
    return out


_SKIP_CALLS = ("llvm.", "__sanitizer", "vp_", "vp__", "klee_")


def delta_operations(bl, idx):
    """The operations of the blocks `idx` that slicing starts from, as (kind, ...):
    ("branch", cond), ("load", type, ptr), ("store", value, ptr), ("call", callee, [args])."""
    out = []
    for i in idx:
        for ln in bl[i][1] if i < len(bl) else ():
            ln = _DBG.sub("", ln)
            m = re.match(r"(?:br i1|switch \S+) (%[\w.$-]+),", ln)
            if m:
                out.append(("branch", m.group(1)))
                continue
            m = re.match(r"%[\w.$-]+ = " + _LOAD.pattern[1:], ln)
            if m:
                out.append(("load", m.group(1).strip(), m.group(2)))
                continue
            m = re.match(r"store (?:volatile )?\S+ (%[\w.$-]+|-?\d+|\w+), \S+\*? (%[\w.$-]+|@[\w.$-]+)", ln)
            if m:
                out.append(("store", m.group(1), m.group(2)))
                continue
            m = re.search(r"call [^@]*@([\w.$]+)\((.*)\)", ln)
            if m and not m.group(1).startswith(_SKIP_CALLS):
                out.append(("call", m.group(1), _VAR.findall(m.group(2))))
    return out


def pointer_params(defs, v, params, depth=32):
    """The parameters pointer `v` is derived from, through geps, casts, phis and selects; a
    load ends the walk (a pointer read from memory)."""
    out, seen, todo = set(), set(), [v]
    while todo and len(seen) < depth * 8:
        x = todo.pop()
        if x in seen:
            continue
        seen.add(x)
        if x in params:
            out.add(x)
            continue
        rhs = _DBG.sub("", defs.get(x, ""))
        if not rhs or _LOAD.match(rhs) or rhs.startswith(("call ", "alloca ")):
            continue
        if rhs.startswith("phi "):
            todo += [_VAR.findall(e)[0] for e in re.findall(r"\[\s*([^,\]]+),", rhs) if _VAR.findall(e)]
            continue
        todo += [t for t in _VAR.findall(rhs) if not t.startswith("%struct.")]
    return out


def used_before_defined(cnd_ll, fn, name):
    """Whether the function's first access to global `name`, in text order, is a read."""
    for ln in rd._func_body(cnd_ll, fn).split("\n"):
        if re.search(r"@" + re.escape(name) + r"\b", ln):
            return bool(re.search(r"\bload\b", ln))
    return False
