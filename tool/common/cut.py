"""cut.py -- where a candidate's impact can end, and the probes that test it on each path.

A cut point is a pair of aligned blocks of F, one per version, from which no changed block
of either version is reachable, after which the two versions are the same code, block for
block and edge for edge, and whose code reads nothing from before the cut but F's parameters
and its paired locals. The remainder is then a function of the state at the cut. The
candidate's run takes a snapshot there; the vulnerable version's run compares its own state
at the same point and stops when they are equal (runtime/vp_undolog.c). A path whose states
differ is a candidate for nonequivalence and runs on to F's return.

    cut_points(vul_ll, cnd_ll, fn) -> [(id, vul_label, cnd_label)]
    splice(ll, fn, points, variant, slots) -> ll
"""
from __future__ import annotations
import re
import regiondiff as rd

_BR = re.compile(r'label\s+%([\w.\-]+)')
_PHI = re.compile(r'^\s*%[\w.\-]+\s*=\s*phi\b')
_ALLOCA = re.compile(r'^\s*(%[\w.\-]+)\s*=\s*alloca\s+([^,]+?)\s*(?:,|$)')


def _blocks(ll, fn):
    return rd._split_blocks(rd._func_body(ll, fn))


def _reach_changed(blocks, changed):
    """Indices of blocks from which a changed block is reachable (the changed ones included)."""
    idx = {lab: i for i, (lab, _) in enumerate(blocks)}
    succ = []
    for _lab, ins in blocks:
        # every branch target in the block: a switch lists its cases over several lines
        succ.append({idx[t] for line in ins for t in _BR.findall(line) if t in idx})
    reach = set(changed)
    grew = True
    while grew:
        grew = False
        for i, s in enumerate(succ):
            if i not in reach and s & reach:
                reach.add(i)
                grew = True
    return reach


def _succ_lists(blocks):
    """Each block's branch targets as indices, in the order its terminator names them."""
    idx = {lab: i for i, (lab, _) in enumerate(blocks)}
    return [[idx[t] for line in ins for t in _BR.findall(line) if t in idx] for _lab, ins in blocks]


def _same_remainder(i, j, mp, sv, sp):
    """Whether everything reachable from vulnerable block i corresponds, block for block and
    edge for edge, to everything reachable from candidate block j under the matching."""
    seen, work = set(), [(i, j)]
    while work:
        u, w = work.pop()
        if u in seen:
            continue
        if mp.get(u) != w or len(sv[u]) != len(sp[w]):
            return False
        seen.add(u)
        for a, b in zip(sv[u], sp[w]):
            if mp.get(a) != b:
                return False
            work.append((a, b))
    return True


_CALLS = re.compile(r'\bcall\b[^@]*@(?!llvm\.|vp_|klee_|__sanitizer)([\w.$]+)\(')


def _worth_it(i, sv, blocks):
    """Whether the code after vulnerable block i holds a loop or a call: where stopping saves
    more than the snapshot and the access log cost."""
    seen, work, order = set(), [i], {}
    while work:
        u = work.pop()
        if u in seen:
            continue
        seen.add(u)
        work.extend(sv[u])
    for u in seen:
        if any(_CALLS.search(line) for line in blocks[u][1]):
            return True
        if any(v in seen and v <= u for v in sv[u]):        # a back edge inside the remainder
            return True
    return False


_DEF = re.compile(r'^\s*(%[\w.\-]+)\s*=')
_USE = re.compile(r'(?<!label )(%[\w.\-]+)')


def _reach(i, succ):
    seen, work = set(), [i]
    while work:
        u = work.pop()
        if u not in seen:
            seen.add(u)
            work.extend(succ[u])
    return seen


def _self_contained(rem, blocks, params, slots, foreign, types=frozenset()):
    """Whether the code in `rem` uses, of the values defined outside it, only F's parameters and
    its locals' slots (whose contents the cut compares), and no local of `foreign` (a slot only
    one version has, whose contents the cut cannot compare)."""
    defined = {m.group(1) for u in rem for line in blocks[u][1] for m in [_DEF.match(line)] if m}
    labels = {"%" + blocks[u][0] for u in range(len(blocks))}
    for u in rem:
        for line in blocks[u][1]:
            for v in _USE.findall(line):
                if v in defined or v in params or v in labels or v in types:
                    continue
                if v in foreign or v not in slots:
                    return False
    return True


def _params(ll, fn):
    m = re.search(r'^define\b[^\n]*@' + re.escape(fn) + r'\s*\(([^)]*)\)', ll, re.M)
    return set(re.findall(r'(%[\w.\-]+)', m.group(1))) if m else set()


def cut_points(vul_ll, cnd_ll, fn):
    """Aligned block pairs from which no changed block of either version is reachable, the
    entry and blocks opening with a phi aside (the vulnerable side is split there)."""
    vb, pb = _blocks(vul_ll, fn), _blocks(cnd_ll, fn)
    diff = rd.region(vul_ll, cnd_ll, fn)
    mv = {i for i, _ in diff.matched}
    mp = {j for _, j in diff.matched}
    rv = _reach_changed(vb, [i for i in range(len(vb)) if i not in mv])
    rp = _reach_changed(pb, [j for j in range(len(pb)) if j not in mp])
    mpair = dict(diff.matched)
    sv, sp = _succ_lists(vb), _succ_lists(pb)
    paired, cnd_own, vul_own = paired_slots(vul_ll, cnd_ll, fn)
    vslots = {a[0] for _k, a, _b in paired}
    pslots = {b[0] for _k, _a, b in paired}
    vown, pown = {r for r, _t in vul_own}, {r for r, _t in cnd_own}
    vpar, ppar = _params(vul_ll, fn), _params(cnd_ll, fn)
    vty = set(re.findall(r'^(%[\w.\-]+) = type\b', vul_ll, re.M))
    pty = set(re.findall(r'^(%[\w.\-]+) = type\b', cnd_ll, re.M))
    out = []
    for i, j in diff.matched:
        if i == 0 or j == 0 or i in rv or j in rp or i >= len(vb) or j >= len(pb):
            continue
        # the code after the cut must be the same code: shape alone can pair a fall-through
        # with a jump elsewhere (a goto the candidate added)
        if not _same_remainder(i, j, mpair, sv, sp):
            continue
        if not _worth_it(i, sv, vb):
            continue
        # what the remainder reads from before the cut must be state the cut compares
        if not (_self_contained(_reach(i, sv), vb, vpar, vslots, vown, vty)
                and _self_contained(_reach(j, sp), pb, ppar, pslots, pown, pty)):
            continue
        if vb[i][1] and _PHI.match(vb[i][1][0]):
            continue
        out.append((len(out), vb[i][0], pb[j][0]))
    return out


def slots(ll, fn):
    """{name: (slot, type)} of F's locals: those declared once by their source name, read off
    llvm.dbg.declare, and the unnamed ones (the return value's slot, say) by order and type."""
    body = rd._func_body(ll, fn)
    named = rd._named_slots(ll, body)
    allocas = [(m.group(1), m.group(2).strip()) for m in map(_ALLOCA.match, body.split("\n")) if m]
    types = dict(allocas)
    count = {}
    for reg, name in named.items():
        count[name] = count.get(name, 0) + 1
    out = {name: (reg, types[reg]) for reg, name in named.items() if count[name] == 1 and reg in types}
    k = 0
    for reg, ty in allocas:
        if reg not in named:
            out[f"#unnamed{k}:{ty}"] = (reg, ty)
            k += 1
    return out


def paired_slots(vul_ll, cnd_ll, fn):
    """(paired [(k, vul (slot, type), cnd (slot, type))], the candidate's unpaired, the
    vulnerable version's unpaired), by source name."""
    sv, sp = slots(vul_ll, fn), slots(cnd_ll, fn)
    both = sorted(set(sv) & set(sp))
    return ([(k, sv[n], sp[n]) for k, n in enumerate(both)],
            [sp[n] for n in sorted(set(sp) - set(sv))], [sv[n] for n in sorted(set(sv) - set(sp))])


def _size(ty):
    return f"i64 ptrtoint ({ty}* getelementptr ({ty}, {ty}* null, i32 1) to i64)"


def splice(ll, fn, points, variant, paired, unpaired=()):
    """The probes at each cut point of @fn. variant 1 (the candidate) takes the snapshot;
    variant 0 (the vulnerable version) compares and returns early when the cut holds."""
    if not points:
        return ll
    m = re.search(r'^define\b[^@]*?\s(\S+)\s+@' + re.escape(fn) + r'\s*\(', ll, re.M)
    if not m:
        return ll
    ret = m.group(1)
    want = {(v if variant == 0 else p): pid for pid, v, p in points}
    out, in_fn, cur = [], False, None
    lines = ll.split("\n")
    renamed = {}
    i = 0
    while i < len(lines):
        line = lines[i]
        if not in_fn and re.match(r'^define\b.*@' + re.escape(fn) + r'\s*\(', line):
            in_fn = True
            out.append(line); i += 1; continue
        if in_fn and line.startswith("}"):
            if variant == 0 and renamed:
                out.append("vpcut.ret:")
                out.append("  ret void" if ret == "void" else f"  ret {ret} undef")
            in_fn = False
            out.append(line); i += 1; continue
        lab = rd._LABEL.match(line.strip()) if in_fn else None
        if lab and lab.group(1) in want:
            pid = want[lab.group(1)]
            out.append(line); i += 1
            while i < len(lines) and _PHI.match(lines[i]):
                out.append(lines[i]); i += 1
            for k, sv, sp in paired:
                reg, ty = (sv if variant == 0 else sp)
                out.append(f"  %vpcl.{pid}.{k} = bitcast {ty}* {reg} to i8*")
                out.append(f"  call void @vp_cut_local(i32 {variant}, i32 {k}, i8* %vpcl.{pid}.{k}, {_size(ty)})")
            if variant == 1:
                out.append(f"  call void @vp_cut_p(i32 {pid})")
            else:
                rest = f"vpcut.rest.{pid}"
                renamed[lab.group(1)] = rest
                out.append(f"  %vpc.{pid} = call i32 @vp_cut_v(i32 {pid})")
                out.append(f"  %vpcb.{pid} = icmp ne i32 %vpc.{pid}, 0")
                out.append(f"  br i1 %vpcb.{pid}, label %vpcut.ret, label %{rest}")
                out.append(f"{rest}:")
            continue
        out.append(line); i += 1
    text = "\n".join(out)
    if renamed:
        # a phi naming a split block as its predecessor now names the block's second half
        body_re = re.compile(r'(^define\b[^\n]*@' + re.escape(fn) + r'\s*\(.*?^\})', re.S | re.M)
        mb = body_re.search(text)
        if mb:
            body = mb.group(1)
            for old, new in renamed.items():
                body = re.sub(r'(\bphi\b[^\n]*?,\s*)%' + re.escape(old) + r'(\s*\])',
                              lambda x: x.group(1) + "%" + new + x.group(2), body)
                body = re.sub(r'(\[\s*[^\],]+,\s*)%' + re.escape(old) + r'(\s*\])',
                              lambda x: x.group(1) + "%" + new + x.group(2), body)
            text = text[:mb.start()] + body + text[mb.end():]
    decls = ["declare void @vp_cut_local(i32, i32, i8*, i64)"]
    decls.append("declare void @vp_cut_p(i32)" if variant == 1 else "declare i32 @vp_cut_v(i32)")
    for d in decls:
        if d not in text:
            text += "\n" + d + "\n"
    return text
