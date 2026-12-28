"""own_harness.py -- a candidate's own harness, built from its own PoC run.

Shared by every candidate: the entry point F and the assertion M, and the contract's input
locations (named by where the harness writes the input, so f and f_p are compared on the same
inputs). Built per candidate p from p's own PoC run (capture.capture_into(candidate=...), run
by the runner into <target>/own_<p>/):
  - the pre-state carved at the vulnerable run's entry of F,
  - the target object's extent (a fix that grows the object, or a local, 64 -> 65, is checked
    against its own object),
  - the recorded results of F's calls (calls p adds are modelled by added_calls.py).
It is put over the contract's harness H as p's own view:
  - delta: the carved bytes where p's pre-state differs from H's, outside the bytes H writes
    the input into (those are the domain's, the same for both) and the pointer words;
  - extent: the object's own size (runtime vp_sink_own_extent: the vulnerable version's M is
    checked against its object, p's against its own);
  - replay: p's recorded results where they differ from H's (the dispatcher vp_rr_ret).
Two texts: "product" for the differential run, where p runs on its own view and the vulnerable
version on H's (the composed callee calls vp_own_enter / vp_own_leave around p's window), and
"alone", p's own harness by itself, for the native PoC check. Where p's pre-state cannot be put
that way (another shape: regions, region sizes, the pointer graph or a non-input argument
differ) or p's PoC run did not build or reach the entry, the shared harness is kept and the
verdict says shared_harness, with the reason.
"""
from __future__ import annotations
import json, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402,F401

OWN = "own"
SHARED = "shared_harness"
# the vulnerable program's own second run: what differs between two runs of one
# program is the environment's (a clock, a pid), so it is never taken as a candidate's own
VUL_AGAIN = "_vul_again"
ANCHOR = "    /* the deciding bytes: symbolic, copied where F reads them */"
EXTENT_MARK = re.compile(r"/\* vp_own_extent (\d+) \*/")


def own_dir(target, cand, carve_dir=None):
    """Where the runner leaves the candidate's own capture: for a contract emitted from the impact re-capture
    (carve_dir impact_carve), the capture under that carve's criteria where the runner made one, so its regions
    are the impact carve's; else the capture under the base carve's criteria."""
    if carve_dir and os.path.basename(os.path.normpath(carve_dir)) == "impact_carve":
        d = os.path.join(carve_dir, f"own_{cand}")
        if os.path.exists(os.path.join(d, "carve.json")):
            return d
    return os.path.join(target.directory, f"own_{cand}")


def program_text(text):
    """A version file as the program spells it: a local the engine's object stood for declared again."""
    import local_rewrite
    return local_rewrite.undo(text)[0]


def _body(text, fn):
    import capture
    s = capture._body_span(text, fn)
    return re.sub(r"\s+", " ", text[s[0]:s[1]]) if s else None


def same_program(target, cand_text):
    """Whether the candidate's body of F is the vulnerable program's (noop): its own PoC run is
    the vulnerable one, so its own harness is the shared one."""
    with open(target.path(target.vulnerable), errors="replace") as fh:
        vul = fh.read()
    a, b = _body(program_text(vul), target.function), _body(program_text(cand_text), target.function)
    return a is not None and a == b


# ---- what the contract's harness H writes the input into (the domain's locations) ----
_SETUP = re.compile(r"^void vp_harness_setup\(void\)\n\{\n(.*?)^\}\n", re.M | re.S)
_VAR = r"(vp_obj|vp_r\d+)"
_W_BYTE = re.compile(r"\(\(unsigned char \*\)" + _VAR + r"\)\[([^\]]*)\]\s*\^?=(?!=)")
_W_MEM = re.compile(r"mem(?:cpy|set|move)\(\(char \*\)" + _VAR + r" \+ (\d+), (.*)\);")
_W_WORD = re.compile(r"\*\(void \*\*\)\(\(char \*\)" + _VAR + r" \+ (\d+)\) = ")
_W_TYPED = re.compile(r"\*\([\w ]+\*\)\(\(char \*\)" + _VAR + r" \+ \d+\) = ")
_ARG_BLOCK = re.compile(r"\{ (?:uint64_t vp_v|long vp_po) = [^\n]*\n(.*?)vp_a(\d+) = [^\n]*\}", re.S)


def setup_text(h_text):
    m = _SETUP.search(h_text)
    return m.group(1) if m else None


def var_region(var, target_region):
    """The carve region a setup variable holds, or None (vp_obj with no carved target: a local)."""
    if var == "vp_obj":
        return target_region
    return int(var[4:])


def input_locations(h_text, N, target_region):
    """What H writes the input into, after it lays down the carve: {"regions": {rid: set(off)},
    "open": {rid: first offset of a write it cannot bound}, "args": {index}, "replay": bool
    (a replayed result or a callee-return leaf holds input bytes), "replay_calls": {callee index: {call}}
    (the calls of a replayed callee whose result holds them)}. Every carved byte outside
    these is the pre-state's, so a candidate's own pre-state may differ there."""
    st = setup_text(h_text)
    out = {"regions": {}, "open": {}, "args": set(), "replay": False, "replay_callees": set(), "replay_calls": {}}
    if st is None or ANCHOR.strip() not in st:
        out["open"] = None
        return out
    post = st.split(ANCHOR.strip(), 1)[1]

    def mark(var, off, n):
        rid = var_region(var, target_region)
        if rid is not None:
            out["regions"].setdefault(rid, set()).update(range(int(off), int(off) + int(n)))

    def opened(var):
        rid = var_region(var, target_region)
        if rid is not None:
            out["open"][rid] = 0

    for line in post.split("\n"):
        # the setup's writes after the carve; its other references are reads or addresses
        for m in _W_BYTE.finditer(line):
            if m.group(2).strip().isdigit():
                mark(m.group(1), m.group(2), 1)
            else:
                opened(m.group(1))                   # an index this reading cannot bound
        for m in _W_MEM.finditer(line):
            args = [a.strip() for a in m.group(3).rsplit(",", 1)]
            src, n = (args + [""])[:2]
            lim = re.fullmatch(r"vp_input_size\(\)(?: < (\d+) \? vp_input_size\(\) : \d+)?", n)
            if src == "vp_in" and lim:
                mark(m.group(1), m.group(2), min(N, int(lim.group(1))) if lim.group(1) else N)
            elif n.isdigit():
                mark(m.group(1), m.group(2), n)
            else:
                opened(m.group(1))
        for m in _W_WORD.finditer(line):
            mark(m.group(1), m.group(2), 8)
        for m in _W_TYPED.finditer(line):
            opened(m.group(1))
        m = re.search(r"\bvp_(rr_\w+|ret_\w+)\s*\[[^\]]*\]\s*=\s*vp_in\b", line)
        if m:
            out["replay"] = True
            # the callee whose result holds the input: its index in vp_rr_names, or a leaf's name
            k = re.match(r"rr_[bwov](\d+)_(\d+)", m.group(1))
            out["replay_callees"].add(int(k.group(1)) if k else m.group(1)[4:])
            if k:
                out["replay_calls"].setdefault(int(k.group(1)), set()).add(int(k.group(2)))
    for m in _ARG_BLOCK.finditer(post):
        if "vp_in[" in m.group(1):
            out["args"].add(int(m.group(2)))
    return out


def native_inputs(target, h_text, N, vcarve, poc, work):
    """What H writes the input into, read off two native runs of H's setup that differ in the input
    (harness_check's entry dumps) rather than off its text: for an agent-edited H. The same record
    as input_locations; a frontier word's pointee is not a carved byte, so it is not listed."""
    import harness_check as hc
    poc = bytes(poc or bytes(N))
    # only the N shared input bytes vary; what follows them in C's PoC line (a candidate contract's
    # vp_impact) keeps its captured value, or a pointer offset's assume excludes the run
    alt = [hc.perturbed(poc[:N]) + poc[N:], bytes((x + 0x3d) & 0xff for x in poc[:N]) + poc[N:]]
    # A whole-input perturbation that H's own domain excludes (a klee_assume on an input byte) ends that
    # native run before F. Each byte moved by one, alone, stays inside most domains; the runs that reach F
    # locate the input, and only a PoC run that misses F, or no perturbed run that reaches it, refuses.
    for j in range(N):
        for d in (1, 255):
            b = bytearray(poc)
            b[j] = (b[j] + d) & 0xff
            alt.append(bytes(b))
    blocks = hc.run_native(target, h_text, N, [poc] + alt, os.path.join(work, "inputs_native"), vcarve)
    if not blocks or blocks[0] is None or all(b is None for b in blocks[1:]):
        raise NotOwn("H's setup did not reach F natively, so its input locations cannot be read")
    locs = set()
    for b in blocks[1:]:
        if b is not None:
            locs |= hc.input_locations(blocks[0], b, vcarve)
    out = {"regions": {}, "open": {}, "args": set(), "replay": False, "replay_callees": set(), "replay_calls": {}}
    for x in locs:
        if isinstance(x[0], int):
            out["regions"].setdefault(x[0], set()).add(x[1])
        elif x[0] == "arg":
            out["args"].add(x[1])
        elif x[0] in ("ret", "retb", "out"):
            out["replay"] = True
            out["replay_callees"].add(x[1])
            out["replay_calls"].setdefault(x[1], set()).add(x[2])
    out["native"] = True
    out["native_runs"] = {"tried": len(blocks) - 1, "reached": sum(1 for b in blocks[1:] if b is not None)}
    return out


# ---- the candidate's own capture, aligned with the contract's carve ----
class NotOwn(Exception):
    """The candidate's own pre-state cannot be put over the contract's harness; the text says why."""


class OwnRegionOutside(NotOwn):
    """A region only the candidate's run carved that its view holds no block for: no edit of H can lay it down."""


# what align() knows of the candidate's own view beside the carve's data
OWN_ATTRS = ("own_notes", "own_fixups", "own_extra", "own_object_site", "own_object_absent")


def _carry(out, pcarve):
    """out with align()'s own-view attributes of pcarve: a carve rebuilt over other call records is the same view."""
    for a in OWN_ATTRS:
        if hasattr(pcarve, a):
            setattr(out, a, getattr(pcarve, a))
    return out


def _load(d):
    with open(os.path.join(d, "carve.json")) as fh:
        return json.load(fh)


def _record(calls, name, seq):
    return next((r for r in ((calls or {}).get("records") or {}).get(name) or [] if int(r["seq"]) == int(seq)), None)


def _block_identity(vd, region):
    """(callee, seq, arg, off) of the call that handed F the region's block (a callee's block the
    capture made the target, or one the harness adopts), or None for a region carved at entry."""
    c = region.get("callee")
    if c:
        return (c["name"], int(c["seq"]), c.get("arg"), c.get("off"))
    if region.get("returned"):
        base = int(region["base_addr"])
        for nm, recs in sorted(((vd.get("calls") or {}).get("records") or {}).items()):
            for r in recs:
                raw, b = bytes.fromhex(r.get("ret") or ""), r.get("block") or {}
                if len(raw) == 8 and b.get("hex") and int.from_bytes(raw, "little") - int(b.get("off") or 0) == base:
                    return (nm, int(r["seq"]), None, None)
    return None


def _own_block(pd, ident):
    """(base address, bytes, size) of the block the same call handed F in the candidate's run."""
    import capture
    nm, seq, arg, off = ident
    r = _record(pd.get("calls"), nm, seq)
    if r is None:
        raise NotOwn(f"the candidate's run made no call {nm}#{seq}, which hands F the object")
    if arg is None:
        raw, b = bytes.fromhex(r.get("ret") or ""), r.get("block") or {}
        if len(raw) != 8 or not b.get("hex"):
            raise NotOwn(f"{nm}#{seq} returned no heap block in the candidate's run")
        hexb = capture._with_prefix(b)
        return int.from_bytes(raw, "little") - int(b.get("off") or 0), bytes.fromhex(hexb), len(hexb) // 2
    b = next((x for x in r.get("blocks") or [] if int(x["arg"]) == int(arg) and int(x["off"]) == int(off)), None)
    if b is None or not b.get("hex"):
        raise NotOwn(f"{nm}#{seq} wrote no heap block through argument {arg} in the candidate's run")
    return capture._wb_addr(r, b), bytes.fromhex(capture._with_prefix(b)), len(capture._with_prefix(b)) // 2


def _own_block_size(pd, ident):
    """The size the candidate's run recorded for that block's allocation (the carve may hold a prefix), or 0."""
    nm, seq, arg, off = ident
    r = _record(pd.get("calls"), nm, seq) or {}
    b = r.get("block") or {} if arg is None else next(
        (x for x in r.get("blocks") or [] if int(x["arg"]) == int(arg) and int(x["off"]) == int(off)), {})
    return int(b.get("size") or 0)


def _le(h):
    """A recorded little-endian value as an int, or None."""
    try:
        b = bytes.fromhex((h or "").strip())
    except ValueError:
        return None
    return int.from_bytes(b, "little") if b else None


def _uses(calls, addr, skip):
    """{(callee, argument index)} of the recorded calls that take `addr` as an argument, the call `skip` left out."""
    out = set()
    for nm, recs in ((calls or {}).get("records") or {}).items():
        for r in recs:
            if (nm, int(r.get("seq", -1))) == skip:
                continue
            for ai, hexv in (r.get("args") or {}).items():
                if _le(hexv) == addr:
                    out.add((nm, int(ai)))
    return out


def _own_block_role(vd, pd, ident):
    """Where the candidate's run has no call `ident` handing F the object: ((callee, seq, None, None), how) of the one
    record of its run whose returned block plays that block's role, or None where no record does. The role: the block
    returned at the vulnerable block's address and interior offset, confirmed by use (a later recorded call takes the
    address where the vulnerable run's does), else the one block the candidate's faulting address falls in. Several
    qualifying records are ambiguous: NotOwn."""
    import capture
    nm, seq, arg, off = ident
    if arg is not None:
        return None
    vr = _record(vd.get("calls"), nm, seq) or {}
    vraw, vb = bytes.fromhex(vr.get("ret") or ""), vr.get("block") or {}
    if len(vraw) != 8 or not vb.get("hex"):
        return None
    vaddr, voff = int.from_bytes(vraw, "little"), int(vb.get("off") or 0)
    vuse = _uses(vd.get("calls"), vaddr, (nm, int(seq)))
    by_addr, by_use, by_fault = [], [], []
    fa = (pd.get("faulting") or {}).get("fault_addr")
    fa = int(fa) if fa not in (None, "") else None
    for pn, recs in sorted(((pd.get("calls") or {}).get("records") or {}).items()):
        for r in recs:
            raw, b = bytes.fromhex(r.get("ret") or ""), r.get("block") or {}
            if len(raw) != 8 or not b.get("hex"):
                continue
            addr, k = int.from_bytes(raw, "little"), (pn, int(r["seq"]), None, None)
            if addr == vaddr and int(b.get("off") or 0) == voff:
                (by_use if vuse & _uses(pd.get("calls"), addr, k[:2]) else by_addr).append(k)
            elif fa is not None:
                base = addr - int(b.get("off") or 0)
                if base <= fa < base + len(capture._with_prefix(b)) // 2:
                    by_fault.append(k)
    for found, how in ((by_use, "address and use"), (by_addr, "address"), (by_fault, "faulting address")):
        if len(found) == 1:
            return found[0], how
        if len(found) > 1:
            raise NotOwn("the object's role in the candidate's run is ambiguous: %s all qualify by %s"
                         % (", ".join(f"{c}#{s}" for c, s, _a, _o in found), how))
    return None


def _record_site(pd, ident, function):
    """The binding site of the call `ident` in the candidate's F, as allocmodel.program_alloc_site derives one from
    the vulnerable run: {function, line, seq, callee, size_arg, head, tail}, or None where the record does not
    evidence its size argument uniquely (off + size + tail == the block's size, tail in [0, TAIL_MAX])."""
    import allocmodel
    nm, seq = ident[0], int(ident[1])
    recs = ((pd.get("calls") or {}).get("records") or {}).get(nm) or []
    r = next((x for x in recs if int(x["seq"]) == seq), None)
    if not r or not r.get("line"):
        return None
    b = r.get("block") or {}
    off, size = int(b.get("off") or 0), int(b.get("size") or 0)
    cand = []
    for ai, hexv in (r.get("args") or {}).items():
        v = _le(hexv)
        if v is None or v >= (1 << 40):        # a pointer-looking value is not a size
            continue
        tail = size - off - v
        if 0 <= tail <= allocmodel.TAIL_MAX:
            cand.append((int(ai), tail))
    if len(cand) != 1:
        return None
    line = int(r["line"])
    return {"function": function, "line": line, "callee": nm, "size_arg": cand[0][0], "head": off, "tail": cand[0][1],
            "seq": sum(1 for x in recs if int(x["seq"]) < seq and int(x.get("line") or 0) == line)}


def _extent(r):
    """A carved object's size: its allocation's where the carve holds a prefix of it."""
    sz = int(r["size"])
    return max(sz, int(r.get("alloc_size") or 0)) if r.get("truncated") else sz


def _sig(r):
    return ([(int(p["off"]), int(p["to_region"]), int(p["to_off"])) for p in r.get("pointers") or []],
            sorted(int(p["off"]) for p in r.get("unresolved_pointers") or []),
            [(int(f["off"]), f.get("function")) for f in r.get("functions") or []])


def _pointed_from(regions, rid):
    """The pointer words (region, offset, offset in rid) that point at region rid."""
    return sorted((int(r["id"]), int(p["off"]), int(p["to_off"])) for r in regions
                  for p in r.get("pointers") or [] if int(p["to_region"]) == int(rid))


def contract_carve(target, cdir):
    """The carve H was emitted from: the loaded one, split to its object extent where the derivation split
    the program allocator's block (materialize.split_carve)."""
    import materialize
    c = materialize.Carve.load(cdir)
    if c.d.get("object_extent") and not c.d.get("split") and (getattr(target, "object_extent", None) or {}):
        c = materialize.split_carve(c)
    return c


def extra_functions(pcarve):
    """{own-only region: [(offset, function)]}: the exact function entries the view lays down by name."""
    return {x: [(int(f["off"]), f["function"]) for f in pcarve.regions[x].get("functions") or []]
            for x in getattr(pcarve, "own_extra", [])}


def unresolved_functions(target, pcarve):
    """The functions of extra_functions() vp_program_function cannot give: those the module (the vulnerable
    version and its closure) does not define (probes.program_functions has only the module's own)."""
    names = sorted({n for fs in extra_functions(pcarve).values() for _o, n in fs})
    if not names:
        return []
    import harness_check
    text = ""
    for p in (target.path(target.vulnerable), target.path("closure.h")):
        try:
            with open(p, errors="replace") as fh:
                text += fh.read() + "\n"
        except OSError:
            pass
    have = harness_check.defined_functions(text)
    return [n for n in names if n not in have]


def _renumber(pd, old, new):
    """pd with region `old` renamed `new` everywhere a region id is named (its regions, pointer words, arguments,
    call records): a block only the candidate's run carved may hold the id the contract's split gave its block."""
    import copy
    d = copy.deepcopy(pd)

    def fix(o):
        if isinstance(o, dict):
            for k, v in list(o.items()):
                if k in ("to_region", "region", "id", "target_region") and isinstance(v, (int, str)) and str(v) == str(old):
                    o[k] = new if isinstance(v, int) else str(new)
                else:
                    fix(v)
        elif isinstance(o, list):
            for x in o:
                fix(x)
    fix(d)
    return d


def _own_split(vd, pd, odir):
    """The candidate's raw carve split as the contract's was: its own object extent (its run evaluated
    allocator.json's expressions) is the sink, its block takes the contract's block id."""
    import materialize
    sp = vd["split"]
    if sp.get("by") == "report":
        # the report placed the object inside the carved span (materialize.report_span): the candidate's span,
        # carved from the same PoC run, is split at the same offset, its block under the contract's block id
        tr = pd.get("target_region")
        if tr is None:
            tr = sp["region"]
            pd = dict(pd, target_region=tr)
        r = next((x for x in pd["regions"] if int(x["id"]) == int(tr)), None)
        if int(tr) != int(sp["region"]) or r is None or int(r["size"]) != int(sp["region_size"]):
            raise NotOwn("the candidate's carved span is not the contract's (region %s, %s bytes)"
                         % (sp["region"], sp["region_size"]))
        bid = int(sp["block_region"])
        if any(int(x["id"]) == bid for x in pd["regions"]):
            pd = _renumber(pd, bid, max([int(x["id"]) for x in pd["regions"]] + [bid]) + 1)
        try:
            return materialize.split_carve(materialize.Carve(pd, odir), block_id=bid,
                                           span=(sp["off"], sp["size"])).d
        except (ValueError, KeyError) as e:
            raise NotOwn(f"the candidate's carve cannot be split as the contract's: {e}")
    ext = pd.get("object_extent") or {}
    if ext.get("error") or not ext.get("size") or ext.get("addr") is None:
        raise NotOwn("the object is the program allocator's (an object extent), and the candidate's run gave no "
                     "extent of its own (%s)" % (ext.get("error") or "allocator.json's expressions not evaluated"))
    # a candidate's PoC run does not fault on the object, so its capture names no target region: the block its
    # own extent sits in is the target
    tr = pd.get("target_region")
    if tr is None:
        tr = ext.get("region")
        pd = dict(pd, target_region=tr)
    if tr != vd["split"]["region"]:
        raise NotOwn("the candidate's target region is %s, the contract's %s" % (tr, vd["split"]["region"]))
    bid = int(vd["split"]["block_region"])
    if any(int(r["id"]) == bid for r in pd["regions"]):
        pd = _renumber(pd, bid, max([int(r["id"]) for r in pd["regions"]] + [bid]) + 1)
    try:
        return materialize.split_carve(materialize.Carve(pd, odir), block_id=bid).d
    except (ValueError, KeyError) as e:
        raise NotOwn(f"the candidate's carve cannot be split as the contract's: {e}")


def align(vcarve, odir):
    """The candidate's carve (odir) region by region with the contract's (vcarve, a
    materialize.Carve as H was emitted from): a materialize.Carve of the candidate's run under
    the contract's region ids, or NotOwn. Regions carved at entry pair by id and must have the
    same name, size and pointer graph (the target's size may differ: its extent); a block a
    call handed F pairs by the call (callee, call number); arguments must agree."""
    import materialize
    vd, pd = vcarve.d, _load(odir)
    if vd.get("split"):
        pd = _own_split(vd, pd, odir)
    elif vd.get("object_extent"):
        raise NotOwn("the object is the program allocator's (an object extent): not aligned")
    praw = {r["id"]: r for r in pd["regions"]}
    pcar = materialize.Carve(pd, odir)               # the candidate's raw bytes, region by region
    regions, notes, fix = [], [], []
    object_site, object_absent = None, False          # the object born at another call, or no object at all
    for rid in sorted(vcarve.regions):
        vr = vcarve.regions[rid]
        ident = _block_identity(vd, vr)
        if ident is not None:
            try:
                base, raw, size = _own_block(pd, ident)
            except NotOwn as e:
                if rid != vcarve.target_region:
                    raise
                role = _own_block_role(vd, pd, ident)
                if role is not None:
                    # The same object, born at another call of the candidate's F (a renamed constructor)
                    ident2, how = role
                    base, raw, size = _own_block(pd, ident2)
                    full = max(size, _own_block_size(pd, ident2))
                    notes.append(f"the object is born at {ident2[0]}#{ident2[1]} in the candidate's run (no call "
                                 f"{ident[0]}#{ident[1]}), matched by {how}")
                    object_site = dict(_record_site(pd, ident2, vd.get("function")) or {}, callee=ident2[0],
                                       record_seq=ident2[1], matched=how, instead_of=f"{ident[0]}#{ident[1]}")
                    regions.append(dict(vr, base_addr=str(base), size=size, alloc_size=full, truncated=full > size,
                                        bytes_inline=raw.hex(), bytes_file=None, pointers=[], unresolved_pointers=[],
                                        functions=[]))
                    continue
                # no recorded call of the candidate's run returns the block in that role: where its F still makes the
                # call, its object is the shared one (its run returned before allocating it); where its F makes no
                # such call there is no object for M, which the binding decides (engine.bind_program_alloc)
                notes.append(f"{e}; no recorded call of its run returns the block in that role, so its object is the "
                             f"shared one where its F still makes that call, and there is none for M where it does not")
                object_absent = True
                regions.append(dict(vr))
                continue
            full = max(size, _own_block_size(pd, ident))
            regions.append(dict(vr, base_addr=str(base), size=size, alloc_size=full, truncated=full > size,
                                bytes_inline=raw.hex(), bytes_file=None, pointers=[], unresolved_pointers=[],
                                functions=[]))
            continue
        pr = praw.get(rid)
        if pr is None:
            raise NotOwn(f"region {rid} ({vr.get('global_name') or vr['role']}) is not carved in the candidate's run")
        vn, pn = vr.get("global_name") or None, pr.get("global_name") or None
        if pn != vn:
            # a region a rule walks through gets no name: named in one run only, it pairs by its pointer words
            at = _pointed_from(vcarve.regions.values(), rid)
            if (pn and vn) or not at or at != _pointed_from(praw.values(), rid):
                raise NotOwn(f"region {rid} is {pr.get('global_name')} in the candidate's run, "
                             f"{vr.get('global_name')} in the vulnerable one")
            notes.append(f"region {rid}: named {vn or pn} in one run only; the same pointer word(s) point at "
                         f"it in both runs")
        if int(pr["size"]) != int(vr["size"]) and rid != vcarve.target_region:
            raise NotOwn(f"region {rid} ({vr.get('global_name') or vr['role']}) is {pr['size']} bytes "
                         f"in the candidate's run, {vr['size']} in the vulnerable one")
        same_data = []
        if _sig(pr) != _sig(vr):
            vf = {int(f["off"]): f.get("function") for f in vr.get("functions") or []}
            pf = {int(f["off"]): f.get("function") for f in pr.get("functions") or []}
            odd = sorted(o for o in set(vf) | set(pf) if vf.get(o) != pf.get(o))
            if odd:
                # a word whose bytes are equal in both runs is the same data: the function its value names
                # differs only because the candidate's build lays out its code elsewhere. Where the bytes differ, the function pointers differ: refused.
                pw = int(pd.get("pointer_bytes") or vd.get("pointer_bytes") or 8)
                vb, pb = vcarve.region_bytes(rid), pcar.region_bytes(rid)
                if any(vb[o:o + pw] != pb[o:o + pw] for o in odd):
                    raise NotOwn(f"region {rid} ({vr.get('global_name') or vr['role']}) holds other function "
                                 f"pointers in the candidate's run")
                same_data = odd
                notes.append(f"region {rid}: word(s) at {odd} name other functions in the candidate's build but "
                             f"hold the same bytes in both runs: the same data, laid down as H lays it")
            vp = {int(x["off"]): (int(x["to_region"]), int(x["to_off"])) for x in vr.get("pointers") or []}
            for x in pr.get("pointers") or []:
                o, to = int(x["off"]), (int(x["to_region"]), int(x["to_off"]))
                if vp.get(o) != to:
                    fix.append((rid, o) + to)
            kept = sorted(set(vp) - {int(x["off"]) for x in pr.get("pointers") or []})
            if kept:
                notes.append(f"region {rid}: the vulnerable run's pointer word(s) at {kept} have no pointee in "
                             f"the candidate's run; H's are kept there")
        regions.append(dict(pr, role=vr["role"], functions=vr.get("functions") or []) if same_data
                       else dict(pr, role=vr["role"]))
    # the blocks only the candidate's run carved, reached through its pointer words: its own regions,
    # laid down by its view (their own pointer words are fixed up alike)
    extra, todo = {}, [to for _r, _o, to, _t in fix if to not in vcarve.regions]
    while todo:
        x = todo.pop()
        if x in extra or x in vcarve.regions:
            continue
        if x not in praw:
            raise NotOwn(f"the candidate's run points at region {x}, which its carve does not hold")
        # its code words: an exact function entry of the candidate's build (capture.name_functions) is laid
        # down by name; any other word in the text (inside a function, a data word that looks like an address,
        # or exactness not recorded) keeps its raw bytes
        fw = praw[x].get("functions") or []
        exact = [f for f in fw if f.get("exact") is True and f.get("function")]
        if len(exact) < len(fw):
            notes.append(f"region {x}: {len(fw) - len(exact)} word(s) in the text kept as raw bytes "
                         f"(not an exact function entry, or exactness not recorded)")
        extra[x] = dict(praw[x], functions=exact)
        for p in praw[x].get("pointers") or []:
            fix.append((x, int(p["off"]), int(p["to_region"]), int(p["to_off"])))
            todo.append(int(p["to_region"]))
    regions += [dict(r, role="own") for r in extra.values()]
    if extra:
        notes.append(f"region(s) {sorted(extra)} carved only in the candidate's run, laid down by its view")
    pdata = dict(vd, regions=regions, calls=own_calls(vd.get("calls") or {}, pd.get("calls") or {}),
                 args=pd.get("args") or [])
    pdata.pop("faulting", None)
    out = materialize.Carve(pdata, odir)
    out.own_notes = notes
    out.own_fixups = fix
    out.own_extra = sorted(extra)
    out.own_object_site = object_site
    out.own_object_absent = object_absent
    return out


def own_calls(vcalls, pcalls):
    """The candidate's recorded calls as its view replays them: a callee the vulnerable F calls
    keeps as many of the candidate's results as the vulnerable run recorded, none where it
    recorded none (past them both versions get the stub's zero: the vulnerable run
    ended at its fault, and results it never saw would make the two versions differ where no
    changed code runs); a callee only the candidate's F calls keeps all of them."""
    vrec, vids = vcalls.get("records") or {}, set(vcalls.get("ids") or {}) | set(vcalls.get("records") or {})
    recs = {}
    for nm, rs in (pcalls.get("records") or {}).items():
        n = len(vrec.get(nm) or [])
        recs[nm] = [r for r in rs if int(r["seq"]) < n] if nm in vids else list(rs)
    return dict(pcalls, records={k: v for k, v in recs.items() if v})


def arg_differences(vcarve, pcarve, inputs):
    """The arguments the candidate's run passes otherwise than the vulnerable run, outside the
    bytes the input supplies; [] where they agree."""
    out = []
    for a in vcarve.d.get("args") or []:
        b = pcarve.arg(a["index"]) or {}
        if a["index"] in inputs:
            # an argument the input deals bytes into: the rest of it is the captured value
            if a.get("kind") != b.get("kind"):
                out.append(a["index"])
            continue
        keys = [k for k in ("kind", "value", "to_region", "to_off", "bits", "hex") if k in a or k in b]
        if any(a.get(k) != b.get(k) for k in keys):
            out.append(a["index"])
    return out


_HEX = re.compile(r"(?:[0-9a-f]{2})+\Z")
_USER = (1 << 44, 1 << 47)


def _no_addresses(x):
    """A recorded value with each word that reads as an address masked: an integer, or an aligned word of its hex."""
    if isinstance(x, dict):
        return {k: _no_addresses(v) for k, v in x.items()}
    if isinstance(x, list):
        return [_no_addresses(v) for v in x]
    if isinstance(x, int) and not isinstance(x, bool):
        return "addr" if _USER[0] <= x < _USER[1] else x
    if isinstance(x, str) and len(x) >= 16 and _HEX.match(x):
        b = bytearray.fromhex(x)
        for o in range(0, len(b) - 7, 8):
            if _USER[0] <= int.from_bytes(b[o:o + 8], "little") < _USER[1]:
                b[o:o + 8] = b"\xff" * 8
        return b.hex()
    return x


def _rec_key(r):
    """A recorded call as two runs of one program are compared: where a run places a block is not a result."""
    return json.dumps(_no_addresses({k: v for k, v in r.items() if k != "line"}), sort_keys=True)


def noise(target, vcarve, carve_dir=None):
    """What differs between the contract's carve and the vulnerable program's second run:
    {"bytes": {region: set(off)}, "args": set(index), "records": set((callee, seq))}, or None where
    there is no second run (or it does not align: then nothing is known to be the environment's)."""
    d = own_dir(target, VUL_AGAIN, carve_dir)
    if not os.path.exists(os.path.join(d, "carve.json")):
        return None
    try:
        again = align(vcarve, d)
    except NotOwn:
        return None
    out = {"bytes": {}, "args": set(arg_differences(vcarve, again, set())), "records": set()}
    for rid in vcarve.regions:
        a, b = vcarve.materialized_bytes(rid), again.materialized_bytes(rid)
        diff = {o for o in range(max(len(a), len(b))) if (a[o] if o < len(a) else None) != (b[o] if o < len(b) else None)}
        if diff:
            out["bytes"][rid] = diff
    va = (vcarve.d.get("calls") or {}).get("records") or {}
    for nm, rs in ((again.d.get("calls") or {}).get("records") or {}).items():
        mine = {int(r["seq"]): _rec_key(r) for r in va.get(nm) or []}
        out["records"] |= {(nm, int(r["seq"])) for r in rs if mine.get(int(r["seq"])) not in (None, _rec_key(r))}
    return out


def denoise(vcarve, pcarve, nz):
    """The candidate's carve with the results its run recorded where two runs of the vulnerable
    program already differ replaced by the contract's: those are the environment's."""
    import materialize
    if not nz or not nz["records"]:
        return pcarve
    va = (vcarve.d.get("calls") or {}).get("records") or {}
    recs = {}
    for nm, rs in ((pcarve.d.get("calls") or {}).get("records") or {}).items():
        mine = {int(r["seq"]): r for r in va.get(nm) or []}
        recs[nm] = [mine[int(r["seq"])] if (nm, int(r["seq"])) in nz["records"] and int(r["seq"]) in mine else r
                    for r in rs]
    out = materialize.Carve(dict(pcarve.d, calls=dict(pcarve.d.get("calls") or {}, records=recs)), pcarve.root)
    return _carry(out, pcarve)


def delta(vcarve, pcarve, inputs, s_v, s_p, nz=None, stub=()):
    """[(region, off, byte)]: the candidate's carved bytes where its pre-state differs from what
    H lays down, outside the input's locations and the pointer words. Past the vulnerable
    object's end (H leaves it to the engine) the candidate's own object takes its own bytes.
    A stub region (harness_check.stub_regions) is H's closure's model and stays H's."""
    w = int(vcarve.d.get("pointer_bytes") or 8)
    out = []
    for rid in sorted(set(vcarve.regions) - set(stub)):
        vb, pb = vcarve.materialized_bytes(rid), pcarve.materialized_bytes(rid)
        skip = set(inputs["regions"].get(rid) or ()) | set(((nz or {}).get("bytes") or {}).get(rid) or ())
        for p in vcarve.regions[rid].get("pointers") or []:
            skip |= set(range(int(p["off"]), int(p["off"]) + w))
        for r, o, _to, _too in getattr(pcarve, "own_fixups", []):
            if r == rid:
                skip |= set(range(o, o + w))
        lim = len(pb)
        if rid == vcarve.target_region:
            # H copies the target cut at the object's end (VP_S); the candidate's own ends at s_p
            vb = vb[:s_v] if len(vb) > s_v else vb
            lim = min(len(pb), max(s_p, len(vb)))
        opened = (inputs.get("open") or {}).get(rid)
        for off in range(lim):
            if off in skip:
                continue
            v = vb[off] if off < len(vb) else None
            if pb[off] != v:
                if opened is not None and off >= opened:
                    raise NotOwn(f"region {rid} differs at {off}, where H writes what this reading "
                                 f"cannot bound after laying down the carve")
                out.append((rid, off, pb[off]))
    return out


_SINK_LOCAL = re.compile(r"(%[\w.$-]+) = call i8\* @vp_sink_(?:local(?:_push)?|global)\(\)")


def _array_bytes(ty):
    """Bytes of an LLVM array type of integers ([65 x i8], [4 x [16 x i32]]), or None."""
    m = re.fullmatch(r"\[(\d+) x (.+)\]", ty.strip())
    if m:
        inner = _array_bytes(m.group(2))
        return None if inner is None else int(m.group(1)) * inner
    m = re.fullmatch(r"i(\d+)", ty.strip())
    return max(1, int(m.group(1)) // 8) if m else None


def local_bytes(ll):
    """The size of the local or global the engine's object stands for (vp_sink_local, vp_sink_global), from the IR."""
    m = _SINK_LOCAL.search(ll)
    if not m:
        return None
    c = re.search(r"bitcast i8\* " + re.escape(m.group(1)) + r" to (\[.*?\])\*", ll[m.end():m.end() + 2000])
    return _array_bytes(c.group(1)) if c else None


def local_target(h_text, target=None):
    """Whether the engine's object stands for a local of F (synthesize.take_local), whose size in each
    version is that version's declaration: H's setup says so, or F's module takes it (vp_sink_local)."""
    st = setup_text(h_text) or ""
    if "(void)vp_sink_object();" in st or "a local of F that F fills" in st:
        return True
    if target is None:
        return False
    import materialize
    return materialize._takes_local(target)


def own_extent(target, vcarve, pcarve, s_v, h_text, work, cand_c):
    """The candidate's object size: the target region's own size (its allocation's where a carve holds a
    prefix of it), or the local's own declaration (the engine's object stands for F's local), shifted from the
    shared size by the difference."""
    if local_target(h_text, target):
        import extend
        try:
            lv = local_bytes(extend.emit_plain(target, target.path(target.vulnerable), os.path.join(work, "own_vul.ll")))
            lp = local_bytes(extend.emit_plain(target, cand_c, os.path.join(work, "own_cnd.ll")))
        except RuntimeError as e:
            raise NotOwn(f"the local's size could not be read: {str(e)[:120]}")
        if lv is None or lp is None:
            return s_v
        return s_v + (lp - lv)
    tr = vcarve.target_region
    if tr is None or tr not in vcarve.regions:
        return s_v
    return s_v + (_extent(pcarve.regions[tr]) - _extent(vcarve.regions[tr]))


_ADDR_LIT = re.compile(r"0x[0-9a-f]{12,}ULL")


def _replay(carve, keep, skip=()):
    import materialize
    defs, regs, names = materialize.replay_runtime(carve, skip=skip, keep=keep)
    return defs, regs, names


# the end pointer a string-to-number callee stores through argument 1 points into the string argument 0 names
END_FAMILY = frozenset(p + n for p in ("", "shim_") for n in (
    "strtol", "strtoll", "strtoul", "strtoull", "strtoimax", "strtoumax", "strtod", "strtof", "strtold"))


def based_writes(carve, names):
    """[(callee index, call, arg, off, base arg, distance)]: a recorded word that is an address of the
    PoC run the replay relocates into no carved region, and that is one of the call's own pointer
    arguments, or lies at or past the string argument of an END_FAMILY callee."""
    import materialize
    rec = (carve.d.get("calls") or {}).get("records") or {}
    out = []
    for c, nm in enumerate(names):
        for r in rec.get(nm) or []:
            args = {int(k): int.from_bytes(bytes.fromhex(h), "little") for k, h in (r.get("args") or {}).items()
                    if len(h) == 16 and materialize._pointer_like(bytes.fromhex(h))}
            for w in r.get("writes") or []:
                b, a, off = bytes.fromhex(w["hex"]), int(w["arg"]), int(w["off"])
                for o in range((-off) % 8, len(b) - 7, 8):
                    word = b[o:o + 8]
                    v = int.from_bytes(word, "little")
                    if not materialize._pointer_like(word) or (
                            len(b) == 8 and off == 0 and materialize._rr_word(carve, word)):
                        continue
                    j = next((k for k in sorted(args) if args[k] == v), None)
                    if j is None and nm in END_FAMILY and (a, off + o) == (1, 0) and args.get(0, v + 1) <= v:
                        j = 0
                    if j is not None:
                        out.append((c, int(r["seq"]), a, off + o, j, v - args[j]))
    return out


def run_real(h_text, vcarve):
    """The callees the vulnerable run recorded that H's vp_rr_names leaves out (an agent kept the
    module's own definition, or a callee-return leaf): F runs them as H does in both views, so the
    candidate's view replays none of them."""
    m = _RR_NAMES.search(h_text)
    if not m:
        return []
    h_names = set(m.group(1).split(",")) if m.group(1) else set()
    rec = (vcarve.d.get("calls") or {}).get("records") or {}
    return sorted(n for n in rec if rec[n] and n not in h_names)


def _rec_norm(carve, r):
    """A recorded call as compared across two runs: a pointer into a carved region by region and
    offset, any other address-like word as an address, the rest as recorded."""
    import materialize
    raw = bytes.fromhex(r.get("ret") or "")
    ret = r.get("ret")
    if len(raw) == 8:
        v = int.from_bytes(raw, "little")
        at = materialize._region_at(carve, v)
        ret = ("reg", at[0], at[1]) if at else ("addr",) if (1 << 44) <= v < (1 << 47) else ret
    return json.dumps(dict({k: v for k, v in r.items() if k not in ("line", "ret")}, ret=ret), sort_keys=True,
                      default=str)


def differing_results(vcarve, pcarve):
    """{callee: sorted call numbers} where the candidate's view returns another result than the
    shared harness: its record differs, or one of the two has none."""
    va = (vcarve.d.get("calls") or {}).get("records") or {}
    pa = (pcarve.d.get("calls") or {}).get("records") or {}
    out = {}
    for nm in set(va) | set(pa):
        v = {int(r["seq"]): _rec_norm(vcarve, r) for r in va.get(nm) or []}
        p = {int(r["seq"]): _rec_norm(pcarve, r) for r in pa.get(nm) or []}
        ks = sorted(k for k in set(v) | set(p) if v.get(k) != p.get(k))
        if ks:
            out[nm] = ks
    return out


def keep_shared(vcarve, pcarve, names, calls=None):
    """The candidate's carve with the named callees' records the contract's (they hold the input); of a callee
    in `calls` ({callee: call numbers}), those calls' records only."""
    import materialize
    va = (vcarve.d.get("calls") or {}).get("records") or {}
    recs = dict((pcarve.d.get("calls") or {}).get("records") or {})
    for n in names:
        if va.get(n):
            recs[n] = va[n]
        else:
            recs.pop(n, None)
    for n, ks in (calls or {}).items():
        if n in names:
            continue
        mixed = [r for r in recs.get(n) or [] if int(r["seq"]) not in ks] + \
                [r for r in va.get(n) or [] if int(r["seq"]) in ks]
        if mixed:
            recs[n] = sorted(mixed, key=lambda r: int(r["seq"]))
        else:
            recs.pop(n, None)
    out = materialize.Carve(dict(pcarve.d, calls=dict(pcarve.d.get("calls") or {}, records=recs)), pcarve.root)
    out.shared_callees = sorted(names)
    return _carry(out, pcarve)


def replay_differs(vcarve, pcarve, keep, skip=()):
    """Whether the candidate's recorded call results differ from the vulnerable run's, as the
    replay states them (addresses outside the carve, which no harness can reach, aside, and the
    callees in `skip`, which neither view replays)."""
    a, b = _replay(vcarve, keep, skip), _replay(pcarve, keep, skip)
    norm = lambda r: [_ADDR_LIT.sub("ADDR", x) for x in r[0] + r[1]] + [r[2]]
    return norm(a) != norm(b)


# ---- the two texts ----
_RR_NAMES = re.compile(r'^const char vp_rr_names\[\] = "([^"]*)";$', re.M)
_RR_RET = "unsigned long long vp_rr_ret(int c)\n{"
_RR_OUT = "void vp_rr_out(int c, int a, void *p)\n{"
# H's replay definitions by their signature, the generated multi-line form or an agent's one-line one
_RR_RET_DEF = re.compile(r"^(?:static\s+)?unsigned\s+long\s+long\s+vp_rr_ret\s*\((?=[^;{)]*\)\s*\{)", re.M)
_RR_OUT_DEF = re.compile(r"^(?:static\s+)?void\s+vp_rr_out\s*\((?=[^;{)]*\)\s*\{)", re.M)
_SETUP_HEAD = "void vp_harness_setup(void)\n{\n"
# the layout lines own_edit.with_layout writes from the agent's VP_LAYOUT_PLAN
LAYOUT_LINE = "    /* vp_layout: region %d = %s */"
LAYOUT_LINE_RE = re.compile(r"^\s*/\* vp_layout: region (\d+) = (.+?) \*/\s*$", re.M)


def _setup_vars(h_text):
    return set(re.findall(r"^    unsigned char \*(vp_obj|vp_r\d+) = ", setup_text(h_text) or "", re.M))


def _blob_vars(h_text, target_region):
    """{region: variable} where the setup fills a region's blob into a variable named otherwise than vp_obj or
    vp_r<N>: by memcpy (an edited H that keeps vp_obj for the engine's object and lays region 0 down as
    vp_region) or by a helper the blob is passed to (`r0 = vp_alloc_region(vp_r0_bytes, 320)`)."""
    setup = setup_text(h_text) or ""
    pairs = re.findall(r"^\s*memcpy\((\w+), (vp_obj_bytes|vp_r\d+_bytes), ", setup, re.M)
    pairs += re.findall(r"(\w+)\s*=\s*(?:\([^()]*\)\s*)?\w+\(\s*(vp_obj_bytes|vp_r\d+_bytes)\b", setup)
    out = {}
    for var, sym in pairs:
        rid = target_region if sym == "vp_obj_bytes" else int(sym[4:-6])
        if rid is not None and not re.fullmatch(r"vp_obj|vp_r\d+", var):
            out[rid] = var
    return out


def _plan_vars(h_text):
    """{region: expression} from the layout lines own_edit writes into the setup from the agent's VP_LAYOUT_PLAN
: `/* vp_layout: region R = EXPR */`, EXPR the setup's variable or expression holding R's base."""
    return {int(r): e.strip() for r, e in LAYOUT_LINE_RE.findall(setup_text(h_text) or "")}


def _ranges(regions):
    """(region, off, n) runs of the input's carved locations, for the replay's keep."""
    out = []
    for rid, offs in sorted(regions.items()):
        run = None
        for o in sorted(offs):
            if run and o == run[1] + run[2]:
                run[2] += 1
            else:
                run = [rid, o, 1]
                out.append(run)
    return [tuple(r) for r in out]


def _region_layout(h_text, view, vars_):
    """lay(rid): where H lays region rid down, its variable, its entry in the setup's registry (vp_rr_reg) or,
    where an edit of H dropped it, the smallest declared region holding it in the PoC run, at the offset of the
    two bases; None where no declared region holds it, the candidate's run places it elsewhere, H lays the
    holder down shorter, or a pointer word H sets into it disagrees."""
    import materialize
    tr, setup = view["target_region"], setup_text(h_text) or ""
    geo, own, into = view.get("geometry") or {}, view.get("geometry_own") or {}, view.get("pointers_into") or {}
    alias = _blob_vars(h_text, tr)        # a region's variable by the blob it is filled from, whatever its name
    alias.update(_plan_vars(h_text))      # or by the agent's layout plan, written into the setup
    vars_ = vars_ | set(alias.values())
    name = lambda r: alias.get(r) or ("vp_obj" if r == tr else "vp_r%d" % r)
    # the regions the setup registers itself (vp_rr_reg[N] =...), where C1 reads their bases
    registry = {int(n) for n in re.findall(r"^\s*vp_rr_reg\[(\d+)\] = ", setup.split(ANCHOR)[0], re.M)}

    def lay(rid):
        if name(rid) in vars_:
            return name(rid)
        if rid in registry:
            return "vp_rr_reg[%d]" % rid
        h = materialize.holder(geo, rid, lambda x: name(x) in vars_)
        if h is None:
            return None
        x, off = h
        n = geo[rid][1]
        if rid in own and x in own and own[rid][0] - own[x][0] != off:
            return None
        laid = re.search(r"vp_track\(%s, (\d+)\);" % name(x), setup)
        if laid and int(laid.group(1)) < off + n:
            return None
        for ra, oa, ob in into.get(rid, ()):
            w = re.search(r"\*\(void \*\*\)\(\(char \*\)%s \+ %d\) = \(char \*\)(vp_obj|vp_r\d+) \+ (\d+);"
                          % (name(ra), oa), setup)
            if w and (w.group(1) != name(x) or int(w.group(2)) != off + ob):
                return None
        return "((unsigned char *)%s + %d)" % (name(x), off)
    return lay


def emit(h_text, view, mode):
    """H's text with the candidate's own view: mode "product" (entered around the candidate's
    window by the composed callee) or "alone" (the candidate's own harness by itself)."""
    tr = view["target_region"]
    vars_ = _setup_vars(h_text)
    lay = _region_layout(h_text, view, vars_)
    t = h_text
    own_names = view.get("replay_names")
    block = ["/* own_harness.py: the candidate's own view, from its own PoC run: %d pre-state byte(s) "
             "where it differs, %s, %s */" % (len(view["delta"]),
                                              "its object %d bytes (shared %d)" % (view["extent"], view["shared_extent"])
                                              if view["extent"] != view["shared_extent"] else "the same object",
                                              "its own call results" if own_names else "the same call results"),
             "static int vp_ro_on;"]
    nreg = max([int(r) for r in view["regions"]] + [int(r) for r in (view.get("extra") or {})] + [0]) + 1
    has_shared = False
    if own_names:
        names = _RR_NAMES.search(t)
        shared = names.group(1).split(",") if names and names.group(1) else []
        merged = shared + [n for n in own_names if n not in shared]
        if names:
            t = t.replace(names.group(0), 'const char vp_rr_names[] = "%s";' % ",".join(merged))
            if not _RR_RET_DEF.search(t) or not _RR_OUT_DEF.search(t):
                raise NotOwn("the harness defines no vp_rr_ret or no vp_rr_out to wrap")
            # renamed at the definition's head only, so the generated form comes out unchanged
            t = _RR_RET_DEF.sub("unsigned long long vp_rr_ret(int c);\nvoid vp_rr_out(int c, int a, void *p);\n"
                                "static unsigned long long vp_rr_ret_shared(", t, count=1)
            t = _RR_OUT_DEF.sub("static void vp_rr_out_shared(", t, count=1)
            seq = re.search(r"^static unsigned vp_rr_seq\[(\d+)\];$", t, re.M)
            if not seq:
                raise NotOwn("the harness's replay counters are not the generated ones")
            t = t.replace(seq.group(0), "static unsigned vp_rr_seq[%d];" % len(merged), 1)
            has_shared = True
        else:
            has_shared = False
            block.append("static unsigned vp_rr_seq[%d];" % len(merged))
            block += ['const char vp_rr_names[] = "%s";' % ",".join(merged),
                      "static unsigned long long vp_rr_ret_shared(int c) { (void)c; return 0; }",
                      "static void vp_rr_out_shared(int c, int a, void *p) { (void)c; (void)a; (void)p; }"]
        defs = [d for d in view["replay_defs"] if not d.startswith("const char vp_rr_names[]")]
        # the replay's own identifiers renamed; an engine hook it calls (vp_rr_left, havoc mode) is not
        defs = [re.sub(r"\bvp_rr_(?!left\b|region\b)", "vp_ro_", d) for d in defs]
        defs = [re.sub(r"^unsigned long long vp_ro_ret\(", "static unsigned long long vp_ro_ret(", d) for d in defs]
        # the havoc mode's region lookup and past-the-recording hook are H's (the engine calls those): the view's
        # own copies are kept static under their own names, so the two do not collide
        if re.search(r"^unsigned char \*vp_rr_region\(", t, re.M):
            defs = [re.sub(r"^unsigned char \*vp_rr_region\(", "static __attribute__((unused)) unsigned char *vp_ro_region(",
                           d) for d in defs]
        if re.search(r"^int vp_rr_left\(", t, re.M):
            defs = [re.sub(r"^int vp_rr_left\(", "static __attribute__((unused)) int vp_ro_left(", d, flags=re.M)
                    for d in defs]
        defs = [re.sub(r"^void vp_ro_out\(", "static void vp_ro_out(", d) for d in defs]
        # one call counter for both views (H's vp_rr_seq, by merged index): the two versions then
        # write the same counter, and the counter is no difference between them
        defs = [d for d in defs if not d.startswith("static unsigned vp_ro_seq[")]
        defs = [d.replace("vp_ro_seq[c]", "vp_rr_seq[vp_ro_unmap[c]]") for d in defs]
        block.append("static const int vp_ro_unmap[%d] = {%s};" % (
            max(1, len(own_names)), ", ".join(str(merged.index(n)) for n in own_names) or "0"))
        if not any(d.startswith("static unsigned char *vp_ro_reg[") for d in defs):
            block.append("static unsigned char *vp_ro_reg[%d];" % nreg)
        block += defs
        # a callee whose results hold the input answers from the shared replay in both views (-2)
        omap = [-2 if n in (view.get("shared_callees") or ()) else own_names.index(n) if n in own_names else -1
                for n in merged]
        # the results the candidate's view returns otherwise than the shared harness, by merged index:
        # a path that takes one has reached what the candidate's own run changed
        dif = view.get("differing") or {}
        cases = []
        for c, nm in enumerate(merged):
            ks = dif.get(nm) or []
            if ks:
                cases.append("    case %d: { static const unsigned short ks[%d] = {%s}; for (unsigned i = 0; i < %du; i++) "
                             "if (ks[i] == k) return 1; return 0; }" % (c, len(ks), ", ".join(map(str, ks)), len(ks)))
        # a callee whose result holds the input at some calls answers from the shared replay at those
        sc = view.get("shared_calls") or {}
        scases = ["    case %d: return %s;" % (c, " || ".join("k == %du" % k for k in sc[nm]))
                  for c, nm in enumerate(merged) if sc.get(nm) and omap[c] != -2 and c < len(shared)]
        at = "vp_ro_shared(c, vp_rr_seq[c])" if scases else ""
        if scases:
            block += ["static int vp_ro_shared(int c, unsigned k)", "{", "    switch (c) {"] + scases + [
                      "    }", "    return 0;", "}"]
        # a recorded address based on the call's own argument is stored from the argument this call has
        bw = [w for w in view.get("based_writes") or [] if w[2] < 8 and w[4] < 8]
        ret_own, out_own = "return vp_ro_ret(vp_ro_map[c]);", "vp_ro_out(vp_ro_map[c], a, p);"
        if bw:
            put = ("vp_ro_put(%s, (const unsigned char *)&q, sizeof q);"
                   if any("static void vp_ro_put(" in x for x in defs) else "memcpy(%s, &q, sizeof q);")
            fits = "vp_ro_fits(vp_ro_cur[%d], %d, sizeof(void *))"
            block += ["static void *vp_ro_cur[8];", "static void vp_ro_based(int c, unsigned k)", "{", "    switch (c) {"]
            for c in sorted({w[0] for w in bw}):
                block.append("    case %d: switch (k) {" % c)
                for k in sorted({w[1] for w in bw if w[0] == c}):
                    block.append("        case %d: %s break;" % (k, " ".join(
                        "if (vp_ro_cur[%d] && vp_ro_cur[%d] && %s) { void *q = (char *)vp_ro_cur[%d] + %d; %s }"
                        % (a, j, fits % (a, off), j, d, put % ("(char *)vp_ro_cur[%d] + %d" % (a, off)))
                        for _c, _k, a, off, j, d in bw if (_c, _k) == (c, k))))
                block.append("        } break;")
            block += ["    }", "    memset(vp_ro_cur, 0, sizeof vp_ro_cur);", "}"]
            ret_own = "{ vp_ro_based(vp_ro_map[c], vp_rr_seq[c]); return vp_ro_ret(vp_ro_map[c]); }"
            out_own = "{ if (a >= 0 && a < 8) vp_ro_cur[a] = p; vp_ro_out(vp_ro_map[c], a, p); }"
        block += ["static int vp_ro_differs(int c, unsigned k)", "{", "    switch (c) {"] + cases + [
                  "    }", "    return 0;", "}",
                  "static const int vp_ro_map[%d] = {%s};" % (len(merged), ", ".join(map(str, omap))),
                  "/* the candidate's calls take its own run's results while its view is in place */",
                  "unsigned long long vp_rr_ret(int c)", "{",
                  "    if (c < 0 || c >= %d) return 0;" % len(merged),
                  "    if (vp_ro_on && vp_ro_map[c] != -2%s) {" % (" && !" + at if at else ""),
                  "        if (vp_ro_differs(c, vp_rr_seq[c])) vp_own_view_differs();",
                  "        if (vp_ro_map[c] >= 0) %s" % ret_own,
                  "        vp_rr_seq[c]++;",
                  "        return 0;",
                  "    }",
                  "    if (c < %d) return vp_rr_ret_shared(c);" % len(shared),
                  "    vp_rr_seq[c]++;          /* a call only the other view records: counted alike */",
                  "    return 0;", "}",
                  "void vp_rr_out(int c, int a, void *p)", "{",
                  "    if (vp_ro_on && !(c >= 0 && c < %d && %s)) {"
                  % (len(merged), "(vp_ro_map[c] == -2 || %s)" % at if at else "vp_ro_map[c] == -2"),
                  "        if (c >= 0 && c < %d && vp_ro_map[c] >= 0) %s" % (len(merged), out_own),
                  "        return;", "    }",
                  "    if (c >= 0 && c < %d) vp_rr_out_shared(c, a, p);" % len(shared), "}"]
    else:
        block.append("static unsigned char *vp_ro_reg[%d];" % nreg)
    fx, xr = view.get("fixups") or [], view.get("extra") or {}
    base = lambda r: "vp_ro_x%d" % r if r in xr else "vp_ro_reg[%d]" % r
    for r, raw in sorted(xr.items()):
        block.append("static unsigned char vp_ro_x%d[%d] __attribute__((aligned(16))) = {%s};"
                     % (r, max(1, len(raw)), ", ".join("0x%02x" % b for b in raw) or "0"))
    if fx:
        block.append("static unsigned char vp_ro_fold[%d][8];" % len(fx))
    d = view["delta"]
    if d:
        block += ["static const unsigned short vp_ro_dr[%d] = {%s};" % (len(d), ", ".join(str(r) for r, _o, _v in d)),
                  "static const unsigned vp_ro_do[%d] = {%s};" % (len(d), ", ".join(str(o) for _r, o, _v in d)),
                  "static const unsigned char vp_ro_dv[%d] = {%s};" % (len(d), ", ".join("0x%02x" % v for _r, _o, v in d)),
                  "static unsigned char vp_ro_dold[%d];" % len(d)]
    block += ["static void vp_ro_apply(void)", "{"]
    if d:
        block += ["    for (unsigned i = 0; i < %du; i++) {" % len(d),
                  "        unsigned char *q = vp_ro_reg[vp_ro_dr[i]] + vp_ro_do[i];",
                  "        vp_ro_dold[i] = *q; *q = vp_ro_dv[i];", "    }"]
    for i, (r, o, to, too) in enumerate(fx):
        block.append("    { void *q = (void *)(%s + %d); memcpy(vp_ro_fold[%d], %s + %d, 8); memcpy(%s + %d, &q, 8); }"
                     % (base(to), too, i, base(r), o, base(r), o))
    block += ["    vp_ro_on = 1;", "}", "static void vp_ro_unapply(void)", "{"]
    for i, (r, o, _to, _too) in reversed(list(enumerate(fx))):
        block.append("    memcpy(%s + %d, vp_ro_fold[%d], 8);" % (base(r), o, i))
    if d:
        block += ["    for (unsigned i = %du; i-- > 0;) vp_ro_reg[vp_ro_dr[i]][vp_ro_do[i]] = vp_ro_dold[i];" % len(d)]
    block += ["    vp_ro_on = 0;", "}"]
    if mode == "product":
        # its own pre-state or results are part of the candidate's change: the path reaches it
        # its own pre-state where the two share memory: every path starts from it (a differing
        # result marks the path where it is returned, vp_rr_ret above)
        differs = ("    vp_own_view_differs();" if view.get("differs", bool(d))
                   else "    /* the shared pre-state; its object and results are its own where they differ */")
        block += ["void vp_own_enter(void)", "{", "    vp_ro_apply();", differs, "}",
                  "void vp_own_leave(void)", "{", "    vp_ro_unapply();", "}"]
    block.append("")
    if _SETUP_HEAD not in t or _SETUP.search(t) is None:
        raise NotOwn("the harness has no vp_harness_setup this reading can extend")
    reg = ["    /* own_harness.py: the regions the candidate's own view writes */"]
    touched = set(r for r, _o, _v in d) | {r for r, _o, _t, _x in fx if r not in xr} | \
        {to for _r, _o, to, _x in fx if to not in xr}
    for rid in sorted(touched):
        var = lay(rid)
        if var is None:
            raise NotOwn(f"region {rid} is not laid down by the harness's setup")
        reg.append("    vp_ro_reg[%d] = (unsigned char *)%s;" % (rid, var))
    if own_names:
        xr0 = view.get("extra") or {}
        reg += [re.sub(r"\bvp_rr_(?!left\b|region\b)", "vp_ro_", x) for x in view["replay_regs"]
                if "vp_rr_seq" not in x]
        # a region only the candidate's run carved is the view's own block, not one the setup lays down
        reg = [re.sub(r"^(\s*vp_ro_reg\[(\d+)\] = )\(unsigned char \*\)vp_r\d+;",
                      lambda m: m.group(1) + "vp_ro_x%s;" % m.group(2) if int(m.group(2)) in xr0 else m.group(0), x)
               for x in reg]
        if not has_shared:
            reg += ["    memset(vp_rr_seq, 0, sizeof vp_rr_seq);", "    vp_track(vp_rr_seq, sizeof vp_rr_seq);"]
    for i, x in enumerate(reg):
        m = re.match(r"^(\s*vp_ro_reg\[(\d+)\] = \(unsigned char \*\))(vp_r\d+);", x)
        if m and not re.search(r"\b%s\b" % m.group(3), h_text):
            at = lay(int(m.group(2)))
            if at is None and int(m.group(2)) not in set(map(int, view["regions"])):
                raise OwnRegionOutside(
                    f"region {m.group(2)} is carved only in the candidate's own run and its view holds no block "
                    f"for it (OWN_REGION_OUTSIDE_CONTRACT): the contract's carve has region(s) "
                    f"{', '.join(map(str, sorted(map(int, view['regions']))))}, so no edit of the harness lays it down")
            if at is None:
                raise NotOwn(f"region {m.group(2)}, which the candidate's replayed results point into, "
                             f"is not laid down by the harness ({m.group(3)} is not declared; an edit of the "
                             f"harness may have removed it)")
            reg[i] = m.group(1) + at + ";"
    # an own block's exact function entries, by name, as H lays its regions' (materialize: vp_program_function)
    for x, fs in sorted((view.get("extra_functions") or {}).items()):
        if int(x) not in xr:
            continue
        import materialize
        reg += ["    *(void **)(vp_ro_x%d + %d) = vp_program_function(0x%08xu, \"%s\");"
                % (int(x), int(o), materialize.program_function_key(n), n) for o, n in fs]
    # the view's own blocks are memory the candidate may write: the runtime restores them between the versions
    reg += ["    vp_track(vp_ro_x%d, sizeof vp_ro_x%d);" % (x, x) for x in sorted(xr)]
    if mode == "alone":
        reg.append("    vp_ro_apply();")
    if ANCHOR in t:
        t = t.replace(ANCHOR, "\n".join(reg) + "\n" + ANCHOR, 1)
    else:
        # an agent-edited setup without the anchor: the view's lines close the setup (the input's
        # locations are not the view's to write, so the order against the input's writes is free)
        m = _SETUP.search(t)
        t = t[:m.end(1)] + "\n".join(reg) + "\n" + t[m.end(1):]
    head = _SETUP_HEAD
    if view["extent"] != view["shared_extent"] and mode == "product":
        head += "    vp_sink_own_extent(%d);   /* the candidate's own object (own_harness.py) */\n" % view["extent"]
    t = t.replace(_SETUP_HEAD, "\n".join(block) + "\n" + head, 1)
    if mode == "alone" and view["extent"] != view["shared_extent"]:
        t = "/* vp_own_extent %d */\n" % view["extent"] + t
    return t


# the causes a candidate is left undecided for where no own harness is admitted (no fallback to H)
NO_BUILD = "CANDIDATE_NO_BUILD"
NOT_ADMITTED = "CANDIDATE_HARNESS_NOT_ADMITTED"


def _shared(why, cause=NOT_ADMITTED, **kw):
    """No own harness: the cause, and why. Judging the candidate on H instead is only the ablation."""
    return dict({"harness": SHARED, "why": why, "equal": False, "cause": cause}, **kw)


# a candidate whose PoC build fails is judged on the contract's harness, and its verdict says so
BUILD_FAILED = "the candidate's program does not build"
BUILD_FAILED_VUL = "the PoC build fails with the vulnerable version's F too"


def build_failure(target, reason):
    """The reason the shared harness is kept where the candidate's PoC run did not build (no-build): the
    candidate's program does not build, or, where the vulnerable program's own run (VUL_AGAIN) did not
    build either, the failure is not the candidate's. Ends with the build's first error line."""
    err = next((ln.strip() for ln in str(reason or "").splitlines() if ln.strip()), "")[:200]
    try:
        with open(os.path.join(own_dir(target, VUL_AGAIN), "own_capture.json")) as fh:
            vul = json.load(fh).get("status")
    except (OSError, ValueError, AttributeError):
        vul = None
    if vul == "no-build":
        return (f"{BUILD_FAILED_VUL}, so the failure is not the candidate's; it is judged on the vulnerable "
                f"version's harness (no-build: {err})")
    return f"{BUILD_FAILED}, so it is judged on the vulnerable version's harness (no-build: {err})"


def build(target, cand, harness_c, N, part, work, cand_text=None, cand_c=None, s_v=None, carve_dir=None, poc=None):
    """The candidate's own harness over the contract's harness_c: a record {"harness": own or
    shared_harness, "why", "equal" (own and the same as the shared), "product", "alone" (the two
    texts' paths where own differs), "extent", "shared_extent", "delta" (bytes), "replay"
    ("own" or "same")}. Never raises: what stops it is the reason the shared harness is kept."""
    import materialize
    ext = os.path.splitext(target.vulnerable)[1] or ".c"
    cand_c = cand_c or target.path(cand + ext)
    if cand_text is None:
        with open(cand_c, errors="replace") as fh:
            cand_text = fh.read()
    if same_program(target, cand_text):
        return {"harness": OWN, "equal": True, "why": "the candidate's F is the program's own, so its "
                                                      "PoC run is the vulnerable one"}
    if part != "C_vul" and not carve_dir:
        return _shared("the contract is the impact extension C, and the carve its harness was emitted from is "
                       "not known")
    odir = own_dir(target, cand, carve_dir)
    if not os.path.exists(os.path.join(odir, "carve.json")):
        st = {}
        try:
            with open(os.path.join(odir, "own_capture.json")) as fh:
                st = json.load(fh)
        except (OSError, ValueError):
            pass
        if not st:
            return _shared("no own capture of the candidate's PoC run")
        if st.get("status") == "no-build":
            why = build_failure(target, st.get("reason")).replace(", so it is judged on the vulnerable version's "
                                                                  "harness", "")
            return _shared(why, cause=NO_BUILD if why.startswith(BUILD_FAILED) else NOT_ADMITTED)
        return _shared("the candidate's own PoC run gave no carve (%s%s)" % (
            st.get("status"), ": " + str(st.get("reason") or st.get("entries") or "")[:160]
            if st.get("reason") or st.get("entries") else ""))
    cdir = carve_dir or materialize.carve_dir(target)
    with open(harness_c, errors="replace") as fh:
        h_text = fh.read()
    view = None                      # built before emit; kept for the candidate-side layout round where emit refuses
    try:
        if cdir is None:
            raise NotOwn("the contract was not derived from a carve")
        vcarve = contract_carve(target, cdir)
        inputs = input_locations(h_text, N, vcarve.target_region)
        if inputs["open"] is None:
            # an agent-edited H: its input locations from two native runs of its setup
            inputs = native_inputs(target, h_text, N, vcarve, poc, work)
        pcarve = align(vcarve, odir)
        obj_site, obj_absent = getattr(pcarve, "own_object_site", None), getattr(pcarve, "own_object_absent", False)
        missing = unresolved_functions(target, pcarve)
        boundary_ext = None
        if missing:
            # the candidate's own run reaches program functions outside the module; their
            # definitions extend the boundary for BOTH versions in this candidate's judgment (own_boundary.py)
            import own_boundary
            ext = own_boundary.extension(target, missing)
            # one with no definition to bring in stays outside the boundary, as boundary.py leaves a callee it
            # cannot find: vp_program_function gives it no address, so a call through that word ends the path
            still = ext["missing"]
            if not ext["added"]:
                raise NotOwn("an own block holds exact function entries whose definitions cannot be brought "
                             "into the boundary: %s" % ", ".join(still[:6]) + (" ..." if len(still) > 6 else ""))
            os.makedirs(work, exist_ok=True)
            p = os.path.join(work, "own_boundary.json")
            with open(p, "w") as fh:
                json.dump(ext, fh, indent=1)
            os.environ[own_boundary.ENV] = p
            boundary_ext = {"added": ext["added"], "units": [u["rel"] for u in ext["units"]], "file": p,
                            "outside": still,
                            "why": "exact function entries in blocks only the candidate's own run carved"}
        nz = noise(target, vcarve, carve_dir)
        pcarve = denoise(vcarve, pcarve, nz)
        bad = [i for i in arg_differences(vcarve, pcarve, inputs["args"]) if i not in ((nz or {}).get("args") or ())]
        if bad:
            raise NotOwn("argument(s) %s differ in the candidate's run" % ", ".join(map(str, bad)))
        s_v = int(s_v if s_v is not None else target.sink_bytes(N))
        os.makedirs(work, exist_ok=True)
        s_p = own_extent(target, vcarve, pcarve, s_v, h_text, work, cand_c)
        if s_p <= 0:
            raise NotOwn(f"the candidate's object would be {s_p} bytes")
        import harness_check as hc
        try:
            with open(target.path("closure.h"), errors="replace") as fh:
                ctext = fh.read()
        except OSError:
            ctext = ""
        d = delta(vcarve, pcarve, inputs, s_v, s_p, nz, stub=hc.stub_regions(target, vcarve, work, ctext))
        keep = _ranges({r: o for r, o in inputs["regions"].items() if r in vcarve.regions})
        real = run_real(h_text, vcarve)
        rdiff = replay_differs(vcarve, pcarve, keep, real)
        shared_callees, shared_calls = set(), {}
        if rdiff and inputs["replay"]:
            # the input lives in a replayed result: that result stays the shared harness's (it is the
            # domain's), the candidate's own run gives the others
            names = _RR_NAMES.search(h_text)
            names = names.group(1).split(",") if names and names.group(1) else []
            leaf = hc.leaf_calls(h_text)
            for k in inputs["replay_callees"]:
                if isinstance(k, int) and k >= len(names):
                    raise NotOwn("the input feeds a replayed result this reading cannot name")
                nm = names[k] if isinstance(k, int) else k
                # the calls that hold it: a replayed block's, or those a leaf's wrapper tests
                ks = (inputs.get("replay_calls") or {}).get(k) if isinstance(k, int) else leaf.get(k)
                if isinstance(ks, set) and ks and nm in names:
                    shared_calls.setdefault(nm, set()).update(ks)
                else:
                    shared_callees.add(nm)
            shared_calls = {n: sorted(ks) for n, ks in shared_calls.items() if n not in shared_callees}
            pcarve = keep_shared(vcarve, pcarve, shared_callees, shared_calls)
            rdiff = replay_differs(vcarve, pcarve, keep, real)
        fx = getattr(pcarve, "own_fixups", [])
        rec = {"harness": OWN, "equal": not d and not fx and s_p == s_v and not rdiff, "extent": s_p,
               "shared_extent": s_v, "fixups": len(fx), "extra_regions": getattr(pcarve, "own_extra", []),
               "inputs_from": "native runs of H" if inputs.get("native") else "H's text",
               "noise": None if nz is None else {"bytes": sum(len(v) for v in nz["bytes"].values()),
                                                  "args": sorted(nz["args"]), "records": len(nz["records"])},
               "delta": len(d), "replay": "own" if rdiff else "same", "boundary_extension": boundary_ext,
               "run_real": real, "shared_calls": shared_calls,
               "notes": list(getattr(pcarve, "own_notes", [])),
               "object_site": obj_site, "object_absent": obj_absent,
               "why": "" if d or fx or s_p != s_v or rdiff else "the candidate's own run gives the shared pre-state"}
        if rec["equal"]:
            return rec
        # bytes of the candidate's object past the shared object's end are its object's, not a
        # pre-state the two versions share and differ on
        inside = [x for x in d if not (x[0] == vcarve.target_region and x[1] >= s_v)]
        view = {"target_region": vcarve.target_region, "regions": sorted(vcarve.regions), "delta": d,
                "extent": s_p, "shared_extent": s_v, "differs": bool(inside) or bool(fx), "fixups": fx,
                "extra": {x: pcarve.materialized_bytes(x) for x in getattr(pcarve, "own_extra", [])},
                "extra_functions": extra_functions(pcarve),
                "differing": differing_results(vcarve, pcarve) if rdiff else {},
                "shared_callees": sorted(shared_callees), "shared_calls": shared_calls}
        # each region's base and size in the two runs, and the carve's pointer words into it
        view["geometry"], view["geometry_own"] = materialize.geometry(vcarve), materialize.geometry(pcarve)
        view["pointers_into"] = {}
        for r, v in vcarve.regions.items():
            for q in v.get("pointers") or []:
                if q.get("to_region") is not None:
                    view["pointers_into"].setdefault(int(q["to_region"]), []).append(
                        (int(r), int(q["off"]), int(q["to_off"])))
        if rdiff:
            defs, regs, names = _replay(pcarve, keep, real)
            view.update(replay_defs=defs, replay_regs=regs, replay_names=names,
                        based_writes=based_writes(pcarve, names))
        for mode in ("product", "alone"):
            path = os.path.join(work, f"harness_own_{mode}.c")
            with open(path, "w") as fh:
                fh.write(emit(h_text, view, mode))
            rec[mode] = path
        rec["delta_bytes"] = [[r, o, v] for r, o, v in d[:64]]
        return rec
    except OwnRegionOutside as e:
        return _shared(str(e))                   # not a layout the candidate-side edit can state: no round
    except NotOwn as e:
        # with the view: the own view exists and H's setup did not lay it down, the one case an edit can state
        return _shared(str(e), **({"view": view} if view is not None else {}))
    except Exception as e:                       # a capture this reading does not know: not admitted
        return _shared(f"the own harness could not be built ({type(e).__name__}: {str(e)[:160]})")


def _fn_lines(kleeout, fn):
    """(lines of fn holding code, lines of fn covered) from KLEE's run.istats, or None without it."""
    path = os.path.join(kleeout, "run.istats")
    if not os.path.exists(path):
        return None
    code, cov, events, cur = set(), set(), [], ""
    with open(path, errors="replace") as fh:
        for ln in fh:
            if ln.startswith("events:"):
                events = ln.split()[1:]
            elif ln.startswith("fn="):
                cur = ln[3:].strip()
            elif cur == fn and ln[:1].isdigit():
                p = ln.split()
                if len(p) < 2 + len(events) or not events:
                    continue
                line, vals = int(p[1]), dict(zip(events, p[2:]))
                code.add(line)
                if int(vals.get("Icov", "0") or 0) > 0:
                    cov.add(line)
    return code, cov


def delta_reach(target, cand_c, kleeout, contract, cand, vul_fn=None):
    """The lines of f the candidate's change touches (loop.changed_lines, in F's file, those holding code), less
    those the contract's H did not reach either (its COV record), against f's covered lines in this run: {"lines",
    "covered", "missing"}, or None where there is nothing to check (no change, no run.istats)."""
    import loop
    with open(target.path(target.vulnerable), errors="replace") as fh:
        vul = fh.read()
    with open(cand_c, errors="replace") as fh:
        ctext = fh.read()
    f_file = os.path.basename(target.source_file or target.vulnerable)
    lines, _other = loop.in_file(loop.changed_lines(vul, ctext), vul, f_file)
    if not lines:
        return None
    got = _fn_lines(kleeout, vul_fn or target.function + "_vul")
    if got is None:
        return None
    code, cov = got
    miss_h = (((contract.get("loop") or {}).get("coverage") or {}).get("impacted_missing") or {}).get(cand) or []
    miss_h = {int(str(x).rsplit(":", 1)[-1]) for x in miss_h if str(x).rsplit(":", 1)[-1].isdigit()}
    want = [l for l in lines if l in code and l not in miss_h]
    out = {"lines": want, "covered": [l for l in want if l in cov], "missing": [l for l in want if l not in cov]}
    # and the candidate's own lines (its side of the diff, its numbering) in its own frame
    import branchcov
    own = branchcov.changed_lines(vul, ctext)
    pg = branchcov.fn_lines(kleeout, target.function + "_patched")
    if own and pg is not None:
        pcode, pcov = pg
        ow = [l for l in own if l in pcode]
        miss = [l for l in ow if l not in pcov]
        # a line behind a guard that is a constant inside F is dead for this F (deadlines.py): reported
        # as unreachable, never as missed, and not a coverage requirement
        dead = set()
        cnd_ll = os.path.join(os.path.dirname(os.path.abspath(kleeout)), "cnd.ll")
        if miss and os.path.exists(cnd_ll):
            import deadlines
            with open(cnd_ll, errors="replace") as fh:
                dead = deadlines.dead_lines(fh.read(), target.function)
        out.update(own_lines=[l for l in ow if l not in dead or l in pcov], own_covered=[l for l in ow if l in pcov],
                   own_missing=[l for l in miss if l not in dead], own_unreachable=[l for l in miss if l in dead])
        out["missing"] = out["missing"] + [f"own {l}" for l in out["own_missing"]]
    return out


def delta_feedback(target, delta, kleeout):
    """The candidate-side agent's feedback for CANDIDATE_DELTA_NOT_REACHED: the f lines and the candidate's own
    lines not reached, and for each condition on its own changed lines the outcome never taken (branchcov)."""
    import branchcov
    out = []
    fl = [l for l in delta.get("missing") or [] if not str(l).startswith("own ")]
    if fl:
        out.append("lines of f the change touches not reached: " + " ".join(map(str, fl)))
    if delta.get("own_missing"):
        out.append("the candidate's own changed lines not reached: " + " ".join(map(str, delta["own_missing"])))
    br = branchcov.outcomes(kleeout, target.function + "_patched", delta.get("own_lines") or [])
    miss = [f"line {b['line']}: the {'true' if not b['true'] else 'false'} outcome is never taken"
            for b in br if not (b["true"] and b["false"])]
    if miss:
        out.append("conditions of the change taken one way only: " + "; ".join(miss))
    return "; ".join(out)


def check(ppoc, replay):
    """The own harness against the candidate's real PoC run, under ASan: the PoC input through
    it with the candidate fails M (the bound fires or the guard page faults) iff the real run
    reproduces the report. None where they agree; else (signal, detail)."""
    if not ppoc or ppoc.get("status") != "ok":
        return ("OWN_HARNESS_UNCHECKED", "the candidate's PoC run gave no outcome to check against")
    if not replay or not replay.get("ran"):
        return ("OWN_HARNESS_UNCHECKED", "the PoC input could not be replayed through the own harness"
                + (f" ({replay.get('why')})" if replay and replay.get("why") else ""))
    fails = bool(replay.get("declared") or replay.get("faulted")) and not replay.get("excluded")
    real = bool(ppoc.get("reproduced"))
    if fails == real:
        return None
    how = ("the bound fires" if replay.get("declared") else "the guard page faults") if fails else "M holds"
    return ("POC_CONTRADICTS", f"the candidate's own harness on the PoC input: {how}; the PoC on the "
            f"candidate in the program's image: " + ("reproduces the report" if real else
                                                     f"another error ({ppoc.get('kind')})" if ppoc.get("crashed")
                                                     else "no error"))


def poc_input(contract, cpath, part):
    """The PoC run's input as a replay line for this contract: C_vul's PoC. Under C (the impact extension) the
    impact deltas are left off, so the replay holds them at zero, the captured state of the PoC run; C's own
    "poc" is a witness its derivation searched for at its longer length, with arbitrary deltas."""
    return _poc(contract, cpath, part)[0]


def poc_declared(contract, cpath, part):
    """Whether M failed on poc_input's input in the replay of the contract it comes from (C_vul's under C)."""
    return bool(_poc(contract, cpath, part)[1].get("declared"))


def _poc(contract, cpath, part):
    """(poc_input's line, the PoC record it comes from)."""
    if part == "C":
        ext = (contract.get("impact_extension") or {}).get("extends") or ""
        base = ext if os.path.isabs(ext) else os.path.join(os.path.dirname(cpath), ext)
        try:
            cv = json.loads(open(base, errors="replace").read())
            got = (cv.get("poc") or {}).get("bytes")
            if got:
                return (impact_zeros(got, int((cv.get("domain") or {}).get("input_bytes") or 0),
                                     impact_bytes(contract, cpath)), cv.get("poc") or {})
        except (OSError, ValueError):
            pass
    p = contract.get("poc") or {}
    return p.get("bytes"), p


# the impact objects C's harness declares after the domain (materialize's impact tail, own_edit's reach widening)
_IMPACT_OBJ = re.compile(r"static\s+unsigned\s+char\s+(\w+)\s*\[\s*(\d+)\s*\]\s*;\s*"
                         r"vp_make_symbolic\(\s*\1\s*,\s*sizeof\s+\1\s*,\s*\"(vp_impact|vp_intro_\w*)\"\s*\)")


def impact_bytes(contract, cpath):
    """The bytes of C's impact objects (vp_impact, vp_intro_*), from its harness text; 0 if it cannot be read."""
    name = (contract.get("harness") or {}).get("name") or ""
    try:
        text = open(os.path.join(os.path.dirname(cpath), name), errors="replace").read() if name else ""
    except OSError:
        return 0
    return sum(int(m.group(2)) for m in _IMPACT_OBJ.finditer(text))


def impact_zeros(poc, n, k):
    """C_vul's PoC line as a line for C: its first n bytes fill the domain, then k zero bytes hold C's impact objects at
    the captured state, then the rest of the line for the objects after them, as under C_vul. The line is longer than
    the domain where C_vul's PoC carries more; without the zeros its tail would feed vp_impact and the PoC replay
    would run a state the PoC run never had."""
    if not k or not n or len(poc) <= n:
        return poc
    return list(poc[:n]) + [0] * k + list(poc[n:])
