#!/usr/bin/env python3
"""widen.py -- the vulnerability's input domain by path widening from the PoC, until the path
satisfies the reach and the trigger (the input domain is the output of reproducing the bug).

1. The statically contributing locations of F's entry state: the backward slice, over data and control dependence, of
   the blocks that hold the reported access at l (extend.region_slice), as bytes: a captured integer's, an integer
   argument's, a recorded call's first return, a scan's first bytes. Pointers stay concrete.
2. One harness with every one of those bytes symbolic, each not yet widened held at its PoC value by a klee_assume, so
   the first run is the PoC's path alone. The bug is known, so that run must fail M; a run that does not is the
   environment's failure (the agent's to repair), and widening stops.
3. Each contributing variable (an origin's bytes), the access's own first, is released whole and kept where the run
   still fails M within its time; else its bytes are released one by one from the low byte, so its range grows outward
   from the PoC's value, each kept on the same test.
4. The domain is the released bytes that occur in the last run's violating paths' constraints; it stands where some
   path of that run does not fail M (the domain separates).

    widen(target, carve, closure_text, work, seconds=120, budget=1800) -> {"ok", "locs", "held", "steps", ...}
"""
from __future__ import annotations
import glob, json, os, re, time

ENV = "VP_DOMAIN_WIDEN"
MAX_BYTES = int(os.environ.get("VP_WIDEN_MAX_BYTES") or 48)
SCAN_BYTES = 16
RULE = "path widening from the PoC (widen.py)"
_SEL = re.compile(r"\(select\s+(vp_input|vp_sink)\s+\(_\s+bv(\d+)\s+32\s*\)\s*\)")
_VP_IN = re.compile(r"^(\s*)(?:const\s+)?unsigned char \*\s*vp_in\s*=[^\n]*;\s*$", re.M)


def enabled(env=None):
    return (env if env is not None else os.environ).get(ENV) == "1"


def access_blocks(ll, fn, line):
    """The indices of F's blocks with an instruction at the reported line."""
    import extend, controldeps
    import slice as vp_slice
    ssa = vp_slice.ssa_form(ll)
    _p, lines, _t = vp_slice._function(ssa, fn)
    dbg = {k: int(v) for k, v in extend._DILOC.findall(ssa)}
    out = []
    for i, (_lab, body) in enumerate(controldeps.blocks(lines or [])):
        for ln in body:
            m = extend._DBGREF.search(ln)
            if m and dbg.get(m.group(1)) == line:
                out.append(i)
                break
    return out


def to_bytes(carve, origin):
    """The byte locations one slice origin stands for (pointers left concrete), those D1 admits."""
    import domain_gate as DG
    k, out = origin.get("kind"), []
    if k == "captured":
        out = [(origin["region"], int(origin["off"]) + j) for j in range(int(origin.get("width") or 1))]
    elif k == "argument":
        out = [("arg", int(origin["index"]), j) for j in range(min(8, int(origin.get("width") or 8)))]
    elif k == "call":
        rec = DG._ret_record(carve, origin["name"])
        if rec:
            out = [("ret", origin["name"], j) for j in range(min(8, len(bytes.fromhex(rec["ret"]))))]
    elif k == "scan":
        raw = carve.region_bytes(origin["region"]) or b""
        out = [(origin["region"], j) for j in range(int(origin["from"]), min(len(raw), int(origin["from"]) + SCAN_BYTES))]
    return [l for l in out if not DG.d1(carve, [l])]


def contributing(target, carve, work):
    """[{"kind", "line", "bytes"}]: the statically contributing variables, the reported line's first."""
    import extend
    fr = (target.report or {}).get("frame") or []
    line = fr[3] if len(fr) > 3 else None
    ll = extend.emit_plain(target, target.path(target.vulnerable), os.path.join(work, "vul_plain.ll"))
    origins = extend.region_slice(ll, target.function, access_blocks(ll, target.function, line), carve, {},
                                  getattr(target, "sink_arg", None))
    seen, out = set(), []
    for o in sorted(origins, key=lambda o: o.get("line") != line):
        bs = [b for b in to_bytes(carve, o) if b not in seen]
        seen |= set(bs)
        if bs:
            out.append({"kind": o.get("kind"), "line": o.get("line"), "bytes": bs})
    return out


def held_text(base_text, poc, held):
    """The harness with every held input byte assumed at its PoC value, right after vp_in is set."""
    m = _VP_IN.search(base_text)
    if not m:
        raise RuntimeError("the harness sets no vp_in to hold bytes on")
    ind = m.group(1)
    lines = "".join("%sklee_assume(vp_in[%d] == 0x%02x); /* widen.py: held at the PoC's value */\n" % (ind, k, poc[k])
                    for k in sorted(held))
    return base_text[:m.end()] + "\n" + lines + base_text[m.end():]


# an object offset KLEE wrote as base + stride * a signed/unsigned input read: (base, stride, first input byte,
# width in bytes). The address is "... (Add w64 BASE (Mul w64 STRIDE (SExt w64 (ReadLSB wN OFF vp_input)))) arr".
_OFF_READ = re.compile(r"\(\s*(?:S|Z)Ext\s+w\d+\s+\(ReadLSB\s+w(\d+)\s+(\d+)\s+vp_input\)")
_OFF_MUL = re.compile(r"\(\s*Mul\s+w\d+\s+(\d+)\s*\(\s*(?:S|Z)Ext")
_OFF_ADD = re.compile(r"\(\s*Add\s+w\d+\s+(\d+)")
_RANGE = re.compile(r"range:\s*\[\s*(\d+)\s*,\s*(\d+)\s*\]")


def _affine_offset(address):
    """(base, stride, [domain-relative input byte indices]) of an object offset that is affine in vp_input, or
    None. The input bytes are object-relative here; the caller subtracts the redzone to get the domain index."""
    r = _OFF_READ.search(address or "")
    if not r:
        return None
    width, off = int(r.group(1)) // 8, int(r.group(2))
    mul = _OFF_MUL.search(address)
    stride = int(mul.group(1)) if mul else 1
    add = _OFF_ADD.search(address)
    base = int(add.group(1)) if add else 0
    return base, stride, list(range(off, off + max(1, width)))


# the native guard page past the object the VAL replay places; an access up to object + extent + this window
# faults on it, so M sees it there. A page here (the far overshoot an unbounded index makes is orders larger).
GUARD_WINDOW = 4096


def over_extent_bounds(kout, errs, rz, extent):
    """For a run's object-bound violations (ptr/vpm) whose address is affine in released input bytes and whose span
    exceeds the object, {frozenset(domain byte indices): hi}: the inclusive upper bound on the bytes' unsigned value
    that keeps the index's displacement within the object's extent plus the native guard page, where the native
    replay can confirm it. The affine base is an offset into a const array or an absolute address, so the bound is on
    stride * value (the displacement), not on the absolute offset; only a far overshoot is bounded away."""
    out, window = {}, extent + GUARD_WINDOW
    for stem, (kind, text) in (errs or {}).items():
        if kind not in ("ptr", "vpm"):
            continue
        info = text.split("address:", 1)[1] if "address:" in text else ""
        aff = _affine_offset(info.split("example:", 1)[0] if info else "")
        if not aff:
            continue
        base, stride, obytes = aff
        rng = _RANGE.search(info)
        if not rng or int(rng.group(2)) - int(rng.group(1)) <= window:
            continue                              # the access stays within the object and its guard page: confirmable
        if stride <= 0 or stride > window:
            continue                              # the stride alone overshoots: no value keeps it in the window
        dbytes = frozenset(b - rz for b in obytes if b - rz >= 0)
        if not dbytes:
            continue
        hi = window // stride
        out[dbytes] = min(out.get(dbytes, hi), hi)
    return out


OFFSET_RULE = "offset within the object's guard page"
_KTOK = re.compile(r"[()]|[^\s()]+")
_UINT = {8: "uint8_t", 16: "uint16_t", 32: "uint32_t", 64: "uint64_t"}
_ARITH = {"Add": "+", "Sub": "-", "Mul": "*", "And": "&", "Or": "|", "Xor": "^"}


def _kexpr(text):
    """KLEE's printed expression as nested lists, its labels (N0:) resolved, or None."""
    toks, pos, labels = _KTOK.findall(text or ""), 0, {}

    def node():
        nonlocal pos
        t = toks[pos]
        pos += 1
        if t.endswith(":"):
            labels[t[:-1]] = e = node()
            return e
        if t == "(":
            out = []
            while toks[pos] != ")":
                out.append(node())
            pos += 1
            return out
        if t == ")":
            raise ValueError(t)
        return labels.get(t, t)
    try:
        e = node()
    except (IndexError, ValueError, RecursionError):
        return None
    return e if pos == len(toks) else None


_CMP = {"Eq": "==", "Ne": "!=", "Ult": "<", "Ule": "<=", "Ugt": ">", "Uge": ">=",
        "Slt": "<", "Sle": "<=", "Sgt": ">", "Sge": ">="}
_SINT = {8: "int8_t", 16: "int16_t", 32: "int32_t", 64: "int64_t"}
_XOR_MAX = 8        # a byte address formed as ((n >> 3) ^ 3) (leptonica's GET_DATA_BIT) moves at most this far


def _mask(w):
    return (1 << w) - 1


def _signed(v, w):
    """The two's-complement value of the w-bit pattern v."""
    v &= _mask(w)
    return v - (1 << w) if v >> (w - 1) else v


def _c(w, text):
    """C text of the w-bit pattern `text` as a uint64_t, masked where the width is below 64."""
    return "((uint64_t)(%s) & %dULL)" % (text, _mask(w)) if w < 64 else "((uint64_t)(%s))" % text


def _sx(c, w):
    """C text: the w-bit pattern `c` (a uint64_t) sign-extended to int64_t."""
    if w in _SINT:
        return "((int64_t)(%s)(%s)(%s))" % (_SINT[w], "uint%d_t" % w, c)
    s = 1 << (w - 1)
    return "((int64_t)(((uint64_t)(%s) ^ %dULL) - %dULL))" % (c, s, s)


def _width(x):
    """The width of KLEE's typed expression `x`, or None for a bare constant or a boolean."""
    if isinstance(x, list) and len(x) == 2 and re.fullmatch(r"w\d+", str(x[0])) and str(x[1]).isdigit():
        return int(x[0][1:])
    if isinstance(x, list) and len(x) > 1 and re.fullmatch(r"w\d+", str(x[1])):
        return int(x[1][1:])
    return None


def _cond_c(e, rz, n, poc):
    """(C text that is 0 or 1, the truth on `poc`) of KLEE's boolean expression `e`: a comparison of two
    expressions over the domain, And/Or/Xor/Not of booleans, or true/false. ValueError for any other form."""
    if e == "true":
        return "1", True
    if e == "false":
        return "0", False
    if not isinstance(e, list) or not e:
        raise ValueError("form")
    op = e[0]
    if op in ("Eq", "Ne") and len(e) == 3 and (e[1] in ("true", "false") or e[2] in ("true", "false")):
        k, x = (e[1], e[2]) if e[1] in ("true", "false") else (e[2], e[1])
        c, v = _cond_c(x, rz, n, poc)
        same = (k == "true") == (op == "Eq")          # (Eq false X) is KLEE's negation of X
        return ("(%s)" % c, v) if same else ("(!(%s))" % c, not v)
    if op in _CMP and len(e) == 3:
        w = next((x for x in (_width(e[1]), _width(e[2])) if x), None)
        if not w:
            raise ValueError("a comparison of two constants")
        (a, va), (b, vb) = _arg(e[1], w, rz, n, poc), _arg(e[2], w, rz, n, poc)
        if op in ("Slt", "Sle", "Sgt", "Sge"):
            sa, sb = _signed(va, w), _signed(vb, w)
            return "(%s %s %s)" % (_sx(a, w), _CMP[op], _sx(b, w)), eval("sa %s sb" % _CMP[op])
        return "((uint64_t)(%s) %s (uint64_t)(%s))" % (a, _CMP[op], b), eval("va %s vb" % _CMP[op])
    if op in ("And", "Or", "Xor") and len(e) == 3:
        (a, va), (b, vb) = _cond_c(e[1], rz, n, poc), _cond_c(e[2], rz, n, poc)
        if op == "And":
            return "((%s) && (%s))" % (a, b), va and vb
        if op == "Or":
            return "((%s) || (%s))" % (a, b), va or vb
        return "((%s) != (%s))" % (a, b), va != vb
    if op == "Not" and len(e) == 2:
        a, va = _cond_c(e[1], rz, n, poc)
        return "(!(%s))" % a, not va
    raise ValueError(op)


def _arg(x, w, rz, n, poc):
    """(C text, value) of an operand of width w: a bare constant, or an expression that must have that width."""
    if isinstance(x, str) and x.isdigit():
        return "%dULL" % (int(x) & _mask(w)), int(x) & _mask(w)
    c, wx, v = _offset_c(x, rz, n, poc)
    if wx != w:
        raise ValueError("operand width")
    return c, v


def _offset_c(e, rz, n, poc):
    """(C text over vp_in as a uint64_t, width, value on `poc`) of KLEE's expression `e` over the domain's
    bytes. ValueError for a form not translated: another array, a byte outside the domain, a symbolic index."""
    def byte(k):
        d = int(k) - rz
        if not 0 <= d < n:
            raise ValueError("a byte outside the domain")
        return d

    def arg(x, w):
        return _arg(x, w, rz, n, poc)
    if isinstance(e, list) and len(e) == 2 and re.fullmatch(r"w\d+", str(e[0])) and str(e[1]).isdigit():
        w = int(e[0][1:])                                  # a constant printed with its width, (w24 21)
        if not 1 <= w <= 64:
            raise ValueError("width")
        return "%dULL" % (int(e[1]) & _mask(w)), w, int(e[1]) & _mask(w)
    if not isinstance(e, list) or len(e) < 3 or not re.fullmatch(r"w\d+", str(e[1])):
        raise ValueError("form")
    op, w = e[0], int(e[1][1:])
    if not 1 <= w <= 64:
        raise ValueError("width")
    mask = _mask(w)
    if op == "Read" and w == 8 and e[3] == "vp_input":
        d = byte(e[2])
        return "((uint64_t)vp_in[%d])" % d, 8, poc[d]
    if op in ("ReadLSB", "ReadMSB") and e[3] == "vp_input":
        ds = [byte(int(e[2]) + i) for i in range(w // 8)]
        sh = [8 * i for i in range(len(ds))]
        if op == "ReadMSB":
            sh.reverse()
        return ("(%s)" % " | ".join("((uint64_t)vp_in[%d] << %d)" % x for x in zip(ds, sh)), w,
                sum(poc[d] << s for d, s in zip(ds, sh)))
    if op == "ZExt":
        c, wx, v = _offset_c(e[2], rz, n, poc)
        if wx > w:
            raise ValueError("width")
        return c, w, v
    if op == "SExt":
        c, wx, v = _offset_c(e[2], rz, n, poc)
        if wx > w:
            raise ValueError("width")
        return _c(w, _sx(c, wx)), w, _signed(v, wx) & mask
    if op in _ARITH:
        (a, va), (b, vb) = arg(e[2], w), arg(e[3], w)
        v = {"+": va + vb, "-": va - vb, "*": va * vb, "&": va & vb, "|": va | vb, "^": va ^ vb}[_ARITH[op]]
        return _c(w, "(uint64_t)%s %s (uint64_t)%s" % (a, _ARITH[op], b)), w, v & mask
    if op in ("UDiv", "URem"):
        (a, va), (b, vb) = arg(e[2], w), arg(e[3], w)
        v = (va // vb if op == "UDiv" else va % vb) if vb else 0      # KLEE ends a path that divides by zero
        return _c(w, "%s == 0 ? 0 : %s %s %s" % (b, a, "/" if op == "UDiv" else "%", b)), w, v & mask
    if op in ("SDiv", "SRem"):
        (a, va), (b, vb) = arg(e[2], w), arg(e[3], w)
        sa, sb = _signed(va, w), _signed(vb, w)
        q = (abs(sa) // abs(sb)) * (1 if (sa < 0) == (sb < 0) else -1) if sb else 0
        v = q if op == "SDiv" else (sa - q * sb if sb else 0)
        return (_c(w, "%s == 0 ? 0 : %s %s %s" % (_sx(b, w), _sx(a, w), "/" if op == "SDiv" else "%", _sx(b, w))),
                w, v & mask)
    if op in ("Shl", "LShr", "AShr") and isinstance(e[3], str) and e[3].isdigit() and int(e[3]) < w:
        (a, va), k = arg(e[2], w), int(e[3])
        if op == "Shl":
            return _c(w, "%s << %d" % (a, k)), w, (va << k) & mask
        if op == "LShr":
            return _c(w, "%s >> %d" % (a, k)), w, va >> k
        return _c(w, "%s >> %d" % (_sx(a, w), k)), w, (_signed(va, w) >> k) & mask
    if op == "Concat":
        wa, wb = _width(e[2]), _width(e[3])
        if wa is None and wb is None:
            raise ValueError("form")
        wa, wb = (wa if wa is not None else w - wb), (wb if wb is not None else w - wa)
        if wa + wb != w or wa <= 0 or wb <= 0:
            raise ValueError("width")
        (a, va), (b, vb) = arg(e[2], wa), arg(e[3], wb)
        return _c(w, "(%s << %d) | %s" % (a, wb, b)), w, (va << wb) | vb
    if op == "Extract" and isinstance(e[2], str) and e[2].isdigit():
        c, wx, v = _offset_c(e[3], rz, n, poc)
        if int(e[2]) + w > wx:
            raise ValueError("width")
        return _c(w, "%s >> %d" % (c, int(e[2]))), w, (v >> int(e[2])) & mask
    if op == "Select" and len(e) == 5:
        cc, cv = _cond_c(e[2], rz, n, poc)
        (a, va), (b, vb) = arg(e[3], w), arg(e[4], w)
        return _c(w, "%s ? %s : %s" % (cc, a, b)), w, (va if cv else vb)
    if op == "Not":
        a, va = arg(e[2], w)
        return _c(w, "~%s" % a), w, (~va) & mask
    raise ValueError(op)


def offset_rule(text, sink, extent, rz, n, poc, why=None):
    """For a KLEE pointer error at the target object plus an unsigned offset read from the domain's bytes, past the
    object's guard page: the assume that keeps the access within the extent plus GUARD_WINDOW, where the native
    replay sees it. {"assume", "bytes", "limit", "at"}, or None for any other address, an access the window
    already holds, or a bound the PoC's own values fail."""
    info = text.split("address:", 1)[1].split("example:", 1)[0] if "address:" in (text or "") else ""
    e, ex = _kexpr(info.strip()), re.search(r"example:\s*(\d+)", text or "")
    xor = 0
    why = why if why is not None else []
    if (isinstance(e, list) and len(e) == 4 and e[0] == "Xor" and e[1] == "w64" and isinstance(e[2], str)
            and e[2].isdigit() and int(e[2]) < _XOR_MAX):
        xor, e = int(e[2]), e[3]        # a byte address xor'ed within its word: the sum's, xor bytes aside
    if (not sink or not ex or not isinstance(e, list) or len(e) != 4 or e[0] != "Add" or e[1] != "w64"
            or not isinstance(e[2], str) or not e[2].isdigit()):
        why.append("the address is not a constant base plus an expression")
        return None
    obj, back = sink[0] + rz, sink[1] - sink[0] - 2 * rz     # the runtime's allocation is rz + object + rz
    at, extent = int(e[2]) - obj, extent or back
    limit = extent + GUARD_WINDOW - at - xor
    # the base may sit a few bytes before the object where the program's arithmetic was folded into it; it is still the object's
    if not -rz <= at <= back:
        why.append(f"the base is {at} byte(s) from the object, not the object's")
        return None
    if int(ex.group(1)) - obj < extent + GUARD_WINDOW:
        why.append(f"the example address is {int(ex.group(1)) - obj} byte(s) into the object, within the guard "
                   f"window where the native replay sees an access, so the offset is not what divides the two runs")
        return None
    try:
        c, w, v = _offset_c(e[3], rz, n, poc)
    except (ValueError, IndexError, TypeError, KeyError) as ex_:
        why.append(f"the offset's form is not translated ({str(ex_)[:60]})")
        return None
    used = sorted({int(k) for k in re.findall(r"vp_in\[(\d+)\]", c)})
    if w != 64 or not used:
        why.append("the offset reads no domain byte" if not used else "the offset is not 64 bits wide")
        return None
    if v >= limit:
        why.append(f"the PoC's own value of the offset, {v}, is past the limit {limit}: the far address is not the "
                   f"input's offset but a value the path itself forms, so no bound on the input states it")
        return None
    return {"assume": "%s < %dULL" % (c, limit), "bytes": used, "limit": limit, "at": at}


def offset_rules(rdir, extent, rz, n, poc, why=None):
    """offset_rule for each input of the round in `rdir` that failed VAL with M holding natively and KLEE's
    out-of-bound pointer on its path; one record per assume."""
    import engine, kleefacts
    kout = os.path.join(rdir, "spec", "kleeout")
    try:
        with open(os.path.join(rdir, "loop_val.json")) as fh:
            val = json.load(fh)
        with open(os.path.join(kout, "stderr.txt"), errors="replace") as fh:
            sink = engine.sink_span(fh.read())
    except (OSError, ValueError):
        return []
    errs, out = kleefacts.error_paths(kout), []
    for x in val.get("inputs") or []:
        g = x.get("got") or {}
        kind, text = errs.get(x.get("ktest")) or (None, "")
        if x.get("ok") or g.get("M") or g.get("excluded") or kind != "ptr":
            continue
        r = offset_rule(text, sink, extent, rz, n, poc, why)
        if r and all(r["assume"] != o["assume"] for o in out):
            out.append(dict(r, ktest=x["ktest"]))
    return out


def with_rules(text, rules):
    """The harness with the tool's offset bounds assumed right after vp_in is set, each a named domain rule."""
    m = _VP_IN.search(text)
    if not m:
        raise RuntimeError("the harness sets no vp_in to bound")
    lines = "".join("\n%sklee_assume(%s); /* vp_domain_rule: %s */" % (m.group(1), r["assume"], OFFSET_RULE)
                    for r in rules)
    return text[:m.end()] + lines + text[m.end():]


def _object_extent(target):
    """The target object's allocated size (its own extent), or 0 where no carve is at hand."""
    import materialize
    try:
        cdir = materialize.carve_dir(target)
        carve = materialize.Carve.load(cdir)
        r = carve.regions[carve.target_region]
        return int(r.get("alloc_size") or r.get("size") or 0)
    except Exception:
        return 0


def run(target, text, n, poc, work, seconds):
    """One symbolic run of the vulnerable version with M: {"violating", "paths", "completed", "used", "safe"} or
    {"error"}. `used`: the input indices in a violating path's constraints."""
    import contract as C, ktest, kleefacts
    os.makedirs(work, exist_ok=True)
    hp = os.path.join(work, "harness.c")
    with open(hp, "w") as fh:
        fh.write(text)
    target.poc[n] = bytes(poc)
    try:
        c, facts, paths, notes = C.derive(target, hp, n, os.path.join(work, "derive"), max_time=seconds)
    except BaseException as e:
        return {"error": f"{type(e).__name__}: {str(e)[:240]}"}
    kout = os.path.join(work, "derive", "spec", "kleeout")
    errs = kleefacts.error_paths(kout) if os.path.isdir(kout) else {}
    m = re.search(r"#\s*define\s+VP_RZ\s+(\d+)", text)
    rz = int(m.group(1)) if m else int(os.environ.get("VP_RZ") or 8)
    used, viol, wit = set(), 0, None
    # separation rests on the paths that ran, not on the engine's leftovers
    files, clean, excluded = path_counts(kout, errs)
    over = over_extent_bounds(kout, errs, rz, _object_extent(target))
    for f in glob.glob(os.path.join(kout, "*.smt2")):
        stem = os.path.basename(f)[:-len(".smt2")]
        v = stem in errs and errs[stem][0] in ("vpm", "ptr")
        if not v:
            try:
                r = ktest.record(ktest.read(os.path.join(kout, stem + ".ktest")))
                v = bool(r and r.get("viol_v"))
            except Exception:
                pass
        if v:
            viol += 1
            if wit is None:
                try:
                    import engine
                    b = engine.witness(kout, stem, n)
                    wit = bytes(b or b"").hex() or None
                except Exception:
                    wit = None
            with open(f, errors="replace") as fh:
                used |= {int(k) - rz for _a, k in _SEL.findall(fh.read()) if 0 <= int(k) - rz < n}
    return {"violating": viol, "paths": files, "completed": bool(facts.get("exploration_completed")),
            # why the run did not complete, in the engine's words
            "reasons": [str(x)[:200] for x in (facts.get("reasons") or [])][:4],
            "over_extent": {",".join(map(str, sorted(k))): v for k, v in over.items()},
            # "clean" is the paths that ran and "excluded" what was left out, so a run that looks separating only
            # because of its artifacts is visible rather than implied
            "clean": clean, "excluded": excluded,
            "used": sorted(used), "safe": clean > viol, "witness": wit,
            "refusal": (c.get("refusal") or {}).get("signal"),
            "refusal_detail": str((c.get("refusal") or {}).get("detail") or "")[:300],
            "kinds": {k: v for k, v in (notes.get("kinds") or {}).items()}}


def path_counts(kout, errs):
    """(paths, clean, excluded) of a run's output. `paths` is every path condition written, `clean` those that ran
    to a decision, and `excluded` the kinds left out with their counts.

    A state that terminated early or hit an engine limit writes a .smt2 like any other, so counting those as paths
    makes a run look as though it separated when it did not. Only a path that ran can witness that some input keeps M."""
    import kleefacts
    paths, clean, excluded = 0, 0, {}
    for f in glob.glob(os.path.join(kout, "*.smt2")):
        stem = os.path.basename(f)[:-len(".smt2")]
        paths += 1
        kind = errs[stem][0] if stem in errs else None
        if kind in kleefacts.ENGINE_LIMIT or kind == "early" or os.path.exists(os.path.join(kout, stem + ".early")):
            k = str(kind or "early")
            excluded[k] = excluded.get(k, 0) + 1
        else:
            clean += 1
    return paths, clean, excluded


def range_expr(idx, lo, hi):
    """lo <= v <= hi, v the unsigned value of the variable whose bytes are vp_in[idx[0]], vp_in[idx[1]], ... (the low
    byte first)."""
    v = "(" + " | ".join("((unsigned long long)vp_in[%d] << %d)" % (k, 8 * j) for j, k in enumerate(idx)) + ")"
    return "%s >= %dULL && %s <= %dULL" % (v, int(lo), v, int(hi))


def widen(target, carve, closure_text, work, seconds=120, budget=1800, variables=None):
    """The widened domain: {"ok", "locs", "held", "released", "assumes", "assumes_released", "groups", "steps",
    "separates", "stop"}; ok where the PoC path fails M and the last kept run separates. `variables`, the agent's update
    of the widening: [{"bytes": [location], "range": [lo, hi] or None}] in the order they are released, in place of the
    slice's variables. A variable with a range is released whole within it. Restores target.poc as it found it."""
    import materialize, domain_gate as DG
    t0 = time.time()
    os.makedirs(work, exist_ok=True)
    saved_poc = dict(getattr(target, "poc", {}) or {})
    rec = {"ok": False, "rule": RULE, "steps": []}
    tr = carve.target_region
    extent = int(carve.regions[tr].get("alloc_size") or carve.regions[tr].get("size") or 0) or None
    try:
        if variables is None:
            groups = contributing(target, carve, work)
        else:
            groups, seen, rejected = [], set(), []
            for v in variables:
                bs = []
                for b in v.get("bytes") or []:
                    b = tuple(b)
                    why = DG.d1(carve, [b])
                    if why:
                        rejected.append(DG.label(b) + ": " + "; ".join(why)[:160])
                    elif b not in seen:
                        seen.add(b)
                        bs.append(b)
                if bs:
                    groups.append({"kind": v.get("kind") or "variable", "line": v.get("line"), "bytes": bs,
                                   "range": v.get("range")})
            rec["rejected"] = rejected
        locs = [b for g in groups for b in g["bytes"]][:MAX_BYTES]
        groups = [dict(g, bytes=[b for b in g["bytes"] if b in locs]) for g in groups]
        groups = [g for g in groups if g["bytes"]]
        rec["groups"] = [{"kind": g["kind"], "line": g.get("line"), "bytes": [list(b) for b in g["bytes"]],
                          "range": g.get("range")} for g in groups]
        n = len(locs)
        if not n:
            rec["stop"] = ("the slice of the reported access names no contributing byte" if variables is None
                           else "no admitted location to widen")
            return rec
        plan = DG.plan_for(carve, locs, n)
        poc = bytes(plan["poc"])
        hdir = os.path.abspath(os.path.join(work, "h"))
        os.makedirs(hdir, exist_ok=True)
        base = materialize.emit_harness(carve, plan, closure_text, DG.signature_of(target), blob_dir=hdir)
        materialize.write_region_blobs(carve, hdir)
        index = {b: k for k, b in enumerate(locs)}
        held, ranges = set(range(n)), []

        def step(label, try_held, try_ranges):
            if time.time() - t0 > budget:
                return {"error": "the widening budget is spent"}
            r = run(target, with_assumes(held_text(base, poc, try_held), try_ranges), n, poc,
                    os.path.join(work, "s%02d" % (len(rec["steps"]) + 1)), seconds)
            if not r.get("error"):
                r["used_labels"] = [DG.label(locs[i]) for i in r.get("used") or []]
            rec["steps"].append(dict(r, label=label, released=[list(locs[i]) for i in range(n) if i not in try_held],
                                     ranges=list(try_ranges)))
            print("  widening step %d, %s: %s" % (len(rec["steps"]), label,
                  ", ".join(f"{x} {r.get(x)}" for x in ("violating", "paths", "completed", "refusal", "error")
                            if r.get(x) is not None)), flush=True)
            return r

        good = lambda r: (not r.get("error") and r.get("violating", 0) > 0
                          and r.get("refusal") not in POC_REFUSALS)
        last = step("the PoC path alone", held, [])
        if not good(last):
            rec["stop"] = ("the PoC path does not fail M through this harness: the environment, not the domain"
                           + (f" ({last['error']})" if last.get("error") else
                              f" ({last['refusal']})" if last.get("refusal") else ""))
            return rec
        for g in groups:
            idx = [index[b] for b in g["bytes"]]
            rg = g.get("range")
            ra = [range_expr(idx, rg[0], rg[1])] if rg else []
            r = step(f"release {g['kind']} " + ", ".join(DG.label(b) for b in g["bytes"][:2])
                     + (" ..." if len(idx) > 2 else "") + (f" within [{rg[0]}, {rg[1]}]" if rg else ""),
                     held - set(idx), ranges + ra)
            key = ",".join(map(str, sorted(idx)))
            hi = (r.get("over_extent") or {}).get(key) if (good(r) and not rg and extent) else None
            if hi is not None:
                # the released bytes index the object past its extent: the far out-of-bound accesses KLEE flags are
                # the ones the native guard-page replay cannot confirm (they overshoot the guard). Bound the index to
                # the object extent plus the guard page, where native M sees it.
                bra = [range_expr(idx, 0, hi)]
                rb = step(f"release {g['kind']} {DG.label(g['bytes'][0])} within the object extent [0, {hi}]",
                          held - set(idx), ranges + bra)
                if good(rb) and not (rb.get("over_extent") or {}).get(key):
                    held -= set(idx)
                    ranges += bra
                    last = rb
                    rec.setdefault("extent_bounded", []).append({"bytes": [list(locs[i]) for i in idx],
                                   "hi": hi, "extent": extent, "why": "an index into the target object"})
                else:
                    # bounded to the extent the group decides no violation the native replay can confirm: its only
                    # symbolic violations are the far overshoot, so it is not a domain variable. Hold it at the PoC
                    # value rather than release it with the unconfirmable far accesses.
                    rec.setdefault("extent_held", []).append({"bytes": [list(locs[i]) for i in idx],
                                   "hi": hi, "extent": extent, "why": "only a far out-of-bound index, unconfirmable"})
                continue
            if good(r):
                held -= set(idx)
                ranges += ra
                last = r
                continue
            for i in idx:                         # the low byte first: the range grows outward from the PoC's value
                r = step(f"release {DG.label(locs[i])}", held - {i}, ranges)
                if not good(r):
                    break
                held.discard(i)
                last = r
        released = [i for i in range(n) if i not in held]
        to = {old: new for new, old in enumerate(released)}
        dom = [locs[i] for i in last.get("used") or [] if i not in held]
        rec.update(locs=[list(b) for b in dom], held=[list(locs[i]) for i in sorted(held)],
                   released=[list(locs[i]) for i in released], separates=bool(last.get("safe")),
                   assumes=list(ranges),
                   assumes_released=[_VPIN_K.sub(lambda x: "vp_in[%d]" % to[int(x.group(1))], a) for a in ranges],
                   last={x: last.get(x) for x in ("violating", "paths", "completed")})
        rec["ok"] = bool(dom) and rec["separates"]
        if not rec["ok"]:
            rec["stop"] = ("no released byte decides M" if not dom else
                           "the widened run does not separate: no path passes M")
        return rec
    except Exception as e:
        rec["stop"] = f"widening could not run: {type(e).__name__}: {str(e)[:300]}"
        return rec
    finally:
        target.poc.clear()
        target.poc.update(saved_poc)
        rec["seconds"] = round(time.time() - t0, 1)
        try:
            with open(os.path.join(work, "widen.json"), "w") as fh:
                json.dump(rec, fh, indent=1, default=str)
        except OSError:
            pass


# ---------------------------------------------------------------- the agent's update of the widening, validated
_VPIN_K = re.compile(r"vp_in\[(\d+)\]")
# the derivation's refusals that say the PoC is not in the domain or does not reproduce (check 1)
POC_REFUSALS = ("POC_OUTSIDE_DOMAIN", "POC_NOT_REPRODUCED", "POC_NOT_FOUND", "SANITIZER_NOT_REPRODUCED")


def with_assumes(text, assumes):
    """The harness with the agent's constraints (C expressions over vp_in[k]) assumed right after vp_in is set."""
    if not assumes:
        return text
    m = _VP_IN.search(text)
    if not m:
        raise RuntimeError("the harness sets no vp_in to constrain")
    ind = m.group(1)
    lines = "".join("%sklee_assume(%s); /* widen.py: the agent's constraint */\n" % (ind, a.strip().rstrip(";"))
                    for a in assumes)
    return text[:m.end()] + "\n" + lines + text[m.end():]


def run_plan(target, carve, closure_text, locs, assumes, work, seconds, held=()):
    """One symbolic run of the vulnerable version on the symbolic set `locs` under `assumes` (and `held` indices at
    the PoC's values): run()'s record, with `used_labels`."""
    import materialize, domain_gate as DG
    locs = [tuple(l) for l in locs]
    if not locs:
        return {"error": "no symbolic location"}
    f1 = DG.d1(carve, locs)
    f1 = [x for x in f1 if not x.startswith("D7")]
    if f1:
        return {"error": "; ".join(f1)}
    plan = DG.plan_for(carve, locs, len(locs))
    poc = bytes(plan["poc"])
    hdir = os.path.abspath(os.path.join(work, "h"))
    os.makedirs(hdir, exist_ok=True)
    saved = dict(getattr(target, "poc", {}) or {})
    try:
        base = materialize.emit_harness(carve, plan, closure_text, DG.signature_of(target), blob_dir=hdir)
        materialize.write_region_blobs(carve, hdir)
        text = with_assumes(held_text(base, poc, set(held)) if held else base, assumes)
        r = run(target, text, len(locs), poc, work, seconds)
    except Exception as e:
        r = {"error": f"{type(e).__name__}: {str(e)[:300]}"}
    finally:
        target.poc.clear()
        target.poc.update(saved)
    if not r.get("error"):
        r["used_labels"] = [DG.label(locs[i]) for i in r.get("used") or []]
    return r


def shrink(locs, assumes, used):
    """(locations, assumes): the locations a violating path's constraints use, and those a constraint names, the
    constraints' vp_in indices renumbered onto the kept locations."""
    keep = sorted(set(used) | {int(k) for a in assumes for k in _VPIN_K.findall(a)})
    to = {old: new for new, old in enumerate(keep)}
    return ([list(locs[i]) for i in keep],
            [_VPIN_K.sub(lambda x: "vp_in[%d]" % to[int(x.group(1))], a) for a in assumes])


def run_text(r):
    """A run's record as the agent reads it."""
    if r.get("error"):
        return "the run did not happen: " + r["error"]
    o = [f"{r.get('violating')} of {r.get('paths')} path(s) fail M; exploration "
         + ("complete" if r.get("completed") else "stopped at its time limit")
         + ("; some path passes M" if r.get("safe") else "; no path passes M")]
    if r.get("refusal"):
        o.append(f"the derivation refused: {r['refusal']}: {r.get('refusal_detail')}")
    o.append("symbolic locations in the violating paths' constraints: " + (", ".join(r.get("used_labels") or []) or "none"))
    if r.get("kinds"):
        o.append("how other paths ended: " + ", ".join(f"{v} x {k}" for k, v in sorted(r["kinds"].items())))
    return "\n".join(o)


def trace_text(rec):
    """The widening as the agent reads it: its variables in release order, each step's run, and its result."""
    import domain_gate as DG
    o = ["The variables, in the order the widening releases them:"]
    for g in rec.get("groups") or []:
        o.append("  %s%s: %s" % (g.get("kind"), f" (line {g['line']})" if g.get("line") else "",
                                 ", ".join(DG.label(tuple(b)) for b in g["bytes"]))
                 + (f"; range [{g['range'][0]}, {g['range'][1]}]" if g.get("range") else ""))
    for x in rec.get("rejected") or []:
        o.append("  not admitted: " + x)
    o.append("The widening's steps:")
    for k, s in enumerate(rec.get("steps") or [], 1):
        o.append(f"  step {k}, {s.get('label')}: " + run_text(s).replace("\n", "; "))
    o.append("Result: " + ("a domain of %d location(s): %s" % (len(rec["locs"]), ", ".join(
        DG.label(tuple(l)) for l in rec["locs"])) if rec.get("ok") else "no domain: " + str(rec.get("stop"))))
    return "\n".join(o)


def update_prompt(target, facts_md, rec, history):
    """The prompt that asks the agent to update the widening where it stopped (patch-blind)."""
    import domain_gate as DG
    rep = getattr(target, "report", None) or {}
    fr = rep.get("frame") or [None, None, None, None]
    o = ["The tool derives the vulnerability's input domain by path widening from the PoC run. The widening below "
         "stopped before it gave a domain. Update the widening so that it does. You see no patch.",
         "",
         f"M, the assertion: the access at {fr[2]}:{fr[3]} ({rep.get('kind')}, {rep.get('access')}) stays inside the "
         "object the report names.",
         "",
         f"How the widening works. The locations that statically contribute to the access (its slice back to "
         f"{target.function}'s entry) are symbolic, each held at its PoC value, so the first run is the PoC's path "
         "alone; it must violate M, since the bug is known. Each variable is then released in turn, whole (within its "
         "range, if it has one) or else byte by byte from its low byte, and a release is kept while the run still has "
         "a path that violates M. The domain is the released locations in the violating paths' constraints, and the "
         "last run must also have a path that keeps M.",
         "",
         "What you can update:",
         "  - the variables and their order: add a location the slice missed, drop one, reorder. A location is "
         "{region, off}, {arg, byte} (an integer parameter of F) or {ret, byte} (a recorded call's return).",
         "  - a variable's range [lo, hi], its bytes read as an unsigned value with the low byte first, where releasing "
         "it whole leaves the run without a violating path within its time (a loop count, a length).",
         "  - the stubs the harness runs with (closure.h), where the first run fails for the environment: a build "
         "error, or a stub that departs from the call the PoC run recorded.",
         "The tool reruns the widening on your update and validates its result: the PoC's values lie inside the "
         "domain, the run separates, a held location that decides M is reported as an assumption, and a range that "
         "cuts out violating inputs is reported.",
         "",
         "Tools: run_widening (the widening on an update you give; returns its trace), slice, read_source, callers, "
         "recorded_calls, callee_effects.",
         "",
         "The widening as it stands:",
         trace_text(rec)]
    for h in history:
        o += ["", f"Your update in round {h['round']}: " + h["plan"], "The widening on it: " + h["validation"]]
    o += ["", "Reply with your reasoning, then one ```json block:",
          '{"variables": [{"locations": [{"region": R, "off": O} | {"arg": K, "byte": B} | {"ret": "<callee>", '
          '"byte": B}, ...], "range": [LO, HI]}, ...], "why": "..."}',
          'Leave out "variables" to keep them as they are, and "range" for a variable released without one. Where you '
          "change the stubs, add the whole closure.h in a ```c block that starts with /* closure.h */.",
          "", "# The facts (patch-blind)", DG.strip_patches(facts_md)]
    return "\n".join(o)


def _int(x):
    return int(x, 0) if isinstance(x, str) else int(x)


def variables_of(vs):
    """The widening's variables from the agent's JSON: [{"bytes": [location], "range": [lo, hi] or None}]."""
    import json as _j
    import domain_gate as DG
    out = []
    for v in vs or []:
        if not isinstance(v, dict):
            continue
        locs = DG.parse("```json\n" + _j.dumps({"input_plan": v.get("locations") or []}) + "\n```") or []
        rg = v.get("range")
        try:
            rg = [_int(rg[0]), _int(rg[1])] if isinstance(rg, (list, tuple)) and len(rg) == 2 else None
        except (TypeError, ValueError):
            rg = None
        if locs:
            out.append({"bytes": [tuple(l) for l in locs], "range": rg})
    return out


def parse_update(reply):
    """The agent's update of the widening's variables, or None where the reply keeps them (no "variables")."""
    import json as _j
    got = None
    for block in re.findall(r"```json\s*\n(.*?)```", reply or "", re.S):
        try:
            d = _j.loads(block)
        except ValueError:
            continue
        if isinstance(d, dict) and isinstance(d.get("variables"), list):
            got = d
    return variables_of(got["variables"]) if got else None


def parse_answer(reply):
    """(locations, assumes) from the agent's answer, or (None, None)."""
    import json as _j
    got = None
    for block in re.findall(r"```json\s*\n(.*?)```", reply or "", re.S):
        try:
            d = _j.loads(block)
        except ValueError:
            continue
        if isinstance(d, dict) and isinstance(d.get("input_plan"), list):
            got = d
    if got is None:
        return None, None
    import domain_gate as DG
    locs = DG.parse("```json\n" + _j.dumps({"input_plan": got["input_plan"]}) + "\n```")
    return locs, [str(a) for a in got.get("assumes") or [] if str(a).strip()]


def validate(target, carve, closure_text, locs, assumes, contributing_locs, work, seconds):
    """The tool's validation of the agent's answer: {"ok", "locs", "assumes", "checks", "held_deciders", "narrowing",
    "message"}; the domain shrunk to the locations the violating paths' constraints use (and the constraints name)."""
    import domain_gate as DG
    out = {"ok": False, "checks": {}}
    r = run_plan(target, carve, closure_text, locs, assumes, os.path.join(work, "final"), seconds)
    out["run"] = {k: r.get(k) for k in ("violating", "paths", "completed", "safe", "refusal", "error")}
    if r.get("error"):
        out["message"] = run_text(r)
        return out
    c1 = r.get("violating", 0) > 0 and r.get("refusal") not in POC_REFUSALS
    out["checks"]["1 reproduces"] = c1
    out["checks"]["3 separates"] = bool(r.get("safe"))
    if not c1 or not r.get("safe"):
        out["message"] = ("the run must fail M with the PoC in the domain, and pass M on some path: " + run_text(r))
        return out
    dom, asm = shrink(locs, assumes, r.get("used") or [])
    out.update(locs=dom, assumes=asm)
    # check 5: a held contributing location that decides M (a brief rerun with it symbolic)
    extra = [tuple(l) for l in contributing_locs if tuple(l) not in {tuple(x) for x in dom}]
    held = []
    if extra:
        r5 = run_plan(target, carve, closure_text, [tuple(x) for x in dom] + extra, asm,
                      os.path.join(work, "dropped"), max(30, seconds // 2))
        n = len(dom)
        held = [DG.label(extra[i - n]) for i in r5.get("used") or [] if i >= n]
    out["held_deciders"] = held
    # the narrowing check: a constraint whose removal admits more violating paths
    narrow = []
    for i, a in enumerate(asm):
        rn = run_plan(target, carve, closure_text, [tuple(x) for x in dom], asm[:i] + asm[i + 1:],
                      os.path.join(work, "narrow%d" % i), max(30, seconds // 2))
        if not rn.get("error") and rn.get("violating", 0) > r.get("violating", 0):
            narrow.append({"assume": a, "violating_without": rn.get("violating"), "violating_with": r.get("violating")})
    out["narrowing"] = narrow
    out["ok"] = bool(dom)
    out["message"] = (f"reproduces and separates; domain {len(dom)} location(s)"
                      + (f"; held deciders reported: {', '.join(held)}" if held else "")
                      + (f"; constraints that narrow reported: {len(narrow)}" if narrow else ""))
    return out


# -------------------------------------------------- the concrete reproduction, then iterative relaxation
RULE52 = "iterative relaxation from the PoC (widen.py)"
RANGE_STEPS = int(os.environ.get("VP_RELAX_RANGE_STEPS") or 6)   # how many widths a default window is offered at
# how a step's run ended, which decides whether the step is kept
VIOLATING = "violating"
NO_VIOLATION = "no violation, the exploration completed"
OUT_OF_TIME = "no violation, the exploration stopped at its time limit"
NOT_COMPLETED = "no violation, the exploration did not complete"
POC_OUTSIDE = "the PoC fell outside the domain"


def outcome_of(r):
    """How a step's run ended: a reverted step is told apart from one whose run ran out of time, and a run that
    stopped for another reason names it."""
    if r.get("error"):
        return "the run did not happen: " + str(r["error"])[:200]
    if r.get("refusal") in POC_REFUSALS:
        return POC_OUTSIDE
    if r.get("violating", 0) > 0:
        return VIOLATING
    if r.get("completed"):
        return NO_VIOLATION
    rs = [x for x in (r.get("reasons") or []) if x]
    if rs and not any("its limit" in x or "time limit" in x for x in rs):
        return NOT_COMPLETED + ": " + "; ".join(rs)
    return OUT_OF_TIME


def assumes_for(locs, poc, held, ranges):
    """The harness's constraints under one state: an equality for every held byte, a range for every bounded
    variable, nothing for a freed byte. The PoC's values satisfy all of them."""
    out = ["vp_in[%d] == 0x%02x" % (k, poc[k]) for k in sorted(held)]
    return out + [window_expr(list(r[0]), r[1], r[2], *(r[3:5] if len(r) > 3 else ())) for r in ranges]


def group_range(poc, idx, step=1):
    """[lo, hi] around the PoC's value of the variable at `idx`, its width doubling with `step`: the PoC's value plus
    and minus 2**step - 1, clamped to what the bytes can hold. step 0 is the PoC's value alone."""
    v = sum(poc[k] << (8 * j) for j, k in enumerate(idx))
    top = (1 << (8 * len(idx))) - 1
    d = (1 << max(0, int(step))) - 1
    return max(0, v - d), min(top, v + d)


def next_default(groups, held, ranges, tried):
    """The step the tool proposes: the first variable with a held byte, freed whole where that has not been tried,
    else bounded by a window around the PoC that doubles each time it is proposed, else its lowest held byte freed.
    Where nothing is held, the first variable freed again under a wider window (the state does not separate, so the
    domain needs more inputs, not fewer). None where there is nothing left to propose."""
    ranged = {r[0] for r in ranges}
    for gi, g in enumerate(groups):
        idx = [k for k in g["idx"] if k in held]
        if not idx:
            continue
        if ("free_group", gi) not in tried:
            return {"free_group": gi}
        tries = sum(1 for t in tried if t[:2] == ("range_group", gi))
        if tuple(g["idx"]) not in ranged and tries < RANGE_STEPS:
            return {"range_group": gi, "step": tries + 1}
        return {"free_byte": idx[0]}
    for gi, g in enumerate(groups):                 # nothing held: widen a window already set
        for r in ranges:
            if tuple(g["idx"]) == r[0]:
                tries = sum(1 for t in tried if t[:2] == ("range_group", gi))
                if tries < RANGE_STEPS:
                    return {"range_group": gi, "step": tries + 1}
    return None


def step_text(groups, locs, step):
    """A step as the agent and the record name it."""
    import domain_gate as DG
    if step is None:
        return "nothing left to relax"
    if "free_group" in step:
        g = groups[int(step["free_group"])]
        return "free %s whole (%s)" % (g["kind"], ", ".join(DG.label(locs[k]) for k in g["idx"]))
    if "range_group" in step:
        g = groups[int(step["range_group"])]
        rg = step.get("range")
        return "bound %s by a range%s (%s)" % (g["kind"], f" [{rg[0]}, {rg[1]}]" if rg else "",
                                               ", ".join(DG.label(locs[k]) for k in g["idx"]))
    if "free_byte" in step:
        k = int(step["free_byte"])
        return "free " + (DG.label(locs[k]) if 0 <= k < len(locs) else "byte %d, which the list does not hold" % k)
    if "hold_group" in step:
        g = groups[int(step["hold_group"])]
        return "hold %s at the PoC's values again" % g["kind"]
    if "add" in step:
        return "add %d location(s) the analysis did not mark" % len(step["add"])
    if step.get("closure"):
        return "repair the stubs"
    if step.get("done"):
        return "stop relaxing"
    return "no step"


def apply_step(groups, locs, poc, held, ranges, step):
    """The state after one step: (held, ranges, key), `key` what `tried` records. Raises ValueError on a step the
    state cannot take."""
    held, ranges = set(held), list(ranges)
    if "free_group" in step:
        gi = int(step["free_group"])
        idx = groups[gi]["idx"]
        held -= set(idx)
        ranges = [r for r in ranges if r[0] != tuple(idx)]
        return held, ranges, ("free_group", gi)
    if "range_group" in step:
        gi = int(step["range_group"])
        idx = groups[gi]["idx"]
        rg = step.get("range")
        lo, hi = ((int(rg[0]), int(rg[1])) if rg and len(rg) == 2
                  else group_range(poc, idx, int(step.get("step") or 1)))
        g = groups[gi]
        if g.get("signed"):
            ranges = [r for r in ranges if r[0] != tuple(idx)] + [(tuple(idx), lo, hi, True, g.get("width"))]
            held -= set(idx)
            return held, ranges, ("range_group", gi, lo, hi)
        held -= set(idx)
        ranges = [r for r in ranges if r[0] != tuple(idx)] + [(tuple(idx), lo, hi)]
        return held, ranges, ("range_group", gi, lo, hi)
    if "free_byte" in step:
        k = int(step["free_byte"])
        if not 0 <= k < len(locs):
            raise ValueError("byte %d is outside the marked list" % k)
        if k not in held:
            raise ValueError("byte %d is not held" % k)
        held.discard(k)
        return held, ranges, ("free_byte", k)
    if "hold_group" in step:
        gi = int(step["hold_group"])
        idx = groups[gi]["idx"]
        held |= set(idx)
        ranges = [r for r in ranges if r[0] != tuple(idx)]
        return held, ranges, ("hold_group", gi)
    raise ValueError("no step the state can take")


def relax_facts(target, n):
    """The vulnerability report, the PoC run and the vulnerable code, as the relaxation agent reads them. Patch-blind:
    the report is the task's own crash report, the code is the vulnerable module, and no candidate is named."""
    import synthesize as SY
    out = []
    try:
        rep = SY.report_for(target)
    except Exception as e:
        rep = f"(the report could not be read: {type(e).__name__})"
    if rep:
        out += ["# The vulnerability report", rep.strip(), ""]
    try:
        pf = SY.poc_facts(target, n)
    except Exception:
        pf = ""
    if pf:
        out += ["# The PoC run", pf.strip(), ""]
    try:
        budget = int(os.environ.get("VP_RELAX_SOURCE_BUDGET") or 20000)
        src = SY.source_text(target, budget)
    except Exception as e:
        src = f"(the module could not be read: {type(e).__name__})"
    if src:
        out += ["# The vulnerable code (the module under test; read the rest with read_source)",
                "```c", src.rstrip(), "```", ""]
    return "\n".join(out)


def relax_prompt(target, facts_md, groups, locs, rec, proposal, history):
    """The prompt that asks the agent for the next relaxation step (patch-blind): the vulnerability report, the PoC
    run and the vulnerable code, then the marked variables, the steps so far and the tool's proposal."""
    import domain_gate as DG
    rep = getattr(target, "report", None) or {}
    fr = rep.get("frame") or [None, None, None, None]
    o = ["The tool derives the vulnerability's input domain by relaxing the PoC's constraints one step at a time. "
         "Choose the next step. You see no patch.",
         "",
         f"M, the assertion: the access at {fr[2]}:{fr[3]} ({rep.get('kind')}, {rep.get('access')}) stays inside the "
         "object the report names.",
         "",
         f"The PoC's values already fail M natively through this harness, from {target.function}'s entry. A data and "
         "control dependency analysis of that access, back to the entry, marked the locations below. Every one is "
         "symbolic and held by klee_assume at the PoC's value, so the first run was the PoC's path alone and it "
         "failed M. Each step relaxes one constraint. The PoC's values satisfy every relaxed constraint, so a "
         "violating path always exists; a step whose run loses it is reverted, and a run stopped at its time limit "
         "is reported apart from one that explored everything.",
         "",
         "The marked variables:"]
    for gi, g in enumerate(groups):
        o.append("  %d. %s%s: %s" % (gi, g["kind"], f" (line {g['line']})" if g.get("line") else "",
                                     ", ".join(DG.label(locs[k]) for k in g["idx"])))
    for x in rec.get("rejected") or []:
        o.append("  not admitted: " + x)
    if rec.get("dropped"):
        o.append("  %d further marked location(s) were dropped at the cap of %d; name one to put it back."
                 % (rec["dropped"], MAX_BYTES))
    if rec.get("unheld"):
        o.append("  location(s) %s lie past the PoC input's last byte. The PoC run gives them no value, so they are "
                 "free in every run and no step holds them." % rec["unheld"])
    if rec.get("concrete"):
        c = rec["concrete"]
        o += ["", "The concrete run of the PoC's values through this harness: "
              + ("M fails at the reported access, as the report says" if c.get("ok") else
                 "M does NOT fail " + str(c.get("detail") or ""))]
    if rec.get("steps") and not rec.get("separates_now", True):
        o += ["", "M fails on EVERY path of the relaxed state, so it is not a domain yet: it does not separate the "
              "inputs on which M fails from those on which it holds. More inputs are needed, not fewer. Free a "
              "variable still held, widen a window, or add a location the analysis did not mark."]
    o.append("")
    o.append("The steps so far:")
    for k, s in enumerate(rec.get("steps") or [], 1):
        o.append(f"  {k}. {s.get('label')}: {s.get('outcome')}"
                 + (f"; {s['violating']} of {s['paths']} path(s) fail M" if s.get("paths") is not None else "")
                 + ("; kept" if s.get("kept") else "; reverted" if k > 1 else ""))
        if s.get("used_labels"):
            o.append("     in the violating paths' constraints: " + ", ".join(s["used_labels"]))
    o += ["", "The step the tool proposes next: " + step_text(groups, locs, proposal),
          "",
          "Reply with your reasoning, then one ```json block holding one step:",
          '  {"free_group": N}          free variable N whole',
          '  {"range_group": N, "range": [LO, HI]}   bound variable N, its bytes an unsigned value, the low byte first',
          '  {"free_byte": K}           free one byte, K its index in the list above',
          '  {"hold_group": N}          hold variable N at the PoC\'s values again',
          '  {"add": [{"region": R, "off": O} | {"arg": K, "byte": B} | {"ret": "<callee>", "byte": B}]}  '
          "add locations the analysis did not mark",
          '  {"accept": true}           take the tool\'s proposal',
          "",
          "Freeing bytes, widening a window and adding a source all make the domain larger, and the run alone "
          "decides them. A step that makes it smaller, which is a window over a variable already free or a variable "
          "held again, is discharged first: the tool runs the harness with the negation of your constraint, over "
          "everything else the step would leave in force. If a path there still fails M, your constraint excludes "
          "real violating inputs, the tool hands back one of them and the step is refused. Add \"invariant\": true "
          "with a \"why\" to apply it anyway, where the excluded states are ones the real program cannot construct; "
          "it is then recorded as an assumption of the contract with that witness, and every verdict is scoped to "
          "it. A constraint the program's own path condition already implies costs nothing and passes.",
          '  {"done": true}             stop relaxing and validate what is relaxed',
          "Where you repair the stubs, add the whole closure.h in a ```c block that starts with /* closure.h */.",
          "", relax_facts(target, len(locs)),
          "# The facts (patch-blind)", DG.strip_patches(facts_md)]
    return "\n".join(o)


def parse_step(reply):
    """The agent's step, or None where the reply holds none."""
    import json as _j
    got = None
    for block in re.findall(r"```json\s*\n(.*?)```", reply or "", re.S):
        try:
            d = _j.loads(block)
        except ValueError:
            continue
        if isinstance(d, dict) and ({"free_group", "range_group", "free_byte", "hold_group", "add", "accept", "done"}
                                    & set(d)):
            got = d
    return got


def _groups_from(target, carve, work, variables):
    """[{"kind", "line", "bytes"}]: the marked variables, from the dependency analysis or the agent's own list."""
    import domain_gate as DG
    if variables is None:
        return contributing(target, carve, work), []
    out, seen, rejected = [], set(), []
    for v in variables:
        bs = []
        for b in v.get("bytes") or []:
            b = tuple(b)
            why = [x for x in DG.d1(carve, [b]) if not x.startswith("D7")]
            if why:
                rejected.append(DG.label(b) + ": " + "; ".join(why)[:160])
            elif b not in seen:
                seen.add(b)
                bs.append(b)
        if bs:
            out.append({"kind": v.get("kind") or "variable", "line": v.get("line"), "bytes": bs,
                        "signed": bool(v.get("signed")), "width": v.get("width")})
    return out, rejected


class _Closure:
    """The closure in force on disk for the length of the relaxation: the module includes it from the target, so a
    run compiles against the file, not against the text (synthesize.place_closure). Restores what it found."""

    def __init__(self, target):
        self.path = target.path("closure.h")
        self.before = None
        self.had = os.path.exists(self.path)
        if self.had:
            with open(self.path, errors="replace") as fh:
                self.before = fh.read()

    def set(self, text):
        if text is None:
            return
        with open(self.path, "w") as fh:
            fh.write(text)

    def restore(self):
        if self.before is not None:
            with open(self.path, "w") as fh:
                fh.write(self.before)
        elif not self.had and os.path.exists(self.path):
            os.remove(self.path)


def relax(target, carve, closure_text, work, seconds=120, budget=1800, agent=None, facts_md="", steps=None,
          variables=None, base_text=None):
    """The input domain by iterative relaxation from the PoC.

    1. the PoC's values fail M natively through this harness (the concrete reproduction);
    2. the marked locations are symbolic, each held at its PoC value, and that run fails M;
    3. the agent relaxes one constraint a step, the tool proposing the next; a step is kept while some path fails M,
       and the loop runs on while the state does not separate, since a domain on which M fails everywhere needs more
       inputs rather than fewer;
    4. the domain is the relaxed bytes in the violating paths' constraints.

    `base_text` is the harness to run on, the agent's where the loop has reached one; without it the tool emits its
    own from the plan. The closure in force is on disk for the length of the relaxation, so a stub repair reaches
    every run and the validation.

    {"ok", "locs", "assumes", "held", "steps", "separates", "stop", "rule", "closure"}. Restores target.poc.
    """
    import materialize, domain_gate as DG
    t0 = time.time()
    os.makedirs(work, exist_ok=True)
    saved_poc = dict(getattr(target, "poc", {}) or {})
    rec = {"ok": False, "rule": RULE52, "steps": [], "agent_rounds": []}
    max_steps = int(steps or os.environ.get("VP_RELAX_STEPS") or 24)
    clo = _Closure(target)
    try:
        groups_b, rec["rejected"] = _groups_from(target, carve, work, variables)
        marked = [b for g in groups_b for b in g["bytes"]]
        locs = marked[:MAX_BYTES]
        rec["dropped"] = len(marked) - len(locs)
        if rec["dropped"]:
            print("  relaxation: %d of %d marked location(s) dropped at the cap VP_WIDEN_MAX_BYTES=%d"
                  % (rec["dropped"], len(marked), MAX_BYTES), flush=True)
        groups_b = [dict(g, bytes=[b for b in g["bytes"] if b in locs]) for g in groups_b]
        groups_b = [g for g in groups_b if g["bytes"]]
        if not locs:
            rec["stop"] = ("the dependency analysis of the reported access marks no contributing byte"
                           if variables is None else "no admitted location to relax")
            return rec
        index = {b: k for k, b in enumerate(locs)}
        groups = [{"kind": g["kind"], "line": g.get("line"), "idx": [index[b] for b in g["bytes"]],
                   "signed": bool(g.get("signed")), "width": g.get("width")} for g in groups_b]
        rec["groups"] = [{"kind": g["kind"], "line": g.get("line"), "signed": g.get("signed"),
                          "bytes": [list(locs[k]) for k in g["idx"]]} for g in groups]
        n = len(locs)
        plan = DG.plan_for(carve, locs, n)
        poc = bytes(plan["poc"])
        rec["poc"] = poc.hex()
        tail = unheld_tail(carve, locs)             # past the PoC input: no PoC value to be held at
        if tail:
            rec["unheld"] = sorted(tail)

        # 1. the concrete reproduction: the PoC's own values fail M natively through this harness
        try:
            pr = DG.probe(target, carve, locs, closure_text, os.path.join(work, "concrete"))
            p0 = pr["poc"]
            native = bool(p0 and p0["declared"] and not p0["excluded"])
            # an excluded PoC is a harness fault, not a clean return: a klee_assume of the harness was false on the
            # PoC's own values (2: on an object the native run has no value for, such as a mark the harness makes
            # symbolic, like the past-recording mark of a PoC run that goes past a recording)
            why = ("" if native else "(no record)" if not p0
                   else "(a klee_assume in the harness excluded the PoC's own values, on an object the native run has "
                        "no value for)" if p0.get("excluded") == 2
                   else "(a klee_assume in the harness excluded the PoC's own values)" if p0.get("excluded")
                   else "(it faulted off the checked object)" if p0.get("faulted") else "(it returned cleanly)")
        except Exception as e:
            import engine
            if isinstance(e, engine.BuildError):
                # the harness does not compile: a tool fault, never a verdict on the domain
                rec["concrete"] = {"ok": False, "detail": "(the harness does not compile)"}
                rec["build_error"] = str(e)[:400]
                rec["stop"] = ("the harness does not compile, so nothing was run: a tool fault, not the "
                               "domain and not the environment: %s" % str(e)[:300])
                print("  relaxation: the harness does not compile, so the concrete reproduction could not "
                      "run; a tool fault, not the domain", flush=True)
                return rec
            native, why = False, f"(the harness did not run natively: {type(e).__name__}: {str(e)[:200]})"
        rec["concrete"] = {"ok": native, "detail": why}
        print("  relaxation: the PoC's values %s M natively through this harness %s"
              % ("fail" if native else "DO NOT fail", why), flush=True)
        if not native:
            rec["stop"] = ("the PoC's values do not fail M natively through this harness %s: the environment, not "
                           "the domain" % why)
            return rec

        cur_closure = closure_text
        clo.set(cur_closure)
        if base_text is not None:
            base = [base_text]                      # the agent's harness, with its own blobs already beside it
        else:
            hdir = os.path.abspath(os.path.join(work, "h"))
            os.makedirs(hdir, exist_ok=True)
            base = [materialize.emit_harness(carve, plan, cur_closure, DG.signature_of(target), blob_dir=hdir)]
            materialize.write_region_blobs(carve, hdir)
        rec["on"] = "the agent's harness" if base_text is not None else "the tool's draft"

        # The budget bounds the relaxation's own runs, not the agent's deliberation: an agent
        # call that eats it leaves the domain it proposes unrunnable.
        agent_s = [0.0]
        hold_s, hold_t = [0.0], [None]              # the hold discharges run on their own allowance

        def spent():
            """Seconds the relaxation itself has used: wall clock less what the agent and the hold discharges
            spent."""
            now = time.time()
            return now - t0 - agent_s[0] - hold_s[0] - (now - hold_t[0] if hold_t[0] else 0)

        def run_state(label, held, ranges, extra=()):
            if spent() > budget:
                # the budget, not a fault: recorded as a step, with an outcome every caller can read
                out = {"error": "the relaxation budget is spent", "label": label, "kept": False,
                       "outcome": "the run did not happen: the relaxation budget of %ds is spent" % budget}
                rec["steps"].append(out)
                print("  relaxation step %d, %s: %s" % (len(rec["steps"]), label, out["outcome"]), flush=True)
                return out
            asm = assumes_for(locs, poc, held, ranges) + list(extra)
            r = run(target, with_assumes(base[0], asm), n, poc,
                    os.path.join(work, "s%02d" % (len(rec["steps"]) + 1)), seconds)
            if not r.get("error"):
                r["used_labels"] = [DG.label(locs[i]) for i in r.get("used") or []]
            out = dict(r, label=label, outcome=outcome_of(r), assumes=asm,
                       relaxed=[list(locs[k]) for k in range(n) if k not in held])
            rec["steps"].append(out)
            print("  relaxation step %d, %s: %s%s" % (len(rec["steps"]), label, out["outcome"],
                  f" ({r.get('violating')} of {r.get('paths')} path(s) fail M)" if r.get("paths") is not None else ""),
                  flush=True)
            return out

        # 2. every marked location symbolic, held at its PoC value: the PoC's path alone
        held, ranges, tried = set(range(n)) - tail, [], set()
        last = run_state("the PoC path alone (every location held at its PoC value)"
                         + (", the %d past the PoC input free" % len(tail) if tail else ""), held, ranges)
        last["kept"] = last.get("outcome") == VIOLATING
        if not last["kept"]:
            rec["stop"] = (("the PoC path does not fail M symbolically through this harness (%s): the environment, "
                            "not the domain" % last.get("outcome"))
                           if not last.get("error") else
                           "the PoC path did not run: %s" % last.get("outcome") or last["error"])
            return rec

        if agent is not None and one_round():
            # the agent explores with the instrument inside one round and submits the domain once
            st = write_state(os.path.join(work, "state"), locs, poc, base[0], cur_closure, unheld=tail)
            os.environ[STATE_ENV] = st
            rec["state"] = st

            def run_free(label, free, asm):
                return run_state(label, {k for k in range(n) if k not in set(free)} - tail, [], extra=asm)

            hist2, submitted = [], False
            for k in range(int(os.environ.get("VP_SUBMIT_ROUNDS") or 2)):
                d = os.path.join(work, "s_agent%d" % (k + 1))
                os.makedirs(d, exist_ok=True)
                text = submit_prompt(target, facts_md, groups, locs, rec, hist2)
                with open(os.path.join(d, "prompt.txt"), "w") as fh:
                    fh.write(text)
                _t_agent = time.time()
                reply = agent.answer(text, work)
                agent_s[0] += time.time() - _t_agent      # the agent, not the runs
                if reply is None:
                    break
                with open(os.path.join(d, "reply.txt"), "w") as fh:
                    fh.write(reply)
                import synthesize as SY
                cl_new = SY.extract_files(reply).get("closure.h")
                if cl_new is not None and cl_new != cur_closure:
                    cur_closure = cl_new
                    clo.set(cur_closure)
                    rec["closure"] = cur_closure
                    if base_text is None:
                        base[0] = materialize.emit_harness(carve, plan, cur_closure, DG.signature_of(target),
                                                           blob_dir=hdir)
                    write_state(os.path.join(work, "state"), locs, poc, base[0], cur_closure, unheld=tail)
                got = parse_submit(reply, n)
                if not got or not got["free"]:
                    hist2.append({"round": k + 1, "plan": "(none)",
                                  "validation": 'the reply holds no ```json block with a non-empty "free"'})
                    continue
                free, asm = sorted(set(got["free"]) | tail), list(got["assumes"])
                # every constraint is discharged, and one that excludes violating inputs is refused unless the
                # agent named it an invariant of the program
                keep, drop, dis_all = [], [], []
                inv = {a.strip().rstrip(";") for a in got["invariant"]}
                for i in range(len(asm)):
                    dis = discharge_assume(run_free, free, asm, i) if discharge_on() else {"verdict": "not run"}
                    dis_all.append(dis)
                    print("    discharge of %s: %s" % (asm[i][:50], str(dis.get("verdict"))[:120]), flush=True)
                    if dis.get("verdict") == REFUTED and asm[i].strip().rstrip(";") not in inv:
                        drop.append((asm[i], dis))
                        continue
                    keep.append(asm[i])
                    if dis.get("verdict") == REFUTED:
                        rec.setdefault("assumptions", []).append(
                            "the domain is bounded by %s, which excludes violating inputs (an input it excludes: "
                            "%s); the agent states it as an invariant of the program"
                            % (asm[i], dis.get("witness")))
                    elif dis.get("verdict") == NOT_FOUND:
                        rec.setdefault("assumptions", []).append(
                            "the domain is bounded by %s; no violating input outside it was found, but the "
                            "exploration stopped at its time limit, so this is not proved" % asm[i])
                rec["discharges"] = dis_all
                held = {k for k in range(n) if k not in set(free)}
                ranges, last = [], run_state("the agent's domain: %d free location(s), %d constraint(s)"
                                             % (len(free), len(keep)), held, [], extra=keep)
                last["kept"] = last.get("outcome") == VIOLATING
                rec["agent_rounds"].append({"round": k + 1, "free": free, "assumes": keep,
                                            "refused": [a for a, _d in drop], "outcome": last.get("outcome")})
                why = []
                if drop:
                    why.append("%d constraint(s) refused: %s" % (len(drop), "; ".join(
                        "%s -- %s" % (a[:50], discharge_text(d)[:120]) for a, d in drop)))
                if not last["kept"]:
                    why.append("the domain does not fail M: " + str(last.get("outcome")))
                elif not last.get("safe"):
                    why.append("M fails on EVERY path, so the domain does not separate: free more, or add a source")
                hd = []
                if not why and held and discharge_on():
                    # a hold is the constraint that the variable has its PoC value: discharged like a named one
                    _t_hold = hold_t[0] = time.time()
                    hd = discharge_holds(run_free, groups, locs, poc, free, keep,
                                         lambda: time.time() - _t_hold > budget / 2)
                    hold_s[0] += time.time() - _t_hold
                    hold_t[0] = None
                    rec["hold_discharges"] = hd
                    bad = [h for h in hd if h["verdict"] == REFUTED]
                    if bad:
                        rec["agent_rounds"][-1]["holds_refused"] = [h["hold"] for h in bad]
                        why.append("%d marked variable(s) you left held cannot stay held, since M still fails "
                                   "with another value of them: %s. Free them; a constraint on a freed location "
                                   "is discharged like any other" % (len(bad), "; ".join(
                                       "%s (an input the hold excludes: %s)" % (h["hold"], str(h.get("witness"))[:60])
                                       for h in bad)))
                if why:
                    hist2.append({"round": k + 1, "plan": "free %s; constraints %s" % (free, keep),
                                  "validation": "; ".join(why)[:1600]})
                    continue
                for h in hd:
                    if h["verdict"] == HOLD_FAR:
                        rec.setdefault("extent_held", []).append({"bytes": [list(locs[i]) for i in h["idx"]],
                                       "why": "only a far out-of-bound index, unconfirmable"})
                    elif h["verdict"] != PROVED:
                        rec.setdefault("assumptions", []).append(
                            "the marked variable %s is held at the PoC's value; that the hold excludes no "
                            "violating input is not proved (%s)" % (h["hold"], str(h["verdict"])[:160]))
                rec["assumes_kept"] = keep
                submitted = True
                break
            if submitted:
                held = {k for k in range(n) if k not in set(rec["agent_rounds"][-1]["free"])}
                ranges, max_steps = [], 0            # the stepping loop does not run after a domain was submitted
            else:
                # no answer held up: the tool's own stepping loop still runs, from the PoC path again
                rec["submit_failed"] = [h["validation"] for h in hist2][-2:]
                print("  relaxation: no domain submitted (%s); the tool steps instead"
                      % "; ".join(rec["submit_failed"])[:200], flush=True)
                held, ranges, last = set(range(n)) - tail, [], rec["steps"][0]
                rec.pop("assumes_kept", None)
        # 3. the agent relaxes one constraint a step, the tool proposing the next; a state on which M fails
        # everywhere is not a domain, so the loop runs on while it does not separate
        for _ in range(max_steps):
            if spent() > budget:
                break
            if not held and last.get("safe"):
                break
            proposal = next_default(groups, held, ranges, tried)
            if proposal is None and (agent is None or not held and last.get("safe")):
                break
            step, reply = proposal, None
            if agent is not None:
                rec["separates_now"] = bool(last.get("safe"))
                d = os.path.join(work, "r%02d" % (len(rec["agent_rounds"]) + 1))
                os.makedirs(d, exist_ok=True)
                text = relax_prompt(target, facts_md, groups, locs, rec, proposal, rec["steps"])
                with open(os.path.join(d, "prompt.txt"), "w") as fh:
                    fh.write(text)
                _t_agent = time.time()
                reply = agent.answer(text, work)
                agent_s[0] += time.time() - _t_agent      # the agent, not the runs
                if reply is None:
                    rec["agent_rounds"].append({"round": len(rec["agent_rounds"]) + 1, "step": None,
                                                "note": "the agent gave no reply; the tool's proposal stands"})
                else:
                    with open(os.path.join(d, "reply.txt"), "w") as fh:
                        fh.write(reply)
                    got = parse_step(reply)
                    cl = None
                    if reply:
                        import synthesize as SY
                        cl = SY.extract_files(reply).get("closure.h")
                    if cl is not None and cl != cur_closure:
                        cur_closure = cl
                        clo.set(cur_closure)         # the module includes it from disk: every later run uses it
                        if base_text is None:
                            base[0] = materialize.emit_harness(carve, plan, cur_closure, DG.signature_of(target),
                                                               blob_dir=hdir)
                        rec["closure"] = cur_closure
                    if got and got.get("done"):
                        rec["agent_rounds"].append({"round": len(rec["agent_rounds"]) + 1, "step": "done"})
                        break
                    if got and got.get("add"):
                        rec["add"] = got["add"]
                        rec["agent_rounds"].append({"round": len(rec["agent_rounds"]) + 1, "step": "add"})
                        rec["stop"] = ("the agent adds %d location(s) the analysis did not mark: the relaxation runs "
                                       "again on the wider list" % len(got["add"]))
                        return rec
                    if got and not got.get("accept"):
                        step = got
                    rec["agent_rounds"].append({"round": len(rec["agent_rounds"]) + 1,
                                                "step": step_text(groups, locs, step),
                                                "proposal": step_text(groups, locs, proposal),
                                                "accepted": step is proposal,
                                                "closure_changed": cl is not None})
            if step is None:                        # nothing proposed and nothing from the agent
                break
            try:
                nh, nr, key = apply_step(groups, locs, poc, held, ranges, step)
            except ValueError as e:
                tried.add(("free_group", -1))
                rec["steps"].append({"label": step_text(groups, locs, step), "outcome": "not a step this state can "
                                     "take: " + str(e)[:120], "kept": False})
                continue
            tried.add(key)
            # the asymmetry rule: a step that admits fewer values for the bytes it touches is discharged first
            way, _idx = direction(groups, step, held, ranges, nh, nr)
            if way == "shrink" and discharge_on():
                dis = discharge(run_state, groups, locs, poc, step, held, ranges, nh, nr,
                                step_text(groups, locs, step))
                dis["step"] = step_text(groups, locs, step)
                rec.setdefault("discharges", []).append(dis)
                print("    discharge: %s" % discharge_text(dis)[:200], flush=True)
                invariant = bool(isinstance(step, dict) and step.get("invariant"))
                if dis["verdict"] == REFUTED and not invariant:
                    rec["steps"].append({"label": step_text(groups, locs, step), "kept": False,
                                         "outcome": "refused: " + discharge_text(dis)[:300]})
                    hist.append({"round": len(rec["agent_rounds"]), "plan": step_text(groups, locs, step),
                                 "validation": "refused: " + discharge_text(dis)[:300]})
                    continue
                if dis["verdict"] == REFUTED:
                    why = str(step.get("why") or "").strip()[:300]
                    rec.setdefault("assumptions", []).append(
                        "the domain is bounded by %s, which excludes violating inputs (%s); the agent states it as "
                        "an invariant of the program%s" % (step_text(groups, locs, step),
                                                           "an input it excludes: " + str(dis.get("witness"))
                                                           if dis.get("witness") else "no witness recorded",
                                                           ": " + why if why else ", with no reason given"))
                elif dis["verdict"] == NOT_FOUND:
                    rec.setdefault("assumptions", []).append(
                        "the domain is bounded by %s; no violating input outside it was found, but the exploration "
                        "stopped at its time limit, so this is not proved" % step_text(groups, locs, step))
            r = run_state(step_text(groups, locs, step), nh, nr)
            r["kept"] = r.get("outcome") == VIOLATING
            r["direction"] = way
            if r["kept"]:
                held, ranges, last = nh, nr, r
            # a reverted step keeps the state as it was; its outcome says whether the run completed or ran out of time

        # 4. the domain: the relaxed bytes in the violating paths' constraints
        relaxed = [k for k in range(n) if k not in held]
        to = {old: new for new, old in enumerate(relaxed)}
        dom = [locs[k] for k in last.get("used") or [] if k not in held]
        kept_ranges = [window_expr([to[k] for k in r[0] if k in to], r[1], r[2],
                                   *(r[3:5] if len(r) > 3 else ()))
                       for r in ranges if all(k in to for k in r[0])]
        if rec.get("assumes_kept") is not None:
            # the agent's own constraints, their vp_in indices renumbered onto the released locations
            kept_ranges = [_VPIN_K.sub(lambda x: "vp_in[%d]" % to[int(x.group(1))], a)
                           for a in rec["assumes_kept"]
                           if all(int(x) in to for x in _VPIN_K.findall(a))]
        rec.update(locs=[list(b) for b in dom], held=[list(locs[k]) for k in sorted(held)],
                   relaxed=[list(locs[k]) for k in relaxed], assumes=kept_ranges,
                   separates=bool(last.get("safe")),
                   last={x: last.get(x) for x in ("violating", "paths", "completed", "outcome")})
        rec["ok"] = bool(dom) and rec["separates"]
        if not rec["ok"]:
            rec["stop"] = ("no relaxed byte decides M" if not dom else
                           "the relaxed run does not separate: no path keeps M")
        return rec
    except Exception as e:
        rec["stop"] = f"the relaxation could not run: {type(e).__name__}: {str(e)[:300]}"
        return rec
    finally:
        clo.restore()
        target.poc.clear()
        target.poc.update(saved_poc)
        rec["seconds"] = round(time.time() - t0, 1)
        if rec.get("steps") and (rec["steps"][-1] or {}).get("error") == "the relaxation budget is spent" \
                and not rec.get("ok"):
            rec["stop"] = ("the relaxation budget of %ds is spent after %d step(s); %s"
                           % (budget, len(rec["steps"]), rec.get("stop") or "no domain was reached"))
        rec["environment"] = bool(rec.get("stop") and "the environment, not the domain" in str(rec["stop"]))
        try:
            with open(os.path.join(work, "relax.json"), "w") as fh:
                json.dump(rec, fh, indent=1, default=str)
        except OSError:
            pass


# ------------------------------------------- the analysis's output translated into KLEE terms by the agent
ENC_KINDS = ("captured", "argument", "call", "scan", "unresolved")


def signed_value(idx, width):
    """The C expression for the signed value of the bytes at `idx`, the low byte first: assembled unsigned, then
    sign-extended by the xor-and-subtract identity, which has no implementation-defined shift in it."""
    v = "(" + " | ".join("((unsigned long long)vp_in[%d] << %d)" % (k, 8 * j) for j, k in enumerate(idx)) + ")"
    half = 1 << (8 * int(width) - 1)
    return "((long long)((%s) ^ %dULL) - %dLL)" % (v, half, half)


def window_expr(idx, lo, hi, signed=False, width=None):
    """lo <= v <= hi over the bytes at `idx`, the low byte first; `signed` compares the sign-extended value."""
    if not signed:
        return range_expr(idx, lo, hi)
    v = signed_value(idx, width or len(idx))
    return "%s >= %dLL && %s <= %dLL" % (v, int(lo), v, int(hi))


def origin_records(target, carve, work):
    """The analysis's own sources, each with the default translation and the PoC's value, and the ones it could not
    place: ([record], [unplaced]). A record is {"i", "kind", "line", "fields", "default", "poc"}."""
    import extend, domain_gate as DG
    fr = (target.report or {}).get("frame") or []
    line = fr[3] if len(fr) > 3 else None
    ll = extend.emit_plain(target, target.path(target.vulnerable), os.path.join(work, "vul_plain.ll"))
    origins = extend.region_slice(ll, target.function, access_blocks(ll, target.function, line), carve, {},
                                  getattr(target, "sink_arg", None))
    out, unplaced = [], []
    for i, o in enumerate(sorted(origins, key=lambda o: o.get("line") != line)):
        k = o.get("kind")
        if k == "unresolved":
            unplaced.append({"i": i, "line": o.get("line"), "why": str(o.get("why") or "")[:200]})
            continue
        if k not in ENC_KINDS:
            continue                               # a pointer or a nullable word: concrete by the rule
        bs = to_bytes(carve, o)
        rec = {"i": i, "kind": k, "line": o.get("line"),
               "fields": {x: o[x] for x in ("region", "off", "width", "index", "name", "from", "captured")
                          if x in o},
               "default": [list(b) for b in bs]}
        try:
            rec["poc"] = "".join("%02x" % DG.poc_byte(carve, b) for b in bs)
        except Exception:
            rec["poc"] = None
        out.append(rec)
    return out, unplaced


def recorded_value(carve, rec):
    """The value the PoC run recorded for this source, where the carve holds one apart from the bytes themselves:
    an integer argument's value, or a recorded return's bytes. None where there is none to check against."""
    f = rec.get("fields") or {}
    if rec["kind"] == "argument":
        a = carve.arg(int(f.get("index", -1))) or {}
        return None if a.get("value") is None else int(a["value"])
    if rec["kind"] == "call":
        r = _ret_record(carve, f.get("name"))
        if not r:
            return None
        raw = bytes.fromhex(r["ret"])
        return int.from_bytes(raw, "little")
    return None


def _ret_record(carve, callee):
    import domain_gate as DG
    return DG._ret_record(carve, callee)


def assemble(carve, locs):
    """The PoC's value of the bytes at `locs`, the low byte first."""
    import domain_gate as DG
    v = 0
    for j, b in enumerate(locs):
        v |= DG.poc_byte(carve, tuple(b)) << (8 * j)
    return v


def check_encoding(carve, records, enc):
    """The agent's encoding checked against the carve: (variables, failures). A variable is
    {"kind", "line", "bytes", "signed", "width"}, its bytes the low byte first.

    1. every location is admissible (D1) and resolves in the carve;
    2. an encoded value whose source has a recorded value must reassemble it, masked to the stated width;
    3. a captured source's bytes lie inside its region;
    4. no location is encoded twice.
    """
    import domain_gate as DG
    by_i = {int(r["i"]): r for r in records}
    out, fails, seen = [], [], set()
    for e in enc or []:
        i = e.get("origin")
        if i is None or int(i) not in by_i:
            fails.append("the encoding names source %s, which the analysis did not report" % i)
            continue
        rec = by_i[int(i)]
        locs = [tuple(b) for b in (e.get("bytes") or [])]
        if not locs:
            fails.append("source %d is encoded with no byte" % int(i))
            continue
        if str(e.get("order") or "low_first") == "high_first":
            locs = list(reversed(locs))
        bad = [DG.label(b) for b in locs if [x for x in DG.d1(carve, [b]) if not x.startswith("D7")]]
        if bad:
            fails.append("source %d encodes %s, which is not a byte the input may stand for" % (int(i), bad[0]))
            continue
        dup = [b for b in locs if b in seen]
        if dup:
            fails.append("source %d encodes %s, already encoded for another source"
                         % (int(i), DG.label(dup[0])))
            continue
        width = int(e.get("width") or len(locs))
        if width != len(locs):
            fails.append("source %d states width %d over %d byte(s)" % (int(i), width, len(locs)))
            continue
        want = recorded_value(carve, rec)
        if want is not None:
            got = assemble(carve, locs)
            mask = (1 << (8 * width)) - 1
            if got != (want & mask):
                fails.append("source %d does not reassemble the PoC's recorded value through this encoding: "
                             "0x%x from the bytes, 0x%x recorded" % (int(i), got, want & mask))
                continue
        seen |= set(locs)
        out.append({"kind": rec["kind"], "line": rec.get("line"), "bytes": locs,
                    "signed": bool(e.get("signed")), "width": width, "origin": int(i)})
    return out, fails


def encode_prompt(target, facts_md, records, unplaced, history):
    """The prompt that asks the agent to translate the analysis's sources into KLEE terms (patch-blind)."""
    import domain_gate as DG
    rep = getattr(target, "report", None) or {}
    fr = rep.get("frame") or [None, None, None, None]
    o = ["A data and control dependency analysis of the reported access has named the entry-state sources that "
         "contribute to it, in the program's own terms. Translate them into the terms the symbolic run needs. You "
         "see no patch.",
         "",
         f"M, the assertion: the access at {fr[2]}:{fr[3]} ({rep.get('kind')}, {rep.get('access')}) stays inside the "
         "object the report names.",
         "",
         "Each source becomes input bytes of the harness. For each one, say which bytes stand for it, in which "
         "order, at what width, and whether the program reads it as signed. The tool then holds every byte at the "
         "PoC's value and relaxes them one constraint at a time, so a window over a source means what you say it "
         "means here and nowhere else.",
         "",
         "The analysis's sources, with the translation the tool would use by its own fixed rules:"]
    for r in records:
        o.append("  %d. %s%s, %s" % (r["i"], r["kind"], f" (line {r['line']})" if r.get("line") else "",
                                     ", ".join(f"{k}={v}" for k, v in (r.get("fields") or {}).items()))
                 + "\n     the tool would take: " + (", ".join(DG.label(tuple(b)) for b in r["default"]) or "nothing")
                 + (f"; the PoC's bytes there are {r['poc']}" if r.get("poc") else ""))
    if unplaced:
        o += ["", "Sources the analysis could NOT place. Each one contributes to the access, so leaving one out may "
              "leave the domain short of bytes that decide M. Place it, or say it cannot be placed and why:"]
        for u in unplaced:
            o.append("  %d. line %s: %s" % (u["i"], u.get("line"), u.get("why")))
    o += ["", "Where the tool's rules are weakest, and what to check in the code:",
          "  - a scan has no length in the analysis, so the tool takes a fixed sixteen bytes from its start; the "
          "code says how far it really runs and what ends it;",
          "  - a call gives only the callee's name, so the tool takes its first recorded return and at most eight "
          "bytes of it; the code says which occurrence and which part of the result reaches the access;",
          "  - nothing in the analysis carries a byte order or a signedness, so the tool assembles low byte first "
          "and compares unsigned.",
          "", "Reply with your reasoning, then one ```json block:",
          '{"encoding": [{"origin": N, "bytes": [{"region": R, "off": O} | {"arg": K, "byte": B} | '
          '{"ret": "<callee>", "byte": B}, ...], "order": "low_first" | "high_first", "width": W, '
          '"signed": false, "why": "..."}, ...], "unplaceable": [{"origin": N, "why": "..."}]}',
          "Leave a source out of the encoding to drop it, and say why in `unplaceable`. The tool checks what you "
          "send: every byte must be one the input may stand for, a source whose value the PoC run recorded must "
          "reassemble it through your encoding, and no byte may serve two sources."]
    for h in history:
        o += ["", f"Your encoding in round {h['round']}: {h['plan']}", "The tool's check: " + h["validation"]]
    o += ["", "# The facts (patch-blind)", DG.strip_patches(facts_md), relax_facts(target, len(records))]
    return "\n".join(o)


def parse_encoding(reply):
    """({"encoding": [...], "unplaceable": [...]}) from the agent's answer, or None."""
    import json as _j
    got = None
    for block in re.findall(r"```json\s*\n(.*?)```", reply or "", re.S):
        try:
            d = _j.loads(block)
        except ValueError:
            continue
        if isinstance(d, dict) and isinstance(d.get("encoding"), list):
            got = d
    return got


def _locs_of(items):
    """The byte locations of one encoding entry, in the order given."""
    import domain_gate as DG
    out = []
    for x in items or []:
        if not isinstance(x, dict):
            continue
        if "arg" in x:
            out.append(("arg", int(x["arg"]), int(x.get("byte") or 0)))
        elif "ret" in x:
            out.append(("ret", str(x["ret"]), int(x.get("byte") or 0)))
        elif "region" in x and "off" in x:
            out.append((DG._key(x.get("region")), int(x["off"])))
    return out


def encode(target, carve, work, agent=None, facts_md="", rounds=None):
    """The analysis's sources translated into KLEE terms, the agent writing the translation and the tool checking it:
    {"ok", "variables", "unplaced", "unplaceable", "records", "rounds", "assumption"}. `variables` goes to relax in
    place of its own rules; None where no encoding passed, and then the tool's rules stand."""
    os.makedirs(work, exist_ok=True)
    rec = {"ok": False, "rounds": []}
    try:
        records, unplaced = origin_records(target, carve, work)
    except Exception as e:
        rec["stop"] = f"the analysis's sources could not be read: {type(e).__name__}: {str(e)[:200]}"
        return rec
    rec["records"], rec["unplaced"] = records, unplaced
    if not records:
        rec["stop"] = "the analysis names no source to translate"
        return rec
    if agent is None:
        return rec
    hist = []
    for k in range(int(rounds or os.environ.get("VP_ENCODE_ROUNDS") or 2)):
        d = os.path.join(work, f"e{k + 1}")
        os.makedirs(d, exist_ok=True)
        text = encode_prompt(target, facts_md, records, unplaced, hist)
        with open(os.path.join(d, "prompt.txt"), "w") as fh:
            fh.write(text)
        reply = agent.answer(text, work)
        if reply is None:
            break
        with open(os.path.join(d, "reply.txt"), "w") as fh:
            fh.write(reply)
        got = parse_encoding(reply)
        if not got:
            hist.append({"round": k + 1, "plan": "(none)",
                         "validation": 'the reply holds no ```json block with "encoding"'})
            continue
        enc = [dict(e, bytes=_locs_of(e.get("bytes"))) for e in got["encoding"] if isinstance(e, dict)]
        variables, fails = check_encoding(carve, records, enc)
        rec["rounds"].append({"round": k + 1, "sources": len(enc), "ok": not fails and bool(variables),
                              "failures": fails[:6]})
        print("  encoding round %d: %d source(s) translated, %d admitted%s"
              % (k + 1, len(enc), len(variables), "; " + "; ".join(fails[:2]) if fails else ""), flush=True)
        if fails or not variables:
            hist.append({"round": k + 1, "plan": "%d source(s)" % len(enc),
                         "validation": "; ".join(fails)[:600] or "no source was admitted"})
            continue
        said = {int(u["origin"]): str(u.get("why") or "")[:200]
                for u in (got.get("unplaceable") or []) if isinstance(u, dict) and u.get("origin") is not None}
        # a source outside the domain is a gap whether or not the agent explains it: an explanation documents the
        # gap, it does not close it, so every unplaced and every dropped source is an assumption
        left = [dict(u, why=said.get(int(u["i"]), u.get("why"))) for u in unplaced] + \
               [{"i": r["i"], "line": r.get("line"),
                 "why": said.get(int(r["i"]), "dropped from the encoding without a word")}
                for r in records if r["i"] not in {v["origin"] for v in variables}]
        rec.update(ok=True, variables=variables, unplaceable=sorted(said), explained=said, left=left,
                   reply_tail=reply[-1200:])
        if left:
            # a contributing source outside the domain: the domain may miss bytes that decide M, so it is an
            # assumption of the contract and not a silence
            rec["assumption"] = ("%d contributing source(s) of the reported access are not in the domain (%s): the "
                                 "domain holds no byte for them, so inputs that decide M through them are outside it"
                                 % (len(left), ", ".join("source %s at line %s" % (x["i"], x.get("line"))
                                                         for x in left[:6])))
            print("  encoding: " + rec["assumption"], flush=True)
        break
    try:
        with open(os.path.join(work, "encoding.json"), "w") as fh:
            json.dump(rec, fh, indent=1, default=str)
    except OSError:
        pass
    return rec


# ----------------------------------------- a shrink is discharged, a growth is not (the asymmetry rule)
PROVED = "the constraint excludes no violating input (the exploration completed)"
NOT_FOUND = "no violating input outside the constraint was found, but the exploration stopped at its time limit"
REFUTED = "the constraint excludes violating inputs"
DISCHARGE_FAILED = "the discharge run did not happen"


def discharge_on():
    return os.environ.get("VP_DISCHARGE", "1") == "1"


def window_not_expr(idx, lo, hi, signed=False, width=None):
    """The negation of lo <= v <= hi over the bytes at `idx`."""
    if signed:
        v = signed_value(idx, width or len(idx))
        return "(%s < %dLL || %s > %dLL)" % (v, int(lo), v, int(hi))
    v = "(" + " | ".join("((unsigned long long)vp_in[%d] << %d)" % (k, 8 * j) for j, k in enumerate(idx)) + ")"
    return "(%s < %dULL || %s > %dULL)" % (v, int(lo), v, int(hi))


def hold_not_expr(idx, poc):
    """The negation of holding every byte at `idx` at its PoC value: some one of them differs."""
    return "(" + " || ".join("vp_in[%d] != 0x%02x" % (k, poc[k]) for k in idx) + ")"


def values_for(idx, held, ranges, width=None):
    """How many values the bytes at `idx` may take under this state: one each where held, the window's span where a
    window covers them, else everything the bytes can hold."""
    for r in ranges:
        if tuple(r[0]) == tuple(idx):
            return max(1, int(r[2]) - int(r[1]) + 1)
    free = [k for k in idx if k not in held]
    if not free:
        return 1
    return 1 << (8 * len(free))


def direction(groups, step, held, ranges, nheld, nranges):
    """"grow", "shrink" or "same" for one step, by how many values the bytes it touches may take before and after.
    A window over a held variable grows the domain; one over a free variable shrinks it."""
    gi = next((int(step[k]) for k in ("free_group", "range_group", "hold_group") if k in step), None)
    if gi is not None and 0 <= gi < len(groups):
        idx = groups[gi]["idx"]
    elif "free_byte" in step:
        idx = [int(step["free_byte"])]
    elif "hold_byte" in step:
        idx = [int(step["hold_byte"])]
    else:
        return "same", []
    before = values_for(idx, held, ranges)
    after = values_for(idx, nheld, nranges)
    return ("grow" if after > before else "shrink" if after < before else "same"), list(idx)


def negation_of(groups, locs, poc, step, nheld, nranges):
    """(the C expression for the negation of what this step constrains, the byte indices it constrains), or
    (None, []) where the step constrains nothing."""
    gi = next((int(step[k]) for k in ("range_group", "hold_group") if k in step), None)
    if "range_group" in step and gi is not None:
        idx = groups[gi]["idx"]
        for r in nranges:
            if tuple(r[0]) == tuple(idx):
                return window_not_expr(list(r[0]), r[1], r[2], *(r[3:5] if len(r) > 3 else ())), list(idx)
        return None, []
    if "hold_group" in step and gi is not None:
        idx = [k for k in groups[gi]["idx"] if k in nheld]
        return (hold_not_expr(idx, poc), idx) if idx else (None, [])
    if "hold_byte" in step:
        k = int(step["hold_byte"])
        return (hold_not_expr([k], poc), [k]) if k in nheld else (None, [])
    return None, []


def discharge(run_one, groups, locs, poc, step, held, ranges, nheld, nranges, label=""):
    """Whether this shrinking step excludes violating inputs: {"verdict", "witness", "expr", "bytes", "run"}.

    The run keeps every constraint the step would leave in force EXCEPT the one it adds, and assumes that one's
    negation instead, so the bytes it constrains range over exactly what the step would exclude. A violating path
    there is an input the step would have removed from the domain, and the run gives it back as a witness.
    """
    expr, idx = negation_of(groups, locs, poc, step, nheld, nranges)
    if not expr:
        return {"verdict": "the step adds no constraint to discharge", "expr": None, "bytes": []}
    keep_held = {k for k in nheld if k not in idx}
    keep_ranges = [r for r in nranges if not set(r[0]) & set(idx)]
    r = run_one("discharge: inputs outside " + (label or "the constraint"), keep_held, keep_ranges, extra=[expr])
    out = {"expr": expr, "bytes": [list(locs[k]) for k in idx],
           "run": {x: r.get(x) for x in ("violating", "paths", "completed", "error")}}
    if r.get("error"):
        out["verdict"] = DISCHARGE_FAILED + ": " + str(r["error"])[:200]
    elif r.get("violating", 0) > 0:
        out["verdict"] = REFUTED
        out["witness"] = r.get("witness")
    elif r.get("completed"):
        out["verdict"] = PROVED
    else:
        out["verdict"] = NOT_FOUND
    return out


def discharge_text(d):
    """One line on a discharge, for the agent and the record."""
    o = d["verdict"]
    if d.get("witness"):
        o += "; an input it excludes: " + str(d["witness"])
    r = d.get("run") or {}
    if r.get("paths") is not None:
        o += " (%s of %s path(s) fail M outside it)" % (r.get("violating"), r.get("paths"))
    return o


# --------------------------------- the agent explores with an instrument inside one round and submits once
STATE_ENV = "VP_RELAX_STATE"


def one_round():
    """The agent submits the domain once, exploring with the instrument (the default). VP_RELAX_STEPWISE=1 takes
    a turn for every step."""
    return os.environ.get("VP_RELAX_STEPWISE") != "1"


def unheld_tail(carve, locs):
    """The indices of the marked locations past the PoC input's last byte, where the target object is the program's
    input buffer (materialize.input_extent): the PoC run gives them no value, so no run holds them at one."""
    import materialize
    ie = materialize.input_extent(carve)
    if not ie:
        return set()
    return {k for k, l in enumerate(locs) if len(l) == 2 and l[0] == carve.target_region
            and isinstance(l[1], int) and l[1] >= int(ie["poc"])}


def write_state(work, locs, poc, base, closure_text, unheld=()):
    """The relaxation's state where the instrument can read it: the harness to run, the PoC's bytes, and the marked
    locations in the order the prompt numbers them. The instrument server restarts per call, so none of this can be
    held in memory."""
    os.makedirs(work, exist_ok=True)
    hp = os.path.join(work, "base.c")
    with open(hp, "w") as fh:
        fh.write(base)
    cp = os.path.join(work, "closure.h")
    with open(cp, "w") as fh:
        fh.write(closure_text or "")
    p = os.path.join(work, "relax_state.json")
    with open(p, "w") as fh:
        json.dump({"harness": hp, "closure": cp, "poc": bytes(poc).hex(),
                   "locs": [list(l) for l in locs], "n": len(locs), "unheld": sorted(int(k) for k in unheld)},
                  fh, indent=1, default=str)
    return p


def read_state(path=None):
    """The state write_state left, or None."""
    p = path or os.environ.get(STATE_ENV) or ""
    try:
        with open(p) as fh:
            d = json.load(fh)
    except (OSError, ValueError):
        return None
    d["locs"] = [tuple(l) for l in d.get("locs") or []]
    d["poc"] = bytes.fromhex(d.get("poc") or "")
    return d


def state_text(d, free, assumes):
    """The harness for one exploration: the marked locations the agent frees are symbolic, the rest are held at the
    PoC's values, and the agent's constraints are assumed."""
    with open(d["harness"], errors="replace") as fh:
        base = fh.read()
    n = int(d["n"])
    held = {k for k in range(n) if k not in set(int(x) for x in free or [])} - {int(k) for k in d.get("unheld") or []}
    return with_assumes(held_text(base, d["poc"], held) if held else base, list(assumes or []))


def submit_prompt(target, facts_md, groups, locs, rec, history):
    """The one-round prompt: the stable material first and the volatile tail last, so a round re-reads the prefix
    from cache. The agent explores with relax_run and answers with the domain."""
    import domain_gate as DG
    rep = getattr(target, "report", None) or {}
    fr = rep.get("frame") or [None, None, None, None]
    o = ["Derive the vulnerability's input domain for this access. You see no patch.",
         "",
         f"M, the assertion: the access at {fr[2]}:{fr[3]} ({rep.get('kind')}, {rep.get('access')}) stays inside the "
         "object the report names. The PoC's own values already fail M natively through this harness, from "
         f"{target.function}'s entry.",
         "",
         "A data and control dependency analysis of that access, back to the entry, marked the locations listed "
         "below. Each one is an input byte of the harness. Held at the PoC's values they give the PoC's path, which "
         "fails M. The domain is the locations you free, under the constraints you name.",
         "",
         "Explore with relax_run as much as your tool budget allows, then answer once. relax_run takes the marked "
         "locations you free, by their number in the list below, and constraints as C expressions over vp_in[k] with "
         "k that same number; every location you do not free is held at its PoC value. It returns how many paths "
         "fail M and how many keep it, whether the exploration finished, which locations appear in the violating "
         "paths' constraints, and a witness input. Use it to find a domain that fails M on some inputs and keeps it "
         "on others.",
         "",
         "What the tool checks on your answer, so there is no use submitting a domain that does not hold:",
         "  - the PoC's values lie in the domain and still fail M;",
         "  - some path fails M and some path keeps it, so the domain separates;",
         "  - every constraint you name is discharged: the tool runs the harness with that constraint negated, and "
         "if a path there still fails M your constraint excludes real violating inputs and is refused. A constraint "
         "the program's own reachability already implies costs nothing and passes. Freeing more never needs a "
         "discharge, so prefer freeing to constraining;",
         "  - every marked variable you leave held is discharged the same way: the tool frees it and runs with its "
         "PoC value excluded, and if a path there still fails M the hold excludes real violating inputs and your "
         "answer is refused. A variable whose other values never fail M stays held at no cost;",
         "  - a constraint you name an invariant that cuts out violating inputs is reported as an assumption of the "
         "contract.",
         "",
         f"# The access and its sources (the analysis marked {len(locs)} location(s))"]
    for gi, g in enumerate(groups):
        o.append("  %s%s: %s" % (g["kind"], f" (line {g['line']})" if g.get("line") else "",
                                 ", ".join("[%d] %s" % (k, DG.label(locs[k])) for k in g["idx"]))
                 + ("  (signed)" if g.get("signed") else ""))
    for x in rec.get("rejected") or []:
        o.append("  not admitted: " + x)
    if rec.get("dropped"):
        o.append("  %d further marked location(s) were dropped at the cap of %d." % (rec["dropped"], MAX_BYTES))
    if rec.get("unheld"):
        o.append("  location(s) %s lie past the PoC input's last byte. The PoC run gives them no value, so they are "
                 "free in every run, whether or not you list them." % rec["unheld"])
    if rec.get("concrete"):
        o.append("  the concrete run of the PoC's values: "
                 + ("M fails at the reported access, as the report says" if rec["concrete"].get("ok")
                    else "M does NOT fail " + str(rec["concrete"].get("detail") or "")))
    o += ["", relax_facts(target, len(locs)), "# The facts (patch-blind)", DG.strip_patches(facts_md)]
    if rec.get("steps"):
        o += ["", "# The runs the tool made before asking you"]
        for k, s in enumerate(rec["steps"], 1):
            o.append(f"  {k}. {s.get('label')}: {s.get('outcome')}")
    for h in history:
        o += ["", f"# Your answer in round {h['round']}", h["plan"], "The tool's check: " + h["validation"]]
    o += ["", "Reply with your reasoning, then one ```json block:",
          '{"free": [K, ...], "assumes": ["<C expression over vp_in[k]>", ...], "why": "..."}',
          'Add "invariant": ["<the constraint>", ...] for a constraint you expect to be refused and still want '
          "applied, where the states it excludes are ones the real program cannot construct; it is then recorded as "
          "an assumption of the contract with the witness the discharge found. Where you repair the stubs, add the "
          "whole closure.h in a ```c block that starts with /* closure.h */."]
    return "\n".join(o)


def parse_submit(reply, n):
    """({"free": [k], "assumes": [str], "invariant": [str]}) from the agent's answer, or None."""
    import json as _j
    got = None
    for block in re.findall(r"```json\s*\n(.*?)```", reply or "", re.S):
        try:
            d = _j.loads(block)
        except ValueError:
            continue
        if isinstance(d, dict) and isinstance(d.get("free"), list):
            got = d
    if got is None:
        return None
    free = sorted({int(k) for k in got["free"] if isinstance(k, (int, float)) and 0 <= int(k) < n})
    return {"free": free, "assumes": [str(a) for a in got.get("assumes") or [] if str(a).strip()],
            "invariant": [str(a) for a in got.get("invariant") or [] if str(a).strip()]}


HOLD_NOT_RUN = "the discharge of the hold did not run: its time allowance was spent"
HOLD_FAR = "outside the hold only a far out-of-bound offset fails M, which the native replay cannot confirm"


def discharge_holds(run_one, groups, locs, poc, free, assumes, stop=lambda: False):
    """The marked variables the agent left held, discharged one at a time. A hold is the constraint that the
    variable has its PoC value, so the run frees it and excludes that value; a path that still fails M there
    means the hold excludes violating inputs. A freed variable that indexes the object past its extent is run
    again within the guard page, as the stepping does. -> one discharge record a held variable."""
    fs, out = set(free), []
    for g in groups:
        idx = [k for k in g["idx"] if k not in fs]
        if not idx:
            continue
        name = "%s%s, location(s) %s" % (g["kind"], f" (line {g['line']})" if g.get("line") else "", idx)
        if stop():
            out.append({"hold": name, "idx": idx, "verdict": HOLD_NOT_RUN})
            continue
        neg = "!(" + " && ".join("vp_in[%d] == 0x%02x" % (k, poc[k]) for k in idx) + ")"
        fr, asm = sorted(fs | set(idx)), list(assumes) + [neg]

        def far(r):
            ks = [(sorted(int(x) for x in key.split(",")), hi) for key, hi in (r.get("over_extent") or {}).items()]
            return [(k, hi) for k, hi in ks if set(k) & set(idx)]
        r = run_one("discharge: inputs outside the hold of " + name, fr, asm)
        bounds = far(r) if not r.get("error") and r.get("violating", 0) > 0 else []
        if bounds:
            r = run_one("discharge: inputs outside the hold of %s, the offset within the guard page" % name, fr,
                        asm + [range_expr(k, 0, hi) for k, hi in bounds])
        dis = {"hold": name, "idx": idx, "expr": neg, "bounds": [[k, hi] for k, hi in bounds],
               "run": {x: r.get(x) for x in ("violating", "paths", "completed", "error")}}
        if r.get("error"):
            dis["verdict"] = DISCHARGE_FAILED + ": " + str(r["error"])[:200]
        elif r.get("violating", 0) > 0 and bounds and far(r):
            dis["verdict"] = HOLD_FAR
        elif r.get("violating", 0) > 0:
            dis["verdict"], dis["witness"] = REFUTED, r.get("witness")
        elif r.get("completed"):
            dis["verdict"] = PROVED
        else:
            dis["verdict"] = NOT_FOUND
        print("    discharge of the hold of %s: %s" % (name, str(dis["verdict"])[:120]), flush=True)
        out.append(dis)
    return out


def discharge_assume(run_one, free, assumes, i, label=""):
    """Whether constraint `assumes[i]` excludes violating inputs: the same run as the discharge of a shrink, with the
    constraint negated in place. Any C expression negates as !(...), so no vocabulary is fixed here."""
    others = [a for j, a in enumerate(assumes) if j != i]
    neg = "!(" + assumes[i].strip().rstrip(";") + ")"
    r = run_one("discharge: inputs outside " + (label or assumes[i][:60]), free, others + [neg])
    out = {"constraint": assumes[i], "expr": neg,
           "run": {x: r.get(x) for x in ("violating", "paths", "completed", "error")}}
    if r.get("error"):
        out["verdict"] = DISCHARGE_FAILED + ": " + str(r["error"])[:200]
    elif r.get("violating", 0) > 0:
        out["verdict"], out["witness"] = REFUTED, r.get("witness")
    elif r.get("completed"):
        out["verdict"] = PROVED
    else:
        out["verdict"] = NOT_FOUND
    return out
