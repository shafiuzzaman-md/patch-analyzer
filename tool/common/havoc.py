"""havoc.py -- state-preserving (havoc) stubs, VP_STUB_MODE=havoc.

A call the replay cannot answer gets unconstrained outputs (runtime/vp_havoc.c) instead of a
zero: the return value and the direct pointees of its pointer arguments, sized and laid out by
the records of that callee or its declared types; pointer words in them are cut. Off by default:
with the mode unset nothing here is called and no generated text changes. Only the differential
KLEE build uses it; the contract derivation and every native build keep the zero.
"""
from __future__ import annotations
import os, re, struct

# the havoc stubs' cut block in the shared table (vp_havoc.c VP_HV_CUT_LO holds the same value)
from cut_ranges import HAVOC_LO as HV_CUT_LO, HAVOC_HI as HV_CUT_HI   # noqa: E402
ADDED = "vphv__"                 # an added call's havoc definition in the candidate
CMP_MAX = 4096                   # pointer-argument bytes compared between the versions, at most
GAPS = ("havoc stubs model the callee's return value and the direct pointees of its pointer "
        "arguments only; writes to globals and below those pointees are not modelled (the same "
        "gap as the zero stub)")
# the parsed record fields of the region-write check: bytes in carved regions a call wrote that the
# replay does not restore, rec["rwrites"] = [{"base" (the region's PoC-run base), "off", "hex"}], and
# rec["rw_unchecked"] where the check's work budget stopped it (VPR RWX); the harness gives a region's
# address by vp_rr_region(r)
RW_FIELD, RW_UNCHECKED = "rwrites", "rw_unchecked"
# vp_hvr marker flags (vp_havoc.c)
F_MISALIGNED, F_UNKNOWN, F_ARGS = 1, 2, 4

DECLS = ["declare void @vp_hv_begin(i32)", "declare i64 @vp_hv_word(i32)",
         "declare i8* @vp_hv_ptr(i32, i64, i64*, i32)",
         "declare void @vp_hv_out(i32, i8*, i64, i64*, i32)",
         "declare void @vp_hv_outp(i32, i8*, i64, i64*, i32)",
         "declare void @vp_hv_arg_val(i32, i64, i32)", "declare void @vp_hv_arg_mem(i32, i8*, i64)",
         "declare void @vp_hv_arg_ptrwords(i64*, i32)",
         "declare void @vp_hv_unrecorded(i32)", "declare i32 @vp_rr_past_count()",
         "declare void @vp_hv_site(i32, i32)", "declare i8* @vp_rr_region(i32)",
         "declare void @vp_hv_hsite(i32, i32)"]


def mode(env=None):
    """Whether the havoc stubs are on: VP_STUB_MODE=havoc, the default (any other value turns them off)."""
    return (env if env is not None else os.environ).get("VP_STUB_MODE", "havoc") == "havoc"


def decls_for(text, have=""):
    """The runtime declarations `text` calls and `have` does not already declare or define."""
    out = []
    for k in sorted(set(re.findall(r"@vp_hvs_(\d+)\(", text)), key=int):
        if not re.search(r'^(?:declare|define)\b[^\n]*@vp_hvs_%s\(' % k, have, re.M):
            out.append("declare i32 @vp_hvs_%s(i64)" % k)
    if "@klee_assume(" in text and not re.search(r'^(?:declare|define)\b[^\n]*@klee_assume\(', have, re.M):
        out.append("declare void @klee_assume(i64)")
    for d in DECLS:
        n = re.search(r"@([\w.]+)\(", d).group(1)
        if ("@" + n + "(") in text and not re.search(r'^(?:declare|define)\b[^\n]*@' + re.escape(n) + r'\(',
                                                     have, re.M):
            out.append(d)
    return out


class Keys:
    """The stub places of one differential build, numbered once: the record key of a replayed
    callee, vpic:L:C:<target> / vpic:L:C:? of an indirect site, add:<name> of an added call."""
    def __init__(self):
        self.names = []

    def index(self, name):
        if name not in self.names:
            self.names.append(name)
        return self.names.index(name)


# ---- layouts: (size, [offsets of pointer words]) or None where unknown ----
_INT = re.compile(r"^i(\d+)$")


def _named_types(ll):
    return dict(re.findall(r'^(%[\w.$"-]+) = type (.*?)\s*$', ll, re.M))


def _split(body):
    out, depth, cur = [], 0, ""
    for ch in body:
        if ch in "{[<(":
            depth += 1
        elif ch in "}]>)":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur.strip()); cur = ""
            continue
        cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


def _lay(ty, types, depth=0):
    """(size, align, pointer offsets) of an IR type, or None where it has no known layout."""
    ty = ty.strip()
    if depth > 12:
        return None
    if ty.endswith("*") or ty == "ptr":
        return 8, 8, [0]
    m = _INT.match(ty)
    if m:
        bits = int(m.group(1))
        n = max(1, (bits + 7) // 8)
        n = 1 if n == 1 else 2 if n == 2 else 4 if n <= 4 else 8 if n <= 8 else 16
        return n, min(n, 16), []
    if ty in ("float",):
        return 4, 4, []
    if ty in ("double",):
        return 8, 8, []
    if ty in ("x86_fp80", "fp128"):
        return 16, 16, []
    a = re.match(r"^\[(\d+) x (.*)\]$", ty)
    if a:
        e = _lay(a.group(2), types, depth + 1)
        if e is None:
            return None
        n = int(a.group(1))
        return e[0] * n, e[1], [i * e[0] + o for i in range(n) for o in e[2]][:4096]
    v = re.match(r"^<(\d+) x (.*)>$", ty)
    if v:
        e = _lay(v.group(2), types, depth + 1)
        return None if e is None else (e[0] * int(v.group(1)), e[0] * int(v.group(1)), [])
    packed = ty.startswith("<{")
    if ty.startswith("{") or packed:
        body = ty[2:-2] if packed else ty[1:-1]
        off, al, ptrs = 0, 1, []
        for f in _split(body):
            e = _lay(f, types, depth + 1)
            if e is None:
                return None
            fa = 1 if packed else e[1]
            off = (off + fa - 1) // fa * fa
            ptrs += [off + o for o in e[2]]
            off += e[0]
            al = max(al, fa)
        return (off + al - 1) // al * al, al, ptrs
    if ty.startswith("%"):
        body = types.get(ty)
        if body is None or body.strip() == "opaque":
            return None
        return _lay(body, types, depth + 1)
    return None


def ir_layout(ll, ty, types=None):
    """(size, pointer offsets) of IR type `ty` in module `ll`; None for i8 (a byte buffer of
    unknown extent), void, an opaque or unknown type."""
    ty = ty.strip()
    if ty in ("i8", "void", "") or ty.endswith("(...)"):
        return None
    e = _lay(ty, types if types is not None else _named_types(ll))
    return None if e is None or e[0] == 0 else (e[0], sorted(set(e[2])))


def _addr_words(hexs):
    """Offsets of the 8-byte words of a recorded block that held an address in the PoC run."""
    b = bytes.fromhex(hexs or "")
    out = []
    for o in range(0, len(b) - 7, 8):
        w = struct.unpack_from("<Q", b, o)[0]
        if 0x100000000000 <= w < 0x800000000000:
            out.append(o)
    return out


def _union(ranges):
    out = []
    for o, n in sorted(ranges):
        if out and o <= out[-1][0] + out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], o + n - out[-1][0]))
        else:
            out.append((o, n))
    return out


def recorded_shape(recs):
    """From the records of one callee: the return block's (size, pointer offsets) or None, and per
    argument {"ranges": [(off, len)] the calls wrote, "ptrs": {off: (size, pointer offsets)} the
    blocks they handed back through it}; arguments no record wrote through are absent."""
    ret, args = None, {}
    for r in recs or []:
        blk = r.get("block") or {}
        if blk:
            size = int(blk.get("size") or 0) - int(blk.get("off") or 0)
            ptrs = set(_addr_words(blk.get("hex")))
            for key in ("nested", "links", "cuts", "code"):
                ptrs |= {int(x.get("off", 0)) for x in blk.get(key) or [] if int(x.get("parent", 0)) == 0}
            if size > 0:
                rs = max(size, ret[0] if ret else 0)
                ret = (rs, sorted(p for p in ptrs | set(ret[1] if ret else []) if p + 8 <= rs))
        for w in r.get("writes") or []:
            a = args.setdefault(int(w["arg"]), {"ranges": [], "ptrs": {}})
            n = len(w.get("hex") or "") // 2
            if n:
                a["ranges"].append((int(w["off"]), n))
        for wb in r.get("blocks") or []:
            a = args.setdefault(int(wb["arg"]), {"ranges": [], "ptrs": {}})
            o, sz = int(wb["off"]), int(wb.get("size") or 0)
            old = a["ptrs"].get(o, (0, []))
            ws = sorted(set(old[1]) | set(_addr_words(wb.get("hex"))))
            a["ptrs"][o] = (max(sz, old[0]), [x for x in ws if x + 8 <= max(sz, old[0])])
    for a in args.values():
        a["ranges"] = _union(a["ranges"])
    return ret, args


def region_writes(recs, bases=None):
    """The union, over every record of one callee, of the bytes in carved regions it wrote that
    the replay does not restore: [(region, off, len, address words relative to off)].
    `bases` {PoC-run base address: region id} maps a record's "base"; a write whose base names no
    region is left out (it is in no carved region)."""
    by, words = {}, {}
    for r in recs or []:
        for w in r.get(RW_FIELD) or []:
            if "region" in w:
                rid = int(w["region"])
            elif bases and int(w.get("base", -1)) in bases:
                rid = bases[int(w["base"])]
            else:
                continue
            off, hx = int(w["off"]), w.get("hex") or ""
            n = len(hx) // 2
            if n:
                by.setdefault(rid, []).append((off, n))
                b = bytes.fromhex(hx)
                for o in range((-off) % 8, n - 7, 8):
                    if 0x100000000000 <= struct.unpack_from("<Q", b, o)[0] < 0x800000000000:
                        words.setdefault(rid, set()).add(off + o)
    out = []
    for rid in sorted(by):
        for off, n in _union(by[rid]):
            out.append((rid, off, n, sorted(x - off for x in words.get(rid, ()) if off <= x and x + 8 <= off + n)))
    return out


def unchecked(recs):
    """Whether the region-write check's budget left some recorded call of this callee unchecked for region writes."""
    return any(r.get(RW_UNCHECKED) for r in recs or [])


def shape(ll, rt, params, recs=None, types=None, bases=None):
    """How the stub of a call `rt (params)` havocs: {"ret": kind, "args": [(compare, ops)]}.
    Return kinds ("void"), ("int", bits), ("fp", type), ("ptr", size, ptrs), ("none",) (unknown:
    the call ends the path as unrecorded). Compare: ("val", bytes), ("fpval", type), ("mem", n, pointer
    offsets) (n 0: unknown size, compared as differing; a pointer word compares by null-ness), ("differ",). Ops through a pointer argument:
    ("bytes", off, len, ptrs) symbolic bytes, ("ptr", off, size, ptrs) a havoc pointer stored at off.
    With records, an argument is written only where some record wrote through it (an argument no
    record wrote through is read-only by the records' evidence); without records, its declared
    pointee (a byte buffer of unknown extent: nothing)."""
    types = types if types is not None else _named_types(ll)
    rret, rargs = recorded_shape(recs)
    rt = rt.strip()
    if rt in ("", "void"):
        ret = ("void",)
    elif _INT.match(rt) and int(rt[1:]) <= 64:
        ret = ("int", int(rt[1:]))
    elif rt in ("float", "double"):
        ret = ("fp", rt)
    elif rt.endswith("*"):
        lay = rret or ir_layout(ll, rt[:-1], types)
        ret = ("ptr", lay[0], lay[1]) if lay else ("none",)
    else:
        ret = ("none",)
    args = []
    for k, t in enumerate(params):
        t = t.strip()
        cmp_, ops = ("differ",), []
        if _INT.match(t) and int(t[1:]) <= 64:
            cmp_ = ("val", max(1, (int(t[1:]) + 7) // 8))
        elif t in ("float", "double"):
            cmp_ = ("fpval", t)
        elif t.endswith("*"):
            pointee = t[:-1].strip()
            lay = ir_layout(ll, pointee, types)
            rec = rargs.get(k)
            n = lay[0] if lay else max([o + m for o, m in (rec or {}).get("ranges", [])]
                                       + [o + 8 for o in (rec or {}).get("ptrs", {})] + [0])
            # the pointer words of the pointee compare by null-ness only: each version's run allocates its own
            # blocks (a replayed result's block, vp_rr_block), so equal states hold different addresses
            cmp_ = ("mem", n if 0 < n <= CMP_MAX else 0, tuple(lay[1]) if lay else ())
            if recs:
                if rec:
                    lp = set(lay[1]) if lay else set()
                    for o, m in rec["ranges"]:
                        ops.append(("bytes", o, m, sorted(x - o for x in lp if o <= x and x + 8 <= o + m)))
                    for o, (sz, ws) in sorted(rec["ptrs"].items()):
                        if sz > 0:
                            ops.append(("ptr", o, sz, ws))
            elif pointee.endswith("*"):
                il = ir_layout(ll, pointee[:-1], types)
                if il:
                    ops.append(("ptr", 0, il[0], il[1]))
            elif lay:
                ops.append(("bytes", 0, lay[0], lay[1]))
        args.append((cmp_, ops))
    return {"ret": ret, "args": args, "regions": region_writes(recs, bases), "unchecked": unchecked(recs)}


def _arr(ptrs, name, glob):
    if not ptrs:
        return "i64* null", 0
    glob.append("@%s = private unnamed_addr constant [%d x i64] [%s]"
                % (name, len(ptrs), ", ".join("i64 %d" % p for p in ptrs)))
    return ("i64* getelementptr inbounds ([%d x i64], [%d x i64]* @%s, i64 0, i64 0)"
            % (len(ptrs), len(ptrs), name)), len(ptrs)


def body(rt, params, key, shp, tag, argname=lambda k: "%%a%d" % k):
    """IR lines of a havoc body ending in `ret`, and the module-level globals it needs. `params`
    are the call's argument types; `tag` makes its value and global names unique. Slots: 0 the
    return value, 1.. the outputs in order (at most 15)."""
    t = re.sub(r"[^\w.]", "_", tag)
    v = lambda x: "%%hv.%s.%s" % (t, x)
    L, G = ["  call void @vp_hv_begin(i32 %d)" % key], []
    if shp.get("unchecked"):
        # its writes to carved regions are not known completely (rw_unchecked): no narrowed havoc
        import stubs
        return L + ["  call void @vp_hv_unrecorded(i32 5)", "  " + stubs._zero(rt.strip())], G
    casts = set()

    def cast(k, ty):
        if k not in casts:
            casts.add(k)
            L.append("  %s = bitcast %s %s to i8*" % (v("p%d" % k), ty, argname(k)))
        return v("p%d" % k)
    for k, ty in enumerate(params):
        cmp_, _ops = shp["args"][k] if k < len(shp["args"]) else (("differ",), [])
        a = argname(k)
        if cmp_[0] == "val":
            if ty.strip() == "i64":
                L.append("  call void @vp_hv_arg_val(i32 %d, i64 %s, i32 8)" % (k, a))
            else:
                L += ["  %s = zext %s %s to i64" % (v("z%d" % k), ty, a),
                      "  call void @vp_hv_arg_val(i32 %d, i64 %s, i32 %d)" % (k, v("z%d" % k), cmp_[1])]
        elif cmp_[0] == "fpval":
            if cmp_[1] == "double":
                L += ["  %s = bitcast double %s to i64" % (v("g%d" % k), a),
                      "  call void @vp_hv_arg_val(i32 %d, i64 %s, i32 8)" % (k, v("g%d" % k))]
            else:
                L += ["  %s = bitcast float %s to i32" % (v("f%d" % k), a),
                      "  %s = zext i32 %s to i64" % (v("g%d" % k), v("f%d" % k)),
                      "  call void @vp_hv_arg_val(i32 %d, i64 %s, i32 4)" % (k, v("g%d" % k))]
        elif cmp_[0] == "mem":
            L.append("  call void @vp_hv_arg_mem(i32 %d, i8* %s, i64 %d)" % (k, cast(k, ty), cmp_[1]))
            words = [o for o in (cmp_[2] if len(cmp_) > 2 else ()) if o + 8 <= cmp_[1]]
            if words:
                arr, nw = _arr(words, "vp.hvw.%s.%d" % (t, k), G)
                L.append("  call void @vp_hv_arg_ptrwords(%s, i32 %d)" % (arr, nw))
        else:   # an aggregate by value or unknown: compared as differing
            L.append("  call void @vp_hv_arg_mem(i32 %d, i8* inttoptr (i64 1 to i8*), i64 0)" % k)
    slot = 0
    for k, ty in enumerate(params):
        _cmp, ops = shp["args"][k] if k < len(shp["args"]) else (None, [])
        for j, op in enumerate(ops):
            if slot >= 15:
                break
            slot += 1
            p = cast(k, ty)
            q = v("q%d.%d" % (k, j))
            L.append("  %s = getelementptr i8, i8* %s, i64 %d" % (q, p, op[1]))
            arr, n = _arr(op[3], "vphv.o.%s.%d.%d" % (t, k, j), G)
            fn = "vp_hv_outp" if op[0] == "ptr" else "vp_hv_out"
            L.append("  call void @%s(i32 %d, i8* %s, i64 %d, %s, i32 %d)" % (fn, slot, q, op[2], arr, n))
    for j, (rid, off, n, ws) in enumerate(shp.get("regions") or []):
        # bytes in a carved region this callee wrote in a recorded call: symbolic, nothing else
        if slot >= 15:
            break
        slot += 1
        L += ["  %s = call i8* @vp_rr_region(i32 %d)" % (v("rb%d" % j), rid),
              "  %s = getelementptr i8, i8* %s, i64 %d" % (v("rq%d" % j), v("rb%d" % j), off)]
        arr, na = _arr(ws, "vphv.g.%s.%d" % (t, j), G)
        L.append("  call void @vp_hv_out(i32 %d, i8* %s, i64 %d, %s, i32 %d)" % (slot, v("rq%d" % j), n, arr, na))
    r = shp["ret"]
    rt = rt.strip()
    if r[0] == "void":
        L.append("  ret void")
    elif r[0] == "int":
        L.append("  %s = call i64 @vp_hv_word(i32 0)" % v("w"))
        if shp.get("summary") is not None:
            # the agent's summary, held on every recorded result: assumed of this value
            if r[1] < 64:
                L += ["  %s = trunc i64 %s to i%d" % (v("st"), v("w"), r[1]),
                      "  %s = sext i%d %s to i64" % (v("ss"), r[1], v("st"))]
            L += ["  %s = call i32 @vp_hvs_%d(i64 %s)" % (v("sc"), shp["summary"], v("ss") if r[1] < 64 else v("w")),
                  "  %s = icmp ne i32 %s, 0" % (v("sb"), v("sc")),
                  "  %s = zext i1 %s to i64" % (v("sz"), v("sb")),
                  "  call void @klee_assume(i64 %s)" % v("sz")]
        if r[1] == 64:
            L.append("  ret i64 %s" % v("w"))
        else:
            L += ["  %s = trunc i64 %s to %s" % (v("r"), v("w"), rt), "  ret %s %s" % (rt, v("r"))]
    elif r[0] == "fp":
        L.append("  %s = call i64 @vp_hv_word(i32 0)" % v("w"))
        if rt == "double":
            L += ["  %s = bitcast i64 %s to double" % (v("r"), v("w")), "  ret double %s" % v("r")]
        else:
            L += ["  %s = trunc i64 %s to i32" % (v("t"), v("w")),
                  "  %s = bitcast i32 %s to float" % (v("r"), v("t")), "  ret float %s" % v("r")]
    elif r[0] == "ptr":
        arr, n = _arr(r[2], "vphv.r.%s" % t, G)
        L.append("  %s = call i8* @vp_hv_ptr(i32 0, i64 %d, %s, i32 %d)" % (v("w"), r[1], arr, n))
        if rt == "i8*":
            L.append("  ret i8* %s" % v("w"))
        else:
            L += ["  %s = bitcast i8* %s to %s" % (v("r"), v("w"), rt), "  ret %s %s" % (rt, v("r"))]
    else:
        import stubs
        L += ["  call void @vp_hv_unrecorded(i32 2)", "  " + stubs._zero(rt)]
    return L, G


def guarded_def(name, rt, plist, params, c, key, shp, replay_body):
    """A replayed callee's stub: the replay body, and where vp_rr_ret answered past the
    recording (vp_rr_past_count moved), the havoc body in place of its zero."""
    lines = replay_body.split("\n")
    at = next(i for i, ln in enumerate(lines) if "@vp_rr_ret(" in ln)
    tag = "c%d" % c
    hv, glob = body(rt, params, key, shp, tag)
    out = ["define %s @%s(%s) {" % (rt, name, plist), "entry:",
           "  %hv.c0 = call i32 @vp_rr_past_count()"] + lines[:at + 1] + [
        "  %hv.c1 = call i32 @vp_rr_past_count()",
        "  %hv.past = icmp ne i32 %hv.c0, %hv.c1",
        "  br i1 %hv.past, label %hv, label %rp", "rp:"] + lines[at + 1:] + ["hv:"] + hv + ["}"]
    return "\n".join(out), glob


# ---- the site check: F's calls of a havoc key carry their ordinal ----
def call_counts(ll, fn, names):
    """{name: number of F's direct calls to it} (a name or its replay redirection vprr__name)."""
    m = re.search(r'^define[^\n]*@"?' + re.escape(fn) + r'"?\(.*?^\}', ll, re.M | re.S)
    out = {n: 0 for n in names}
    if not m:
        return out
    for c in re.findall(r'\b(?:call|invoke)\b[^@\n]*?@"?([\w.$]+)"?\s*\(', m.group(0)):
        c = c[len("vprr__"):] if c.startswith("vprr__") else c
        if c in out:
            out[c] += 1
    return out


def mark_sites(ll, fn, keyed, offset=(), hsite=()):
    """Before each of F's direct calls to a name in `keyed` ({name: key}) a call of
    vp_hv_site(key, ordinal); names in `offset` get ordinal + 0x10000 (the two versions do not
    have the same number of sites, so their sites never pair). Names in `hsite` (functions the harness
    defines) get vp_hv_hsite instead: the site of the harness's own symbolic values made under that call."""
    m = re.search(r'^define[^\n]*@"?' + re.escape(fn) + r'"?\(.*?^\}', ll, re.M | re.S)
    if not m or not keyed:
        return ll
    seen, out = {}, []
    for line in m.group(0).split("\n"):
        c = re.search(r'\b(?:call|invoke)\b[^@\n]*?@"?([\w.$]+)"?\s*\(', line)
        n = c.group(1) if c else None
        n = n[len("vprr__"):] if n and n.startswith("vprr__") else n
        if n in keyed and not line.lstrip().startswith(("declare", "define")):
            seen[n] = seen.get(n, 0) + 1
            out.append("  call void @%s(i32 %d, i32 %d)"
                       % ("vp_hv_hsite" if n in hsite else "vp_hv_site", keyed[n],
                          seen[n] + (0x10000 if n in offset else 0)))
        out.append(line)
    text = "\n".join(out)
    ll = ll[:m.start()] + text + ll[m.end():]
    if not seen:
        return ll
    return ll + "\n" + "\n".join(decls_for(text, ll)) + "\n"


# ---- reading the run back ----
def reads(objs):
    """[(variant + 1, flags, key)] of a path's vp_hvr markers (0 variant + 1: setup)."""
    out = []
    for nm, b in objs:
        if nm == "vp_hvr" and len(b) >= 4:
            w = struct.unpack_from("<I", b, 0)[0]
            out.append((w & 0xff, (w >> 8) & 0xff, (w >> 16) & 0xffff))
    return tuple(out)


def candidate_read(hv):
    """A havoc value read in the candidate's window or the setup (before the candidate's violation)."""
    return any(v != 1 for v, _f, _k in hv)


def any_read(hv):
    return bool(hv)


def judge(v, paths, C, names, confirm=None):
    """v, flagged RESTS_ON_STUB_VALUES where every path its STILL CRASHES or FIXES CRASH BUT CHANGES
    BEHAVIOR rests on read a havoc value (a flag, not a verdict of its own: stub results are part of E).
    `confirm(paths)` -> True where the native run of the real program confirms a STILL. Returns
    (v, record)."""
    rec = {"rests_on_stubs": False, "confirmed": False}
    if not isinstance(v, C.Verdict) or v.label not in (C.STILL_CRASHES, C.FIXES_BUT_CHANGES):
        return v, rec
    viol = [p for p in paths if C.classify(p) == C.CANDIDATE_VIOLATES_BOUND]
    if v.label == C.STILL_CRASHES:
        sup, dep = viol, candidate_read
    elif viol:
        sup, dep = viol, candidate_read
    else:
        sup, dep = [p for p in paths if C.classify(p) == C.EFFECTS_DIFFER], any_read
    if not sup or not all(dep(p.hv) for p in sup):
        return v, rec
    keys = sorted({k for p in sup for _v, _f, k in p.hv})
    callees = ", ".join(names[k] if k < len(names) else str(k) for k in keys)
    if v.label == C.STILL_CRASHES and confirm is not None and confirm(sup):
        rec["confirmed"] = True
        v.flags = list(v.flags) + ["HAVOC_CONFIRMED_BY_POC"]
        return v, rec
    what = "the candidate's violation" if sup is viol else "the behaviour difference"
    rec.update(rests_on_stubs=True, detail=f"{v.label} rests on {len(sup)} path(s), each reading a havoc value "
                                            f"of {callees} before {what}; no native run of the real program "
                                            f"confirms it" + ("" if v.label == C.STILL_CRASHES else
                                                              " (a difference has no native confirm)"))
    v.flags = list(v.flags) + ["RESTS_ON_STUB_VALUES"]
    return v, rec


def poc_on_path(outdir, stem, poc, array, offset=0):
    """Whether the PoC's domain bytes satisfy the path's constraints (its .smt2), the havoc
    values free: z3, None where it cannot tell."""
    try:
        import z3
    except ImportError:
        return None
    path = os.path.join(outdir, stem + ".smt2")
    if not os.path.exists(path) or not poc:
        return None
    try:
        txt = open(path).read()
        fs = z3.parse_smt2_string(txt)
        arr = z3.Array(array, z3.BitVecSort(32), z3.BitVecSort(8))
        s = z3.Solver()
        s.set("timeout", 30000)
        s.add(fs)
        for i, b in enumerate(poc):
            s.add(z3.Select(arr, z3.BitVecVal(offset + i, 32)) == z3.BitVecVal(b, 8))
        r = s.check()
    except Exception:
        return None
    return {z3.sat: True, z3.unsat: False}.get(r)


def report_line(notes, names):
    keys = sorted(notes.get("havoc_keys") or ())
    return ("HAVOC: havoc_paths=%d havoc_callees=%s havoc_misaligned=%d havoc_args_differ=%d"
            % (notes.get("havoc_paths", 0),
               ",".join(names[k] if k < len(names) else str(k) for k in keys) or "-",
               notes.get("havoc_misaligned", 0), notes.get("havoc_args_differ", 0)))


def count_reads(notes, hv):
    """Fold one terminated path's markers into the run's notes."""
    if not hv:
        return
    notes["havoc_paths"] = notes.get("havoc_paths", 0) + 1
    notes.setdefault("havoc_keys", set()).update(k for _v, _f, k in hv)
    if any(f & F_MISALIGNED for _v, f, _k in hv):
        notes["havoc_misaligned"] = notes.get("havoc_misaligned", 0) + 1
    if any(f & F_ARGS for _v, f, _k in hv):
        notes["havoc_args_differ"] = notes.get("havoc_args_differ", 0) + 1


# ---- the optional agent summary (off under VP_NO_AGENT) ----
_SUM_PROMPT = """You are writing a constraint for a symbolic-execution stub.

The function `{name}` is called by `{fn}`, and the analysis needs to know which values it can
return. In a run of the program it returned these values (as signed 64-bit integers):
{values}

Write one C boolean expression over the variable `r` (type long long, the return value) that
holds for EVERY value `{name}` can return, not only these. If you are not sure of a bound, leave
it out: a too narrow expression is wrong, a too wide one is only less precise. Use only `r`,
integer literals, comparison, arithmetic and logical operators. Reply with one ```c block holding
the expression only.
"""
_SUM_OK = re.compile(r"^[\sr0-9xXa-fA-FuUlL()<>=!&|+\-*/%^~?:]+$")


def ret_values(recs, bits):
    """The recorded return values of a scalar-returning callee, signed, as the C type has them."""
    out = []
    for r in recs or []:
        hx = r.get("ret") or ""
        if not hx:
            continue
        b = bytes.fromhex(hx)[:8].ljust(8, b"\0")
        v = struct.unpack("<Q", b)[0] & ((1 << bits) - 1)
        if v >> (bits - 1):
            v -= 1 << bits
        out.append(v)
    return out


def holds_on(expr, values, work):
    """Whether the C expression holds on every value (compiled and run here); None if it does not build."""
    import subprocess
    os.makedirs(work, exist_ok=True)
    src = os.path.join(work, "vp_hv_sum_check.c")
    with open(src, "w") as fh:
        fh.write("static int vp_ok(long long r) { return (%s); }\nint main(void) {\n" % expr
                 + "".join("  if (!vp_ok(%dLL)) return 1;\n" % v for v in values) + "  return 0;\n}\n")
    exe = src[:-2]
    b = subprocess.run(["clang-14", "-O0", "-w", src, "-o", exe], capture_output=True, text=True)
    if b.returncode:
        return None
    return subprocess.run([exe], capture_output=True).returncode == 0


def ask_summary(target, name, recs, bits, work, proposer=None):
    """(expression, why): the agent's summary of `name`'s return values, accepted only where it
    holds on every recorded result; None and the reason otherwise. Through the agent
    interface (synthesize.agent_proposer), never one model's API."""
    if os.environ.get("VP_NO_AGENT"):
        return None, "the agent is off for this run (VP_NO_AGENT)"
    values = ret_values(recs, bits)
    if not values:
        return None, "no recorded result to check a summary on"
    if proposer is None:
        try:
            import loop as _loop
            if _loop.over_cap():
                return None, (f"the task's agent cost cap is reached (${_loop.spent() + _loop.cost_prior():.2f} "
                              f"of ${_loop.cost_cap():.2f})")
            import synthesize
            proposer = synthesize.agent_proposer(target, None, target.report,
                                                 model=os.environ.get("VP_MODEL") or None)
        except Exception as e:
            return None, f"no agent: {type(e).__name__}: {str(e)[:120]}"
    d = os.path.join(work, "havoc_summary")
    os.makedirs(d, exist_ok=True)
    prompt = _SUM_PROMPT.format(name=name, fn=target.function, values=", ".join(str(v) for v in values[:64]))
    reply = proposer.answer(prompt, d)
    with open(os.path.join(d, re.sub(r"[^\w.]", "_", name) + ".reply.txt"), "w") as fh:
        fh.write(prompt + "\n----- reply -----\n" + (reply or ""))
    m = re.search(r"```(?:c|C)?\s*\n(.*?)```", reply or "", re.S)
    expr = (m.group(1) if m else "").strip().rstrip(";")
    if not expr or not _SUM_OK.match(expr) or "r" not in expr:
        return None, "the agent's reply holds no expression over r of the allowed form"
    ok = holds_on(expr, values, d)
    if ok is None:
        return None, "the agent's expression does not compile"
    if not ok:
        return None, "the agent's expression is false on a recorded result"
    return expr, ""


def summary_unit(sums, work):
    """C defining vp_hvs_<k>(long long r) for each accepted summary {k: expr}; its path."""
    src = os.path.join(work, "vp_hv_summaries.c")
    with open(src, "w") as fh:
        fh.write("/* the agent's havoc summaries, each held on every recorded result */\n"
                 + "".join("int vp_hvs_%d(long long r) { return (%s); }\n" % (k, e) for k, e in sorted(sums.items())))
    return src
