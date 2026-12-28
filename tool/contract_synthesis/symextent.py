"""symextent.py -- the carve side of a symbolic object extent.

A carved target object whose size came from an input-dependent allocation keeps the size
expression, as carve.json's regions[target].sym_extent (the representation runtime/vp_probes.c
defines with vp_sink_extent):

    {"site", "poc", "add", "terms": [{"kind": "leaf", region, off, width, signed, mul}
                                     | {"kind": "strlen", region, off, mul}], "cap", "why"}

n = add + sum(mul * term) in size_t arithmetic; a "leaf" is the integer at (region, off), a
"strlen" the count of bytes before the first NUL at (region, off), both read in the harness
after the input is placed. The source:
- string_block: a block a callee handed F during F (the PoC run's allocation) that is a C string
  filling its allocation exactly, so its size is its string's length plus one;
The plan uses the expression only where its leaves are input bytes; otherwise the object keeps
its fixed PoC size.
"""
from __future__ import annotations
import re

# backing capacity for a symbolic extent (allocmodel's VP_SYM_CAP) and the largest the escalation gives
SYM_CAP = 65536
SYM_CAP_MAX = 16 << 20
try:                                       # allocmodel's constants, where it is present
    import allocmodel as _am               # noqa: E402
    SYM_CAP = int(getattr(_am, "VP_SYM_CAP", SYM_CAP))
    SYM_CAP_MAX = int(getattr(_am, "VP_SYM_CAP_MAX", SYM_CAP_MAX))
except Exception:
    pass


class ExtentTooLarge(RuntimeError):
    """The target's PoC-run size is past the largest backing (CARVE_EXTENT_TOO_LARGE)."""


# --------------------------------------------------------------------------- #
# S1: a string block a callee hands F
# --------------------------------------------------------------------------- #

def string_block(region, raw):
    """sym_extent for a carved region (capture's region dict, `raw` its bytes) that a callee
    handed F during F's run and that holds a C string filling its allocation exactly
    (alloc_size == offset of its first NUL + 1); None otherwise."""
    cal = region.get("callee")
    if not cal or region.get("alloc_kind") != "heap" or not region.get("ownership"):
        return None
    n = int(region.get("alloc_size") or 0)
    if n < 1 or len(raw) != n or raw.find(b"\0") != n - 1:
        return None
    return {"site": "%s call %d (the block it hands F)" % (cal.get("name"), int(cal.get("seq") or 0)),
            "poc": n, "add": 1,
            "terms": [{"kind": "strlen", "region": int(region["id"]), "off": 0, "mul": 1}],
            "cap": n,
            "why": ("a block %s hands F during F, a C string filling its %d-byte allocation: its size "
                    "is its string's length + 1 (the PoC run's allocation; a callee that over-allocates "
                    "has a larger block, so the extent is a lower bound)" % (cal.get("name"), n))}


def annotate_carve(doc, raw_of):
    """Set regions[target].sym_extent in a carve.json document (capture.build_carve_json) where
    string_block applies; `raw_of(region)` gives a region's bytes. Returns the field or None."""
    tr = doc.get("target_region")
    r = next((x for x in doc.get("regions") or [] if x["id"] == tr), None)
    if r is None or r.get("sym_extent"):
        return (r or {}).get("sym_extent")
    try:
        se = string_block(r, raw_of(r))
    except Exception:
        se = None
    if se:
        r["sym_extent"] = se
    return se


# --------------------------------------------------------------------------- #
# the plan: is the extent a function of the domain, its cap, the C
# --------------------------------------------------------------------------- #

def term_bytes(t):
    """{(region, off)} the term reads (a strlen term: its first byte; the rest via the plan)."""
    if t["kind"] == "leaf":
        return {(t["region"], int(t["off"]) + k) for k in range(int(t["width"]))}
    return {(t["region"], int(t["off"]))}


def input_set(inputs):
    return {(r, o + k) for r, o, n in inputs for k in range(int(n))}


def overlaps(sym, inputs):
    """Whether a byte the expression reads is an input byte ([(region, off, n)])."""
    ins = input_set(inputs)
    return any(term_bytes(t) & ins for t in sym.get("terms") or [])


def cap_for(sym, inputs, region_bytes):
    """The expression's largest value over the domain (input bytes all 0xff, the rest as
    carved; a strlen over input bytes up to the first concrete NUL), at least poc, at most
    SYM_CAP (past it the vpcap paths are unexplored)."""
    ins = input_set(inputs)
    n = int(sym.get("add") or 0)
    for t in sym.get("terms") or []:
        raw = region_bytes(t["region"])
        if t["kind"] == "leaf":
            o, w = int(t["off"]), int(t["width"])
            b = bytearray(raw[o:o + w].ljust(w, b"\0"))
            for k in range(w):
                if (t["region"], o + k) in ins:
                    b[k] = 0xff
            v = int.from_bytes(bytes(b), "little", signed=bool(t.get("signed")))
            n += int(t["mul"]) * max(v, 0)
        else:
            o, k = int(t["off"]), 0
            while (t["region"], o + k) in ins or (o + k < len(raw) and raw[o + k]):
                k += 1
                if k > SYM_CAP:
                    break
            n += int(t["mul"]) * k
    return max(int(sym.get("poc") or 0), min(n, SYM_CAP))


def check_size(sym):
    """ExtentTooLarge where the PoC-run size is past the largest backing."""
    if int(sym.get("poc") or 0) > SYM_CAP_MAX:
        raise ExtentTooLarge("the target object is %d bytes in the PoC run, past the largest "
                             "backing of %d bytes for a symbolic extent" % (int(sym["poc"]), SYM_CAP_MAX))


def emit(sym, region_var):
    """C statements (setup, after the input is placed) computing n and declaring it with
    vp_sink_extent; `region_var(rid)` names a region's pointer in the harness."""
    cap, add = int(sym.get("cap") or sym.get("poc") or 0), int(sym.get("add") or 0)
    out = ["    /* the object's extent: %s */" % re.sub(r"\*/", "* /", sym.get("why") or ""),
           "    {", "        size_t vp_n = (size_t)%dULL;" % add]
    for t in sym.get("terms") or []:
        base = "(unsigned char *)%s + %d" % (region_var(t["region"]), int(t["off"]))
        if t["kind"] == "leaf":
            w = int(t["width"])
            ty = {1: "int8_t", 2: "int16_t", 4: "int32_t", 8: "int64_t"}.get(w, "int64_t")
            if not t.get("signed"):
                ty = "u" + ty
            out.append("        { %s vp_t; memcpy(&vp_t, %s, sizeof vp_t); vp_n += (size_t)%dULL * (size_t)vp_t; }"
                       % (ty, base, int(t["mul"])))
        else:
            # no NUL within cap - add: cap - add + 1, so the path past the backing is vpcap
            lim = max(cap - add, 0)
            out.append("        { const unsigned char *vp_s = %s; size_t vp_k = 0; "
                       "while (vp_k < (size_t)%d && vp_s[vp_k]) vp_k++; "
                       "if (vp_k == (size_t)%d && vp_s[vp_k]) vp_k++; vp_n += (size_t)%dULL * vp_k; }"
                       % (base, lim, lim, int(t["mul"])))
    out += ["        vp_sink_extent(vp_n);", "    }"]
    return out
