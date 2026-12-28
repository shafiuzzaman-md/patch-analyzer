#!/usr/bin/env python3
"""A symbolic extent on the carve side (contract_synthesis/symextent.py).

The shape: F hands a string to an external callee that allocates a block sized
by it (strlen + 1) and returns it through an out-parameter; F scans the block and writes one
past the last digit. The PoC run's block is "" (1 byte): the target is that 1-byte block, the
index is a loop over its bytes, and nothing in the carve decides it (CARVE_UNPLACED). With
the block's size expression (an exact-fit string: n = strlen + 1), its bytes are the input, the
extent follows them, and the harness declares it when the replayed call hands the block back.

Host part: string_block / build_carve_json; analyse + emit_harness need clang-14 and opt-14
(skipped without them; run in the image). Ends with ALL TESTS PASSED.
"""
import os, shutil, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import materialize, targetspec, capture                                # noqa: E402
from targetspec import Target                                          # noqa: E402

fails = 0


def check(cond, msg):
    global fails
    print(("ok   " if cond else "FAIL ") + msg)
    if not cond:
        fails += 1


try:
    import symextent                                                   # noqa: E402
except ImportError as e:
    symextent = None
    check(False, "the carve side of a symbolic extent exists (symextent): %s" % e)

MODULE = """extern int dynstrcat(char **str, const char *app);

static unsigned my_len(const char *s)
{
    unsigned n = 0;
    while (s[n]) n++;
    return n;
}

char *tmpl(const char *media)
{
    char *s = 0;
    unsigned i, len, last = 0;
    dynstrcat(&s, media);
    len = my_len(s);
    for (i = len; i > 0; i--) {
        if (s[i - 1] >= '0' && s[i - 1] <= '9') { if (!last) last = i - 1; }
        else break;
    }
    s[last + 1] = 0;
    return s;
}
"""
LINES = MODULE.split("\n")
FAULT = 1 + LINES.index("    s[last + 1] = 0;")
CALL = 1 + LINES.index("    dynstrcat(&s, media);")


def carve_doc(callee=True, block="00", alloc=1):
    tgt = {"id": 1, "role": "target", "base_addr": "4096", "size": len(block) // 2, "alloc_size": alloc,
           "alloc_kind": "heap", "ownership": True, "shadow_span": None, "truncated": False,
           "global_name": None, "bytes_inline": block, "bytes_file": None,
           "pointers": [], "unresolved_pointers": [], "functions": []}
    if callee:
        tgt["callee"] = {"name": "dynstrcat", "seq": 0, "arg": 0, "off": 0}
    return {
        "format": "carve/v1", "target": "fixsym", "function": "tmpl", "pointer_bytes": 8,
        "crash": {"kind": "heap-buffer-overflow", "line": FAULT, "access_bytes": 1, "write": True,
                  "side": "right", "object_size": alloc, "past_bytes": 0},
        "regions": [{"id": 0, "role": "arg", "base_addr": "8192", "size": 1, "alloc_size": 1,
                     "alloc_kind": "heap", "ownership": True, "shadow_span": None, "global_name": None, "bytes_inline": "00",
                     "pointers": [], "unresolved_pointers": [], "functions": []}, tgt],
        "args": [{"index": 0, "name": "media", "kind": "ptr", "to_region": 0, "to_off": 0}],
        "target_region": 1,
        "faulting": {"fault_addr": str(4096 + alloc), "in_region": None, "in_region_off": None},
        "calls": {"ids": {"dynstrcat": 0}, "records": {"dynstrcat": [{
            "seq": 0, "line": CALL, "ret": "00000000",
            "writes": [{"arg": 0, "off": 0, "hex": (4096).to_bytes(8, "little").hex()}],
            "blocks": [{"arg": 0, "off": 0, "size": alloc, "hex": block, "addr": 4096}]}]}}}


if symextent is not None:
    # 1. the exact-fit string block a callee hands F
    r = carve_doc()["regions"][1]
    se = symextent.string_block(r, bytes.fromhex(r["bytes_inline"]))
    check(se is not None and se["add"] == 1 and se["poc"] == 1
          and se["terms"] == [{"kind": "strlen", "region": 1, "off": 0, "mul": 1}],
          "a callee's exact-fit string block: n = strlen + 1 (%r)" % (se,))
    r2 = carve_doc(callee=False, block="616200", alloc=3)["regions"][1]
    check(symextent.string_block(r2, bytes.fromhex(r2["bytes_inline"])) is None,
          "a string the caller made before F (no callee) keeps its fixed size")
    r3 = carve_doc(block="6100", alloc=8)["regions"][1]
    check(symextent.string_block(r3, bytes.fromhex(r3["bytes_inline"])) is None,
          "a block larger than its string is not sized by it")
    # 2. build_carve_json writes sym_extent on the target region
    regs = [dict(x, _bytes_hex=x["bytes_inline"]) for x in carve_doc()["regions"]]
    rep = {"kind": "heap-buffer-overflow", "file": "vul.c", "line": FAULT, "fault_addr": 4097,
           "past_bytes": 0, "side": "right", "object_size": 1, "region_lo": 4096, "region_hi": 4097,
           "write": True, "access_bytes": 1}
    doc = capture.build_carve_json("fixsym", "tmpl", "vul.c", "img", "14", rep, regs,
                                   carve_doc()["args"], 1)
    tr = next(x for x in doc["regions"] if x["id"] == doc["target_region"])
    check((tr.get("sym_extent") or {}).get("terms") == se["terms"] if se else False,
          "carve.json: regions[target].sym_extent is the string block's expression")
    # 3. a PoC size past the largest backing is a named signal
    try:
        symextent.check_size({"poc": symextent.SYM_CAP_MAX + 1})
        got = None
    except symextent.ExtentTooLarge as e:
        got = str(e)
    check(got is not None and str(symextent.SYM_CAP_MAX + 1) in got,
          "a target past the largest backing: CARVE_EXTENT_TOO_LARGE with its size (%s)" % got)

if not (shutil.which("clang-14") and shutil.which("opt-14")):
    print("    (skipped: clang-14 and opt-14 are needed for analyse)")
else:
    d = tempfile.mkdtemp(prefix="vp_symext_")
    with open(os.path.join(d, "vul.c"), "w") as fh:
        fh.write(MODULE)
    targetspec.TARGETS["fixsym"] = Target(
        name="fixsym", function="tmpl", ret="char *", params=[("const char *", "a_media")], sink_arg=0,
        directory=d, runtime="object-gated",
        report={"kind": "heap-buffer-overflow", "access": "WRITE of size 1", "file": "vul.c",
                "lines": [FAULT], "frame": [0, "tmpl", "vul.c", FAULT],
                "object": {"kind": "heap", "size": 1, "at": {"bytes": 0, "side": "right"}}})
    # 4. the analysis places the block's bytes, with the extent following them
    try:
        plan, _env = materialize.analyse(d, materialize.Carve(carve_doc(), d), 4)
        got = None
    except RuntimeError as e:
        plan, got = {}, str(e)
    check(got is None, "the carve places the block (CARVE_UNPLACED): %s" % got)
    se = plan.get("sym_extent") or {}
    check(plan.get("decide_region") == 1 and plan.get("decide_off") == 0
          and plan.get("decide_len") == 4 and plan.get("terminate_at") == 4,
          "the input is the block's string: 4 symbolic bytes, a NUL after them (%r)"
          % {k: plan.get(k) for k in ("decide_region", "decide_off", "decide_len", "terminate_at")})
    check(se.get("terms") == [{"kind": "strlen", "region": 1, "off": 0, "mul": 1}] and se.get("cap") == 5,
          "plan.sym_extent: strlen + 1, cap 5 = the longest string of the domain + 1 (%r)" % (se,))
    check((plan.get("extent") or {}).get("object_size") == 5,
          "the engine's object (VP_S) is sized at the cap (%r)" % plan.get("extent"))
    check(plan.get("poc") == [0, 0, 0, 0], "the PoC input is the PoC run's string \"\" (%r)" % plan.get("poc"))
    if plan:
        c = materialize.Carve(carve_doc(), d)
        h = materialize.emit_harness(c, plan, "", {"ret": "char *", "params": [["const char *", "media"]]})
        check("#define VP_RR_ON_TARGET(p) ((void)(p), vp_sym_extent())" in h
              and h.index("#define VP_RR_ON_TARGET(p) ((void)(p), vp_sym_extent())")
              < h.index("#ifndef VP_RR_ON_TARGET"),
              "the harness defines the replay's target hook before the replay")
        check("vp_rr_tgt(vp_rr_reg[1] + 0)" in h,
              "the replayed out-parameter hands back the block through the hook")
        body = h[h.index("static void vp_sym_extent(void)"):]
        body = body[:body.index("vp_sink_extent(vp_n);") + 30] if "vp_sink_extent(vp_n);" in body else ""
        check("(unsigned char *)vp_rr_reg[1] + 0" in body and "vp_k < (size_t)4" in body
              and "vp_n = (size_t)1ULL" in body,
              "the hook declares n = 1 + the block's string length with vp_sink_extent")
        check("((unsigned char *)vp_obj)[4] = 0;" in h, "the NUL after the input is concrete")
    # 5. not a function of the domain: the fixed extent (a pre-entry string, no callee)
    try:
        p2, _e = materialize.analyse(d, materialize.Carve(carve_doc(callee=False), d), 4)
    except RuntimeError as e:
        p2 = {"error": str(e)}
    check(not p2.get("sym_extent"), "a target with no size expression keeps today's behaviour (%s)"
          % (p2.get("error") or "no sym_extent"))

print()
if fails:
    print("%d CHECK(S) FAILED" % fails)
    sys.exit(1)
print("ALL TESTS PASSED")
