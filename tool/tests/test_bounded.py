"""The bounded environment model without KLEE: the declarations, the map from t to sizes,
the plan of t values, the recommendation, the static constant rule, the per-t paths and build
defines, and the fit of the cells at the real size.
"""
import os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common"))
import vp_layout as L                                                      # noqa: E402
sys.path.insert(0, L.PATCH_IMPACT_ANALYSIS)
import bounded, bounds, fit                                                 # noqa: E402
from fractions import Fraction                                             # noqa: E402

FAILS = []


def check(name, got, want):
    ok = got == want
    if not ok:
        FAILS.append(f"{name}: got {got!r}, wanted {want!r}")
    print(("  ok:   " if ok else "  FAIL: ") + name)


def raises(fn, exc):
    try:
        fn()
    except exc as e:
        return str(e)
    return None


HARNESS = """#include "vp_harness.h"
#define VP_BOUND_REAL 64            /* the real t */
/* vp_bound_t: 16 */
static unsigned char *buf;
void vp_harness_setup(void) {
    unsigned char *o = vp_sink_object();
    size_t n = vp_bounded("target", 16384, 256);   // the object
    unsigned len = (unsigned)vp_bounded("len", 16384, 256);
    (void)o; (void)n; (void)len;
}
"""


class Tgt:
    """A target as engine.sink_defines and bounded read it."""
    name, function, vulnerable = "toy", "f", "vul.c"
    report, environment, object_extent = {}, {}, {}

    def __init__(self, size):
        self.size = size

    def sink_bytes(self, N):
        return self.size


def main():
    print("[declarations]")
    p = bounded.parse(HARNESS)
    check("t_real, sizes and the explore value are read", (p["t_real"], sorted(p["sizes"]), p["explore_t"]),
          (64, ["len", "target"], 16))
    check("the line of a declaration", p["sizes"]["target"]["line"], 7)
    check("a harness without vp_bounded bounds nothing", bounded.parse('#include "vp_harness.h"\n'), None)
    check("a vp_bounded inside a comment is not a declaration",
          bounded.parse("/* vp_bounded(\"x\", 4, 1) */\nint x;\n"), None)
    check("a non-literal argument is refused",
          bool(raises(lambda: bounded.parse("#define VP_BOUND_REAL 4\nint n = vp_bounded(\"x\", n0, 1);"),
                      bounded.Declaration)), True)
    check("one name declared twice with two maps is refused",
          bool(raises(lambda: bounded.parse("#define VP_BOUND_REAL 4\nint a = vp_bounded(\"x\", 8, 1);\n"
                                            "int b = vp_bounded(\"x\", 8, 2);"), bounded.Declaration)), True)
    check("VP_BOUND_REAL is required",
          "VP_BOUND_REAL" in (raises(lambda: bounded.parse("int a = vp_bounded(\"x\", 8, 1);"),
                                     bounded.Declaration) or ""), True)
    check("per_t 0 is refused",
          bool(raises(lambda: bounded.parse("#define VP_BOUND_REAL 4\nint a = vp_bounded(\"x\", 8, 0);"),
                      bounded.Declaration)), True)

    print("\n[the map and the plan]")
    check("value(t) = real - per_t * (t_real - t)", bounded.value(p, "target", 16), 4096)
    check("value at t_real is the real value", bounded.value(p, "len", 64), 16384)
    q = dict(p, explore_t=None)
    pl = bounded.plan(q)
    check("the plan from the target's 4096 bytes: check 16, spacing 4, fit 4 8 12",
          (pl["check"], pl["delta"], pl["fit"]), (16, 4, [4, 8, 12]))
    check("every planned t is congruent to t_real modulo the spacing",
          all((t - 64) % pl["delta"] == 0 for t in pl["fit"] + [pl["check"]]), True)
    pl2 = bounded.plan(p)
    check("vp_bound_t is the check value", pl2["check"], 16)
    pl3 = bounded.plan(q, t_lo=10)
    check("a raised lowest t narrows the spacing and keeps the residue", (pl3["fit"], pl3["check"]), ([10, 12, 14], 16))
    check("too few values of t above the lowest admissible one: infeasible",
          bool(raises(lambda: bounded.plan(q, t_lo=14), bounded.Infeasible)), True)
    check("the lowest t keeps every size at least one byte",
          bounded.lowest_t({"t_real": 16, "sizes": {"target": {"real": 16384, "per_t": 1024}}}), 1)
    check("and the input as the object's prefix (N=2048) raises it",
          bounded.lowest_t({"t_real": 16, "sizes": {"target": {"real": 16384, "per_t": 1024}}}, n_min=2048), 2)
    w44 = {"t_real": 16, "sizes": {"target": {"real": 16384, "per_t": 1024}, "wpl": {"real": 16, "per_t": 1}},
           "explore_t": None}
    p44 = bounded.plan(w44)
    check("44008 with t = wpl: fit 1 2 3, check 4 (4096 bytes)", (p44["fit"], p44["check"]), ([1, 2, 3], 4))

    print("\n[the recommendation on the census of the five scan drafts]")
    facts = {"carve": {"target_region": 3, "regions": [{"id": 3, "alloc_kind": "heap"},
                                                       {"id": 0, "alloc_kind": "global"}]}}
    # sink bytes, accesses on the PoC run, input-dependent ones (census), and the scan's outcome
    scan = {"arvo38764": (131088, 471590, 10, True), "arvo44008": (16400, 10798, 177, True),
            "arvo56213": (32783, 743, 743, True), "arvo62822": (49200, 3, 3, False),
            "arvo20800": (4359, 100, 0, False)}
    for task, (size, acc, sym, want) in scan.items():
        got, why = bounded.recommend({"region": 3, "size": size, "accesses_on_poc": acc,
                                      "symbolic_offset_accesses_on_poc": sym, "writes_on_poc": 0}, facts)
        check(f"{task}: {size} B, {acc} accesses, {sym} input-dependent -> {'bound' if want else 'real size'}",
              got, want)
    for task, (size, acc, sym, want) in scan.items():
        got, _ = bounded.recommend({"region": 3, "size": size, "accesses_on_poc": None,
                                    "symbolic_offset_accesses_on_poc": sym, "writes_on_poc": 0}, facts)
        check(f"{task} on the input-dependent count alone ({size} x {sym} against 5e5)", got, want)
    got, why = bounded.recommend({"region": 0, "size": 65536, "accesses_on_poc": 9999,
                                  "symbolic_offset_accesses_on_poc": 9999, "writes_on_poc": 0}, facts)
    check("a global's size is not computed at runtime: not bounded", (got, "not computed at runtime" in why),
          (False, True))
    got, why = bounded.recommend({"region": 3, "size": 16400, "symbolic_offset_accesses_on_poc": 177,
                                  "accesses_on_poc": 10798, "writes_on_poc": 0, "target": True}, {})
    check("the census fields: the target flag, both counts in the reason",
          (got, "input-dependent offset" in why), (True, True))
    got, why = bounded.recommend({"region": 1, "size": 8192, "alloc_kind": "heap", "accesses_on_poc": 100,
                                  "symbolic_offset_accesses_on_poc": 0, "writes_on_poc": 70}, {})
    check("input-dependent writes count (8192 x 70 > 5e5)", got, True)

    print("\n[the constant rule on literals (B1s) and the static check]")
    ll = """define i32 @f(i32 %0) !dbg !5 {
  %c = icmp sgt i32 %0, 3000, !dbg !10
  %d = icmp ult i64 %x, 16384, !dbg !11
  %e = icmp eq i32 %0, -1, !dbg !10
  switch i32 %0, label %out [
    i32 7, label %a
    i32 4096, label %b
  ], !dbg !11
}
!10 = !DILocation(line: 12, column: 3, scope: !5)
!11 = !DILocation(line: 13, column: 3, scope: !5)
"""
    sites = bounds.literal_sites(ll)
    check("the literals compared, with their lines",
          sorted((s["line"], s["value"]) for s in sites),
          [(12, 3000), (12, 4294967295), (13, 7), (13, 4096), (13, 16384)])
    check("only the lines asked for", sorted(s["value"] for s in bounds.literal_sites(ll, lines={12})),
          [3000, 4294967295])
    lits = [{"module": "vul", "line": 12, "value": 3000, "where": "slice"}]
    chk = bounds.static_check(HARNESS.replace("/* vp_bound_t: 16 */", ""), literals=lits)
    check("a slice literal inside the swept range raises the lowest t above it",
          (chk["ok"], chk["plan"]["fit"][0] * 256 > 3000), (True, True))
    hard = [{"module": "hard", "line": 40, "value": 16384, "where": "impacted"}]
    chk = bounds.static_check(HARNESS, literals=hard)
    check("a candidate literal at the real size (a fix that hard-codes it): that candidate is not fitted",
          (chk["ok"], any("16384" in x for x in chk["unfittable"].get("hard", []))), (True, True))
    chk = bounds.static_check(HARNESS, literals=[dict(hard[0], module="vul", where="slice")])
    check("the same literal on the slice: a BOUND item, no plan stays above it",
          (chk["ok"], any("16384" in x and x.startswith("BOUND: B1") for x in chk["items"])), (False, True))
    chk = bounds.static_check(HARNESS.replace('vp_bounded("len", 16384, 256)', 'vp_bounded("len", nlen, 256)'))
    check("a malformed declaration is a BOUND: B0 item", (chk["ok"], chk["items"][0].startswith("BOUND: B0")),
          (False, True))
    check("a harness that bounds nothing passes with no plan",
          (bounds.static_check("int x;")["ok"], bounds.static_check("int x;")["plan"]), (True, None))
    vtext = "a\nb\nc\nd\n"
    check("a candidate's changed lines and the impacted ones it carries over",
          sorted(bounds.changed_lines(vtext, "a\nb\nX\nY\nd\n", {2})), [2, 3, 4])
    check("#line maps physical lines to logical ones",
          bounds.logical('/* x */\n#line 100 "f.c"\nint a;\nint b;\n')[4], 101)

    print("\n[B4 warnings]")
    pq = {"t_real": 64, "sizes": {"target": {"real": 16384, "per_t": 256}, "len": {"real": 16384, "per_t": 256}}}
    carve_d = {"target_region": 3, "regions": [{"id": 0, "pointers": [{"off": 8, "to_region": 3, "to_off": 8192},
                                                                       {"off": 16, "to_region": 3, "to_off": 0}]}]}
    pw = bounds.pointer_warnings(carve_d, pq, {"fit": [4, 8, 12], "check": 16})
    check("a carved pointer into the target past its bounded size is warned, one inside it is not",
          (len(pw), "offset 8192" in pw[0]), (1, True))
    real_b = {"regs": {0: (0, (16384).to_bytes(4, "little") + (16).to_bytes(4, "little") + (16384).to_bytes(8, "little"))}}
    t_b = {"regs": {0: (0, (16384).to_bytes(4, "little") + (16).to_bytes(4, "little") + (4096).to_bytes(8, "little"))}}
    sw = bounds.stale_warnings(real_b, t_b, pq)
    check("a carved copy of the real size that keeps it at t is warned; one that follows t is not",
          [w.split(" holds")[0] for w in sw], ["B4: region 0 offset 0"])

    print("\n[C3 keeps the bound the engine's]")
    import harness_check as hc
    draft = '#include "vp_harness.h"\nint vp_harness_call(void) { return f(); }\n'
    agent = draft + '#define VP_BOUND_T 4\nsize_t vp_bounded_at(const char *n, size_t r, size_t p, size_t v) { return r; }\n'
    got = hc.locked_check(draft, agent, "f")
    check("an agent's #define VP_BOUND_T and own vp_bounded_at are C3 failures",
          (any("VP_BOUND_T" in x for x in got), any("vp_bounded_at" in x for x in got)), (True, True))
    check("a harness that only declares bounded sizes passes C3",
          hc.locked_check(draft, draft + '#define VP_BOUND_REAL 64\nstatic size_t n;\n'
                          'void g(void) { n = vp_bounded("len", 16384, 256); }\n', "f"), [])

    print("\n[per-t paths and build defines]")
    import engine
    t = Tgt(16384)
    hpath = os.path.join(L.WORK, "test_bounded_harness.c")
    with open(hpath, "w") as fh:
        fh.write(HARNESS)
    os.environ.pop("VP_BOUND_T", None)
    base = engine.sink_defines(t, 2, hpath)
    check("no t in force: the defines are today's", base,
          ["VP_SINK_OBJECT=1", f"VP_RZ={engine.RZ}", "VP_S=16384", "VP_IN_OWN=0"])
    check("no t in force: the work tree and the contract keep their names",
          (L.work_tree("toy", "patched", 2).endswith("work_toy_patched_N2"), L.bound_suffix()), (True, ""))
    with bounded.at(8):
        d8 = engine.sink_defines(t, 2, hpath)
        check("at t=8 the target is 2048 bytes and VP_BOUND_T is defined",
              ("VP_S=2048" in d8, "VP_BOUND_T=8" in d8), (True, True))
        check("at t=8 every tree is the t's own", L.work_tree("toy", "patched", 2).endswith("_N2_t8"), True)
        with bounded.at(None):
            check("at(None) inside a bound builds at the real size (C4)", engine.sink_defines(t, 2, hpath), base)
        check("and the bound is back after it", engine.sink_defines(t, 2, hpath), d8)
    check("the bound is gone after the block", os.environ.get("VP_BOUND_T"), None)
    other = os.path.join(L.WORK, "test_bounded_plain.c")
    with open(other, "w") as fh:
        fh.write('#include "vp_harness.h"\nvoid vp_harness_setup(void) {}\n')
    with bounded.at(8):
        check("a t in force changes nothing for a harness that bounds nothing",
              engine.sink_defines(t, 2, other), base)
    for f_ in (hpath, other):
        os.unlink(f_)

    print("\n[the fit]")
    rem = {t_: {"remaining": 65536 - 256 * t_, "removed": 1, "introduced": 0, "divergent": 0,
                "equivalent": 256 * t_ - 1, "trivially_equivalent": 0, "domain": 65536} for t_ in (4, 8, 12, 16)}
    r = fit.fit(rem, 64, 16)
    check("a linear cell at the real size", (r["remaining"]["count"], r["remaining"]["degree"]), (49152, 1))
    check("the off-by-one cell stays 1 at the real size", (r["removed"]["count"], r["removed"]["degree"]), (1, 0))
    check("a single ratio gets the off-by-one cell wrong (4, not 1)", fit.ratio(1, 4096, 16384), Fraction(4))
    check("and the linear cell too (245760, more than the domain)", fit.ratio(rem[16]["remaining"], 4096, 16384),
          Fraction(245760))
    check("the fitted cells sum to the fitted domain", fit.fitted(r), True)
    quad = {t_: {"divergent": t_ * t_} for t_ in (2, 4, 6, 8)}
    check("a quadratic cell is recovered exactly", fit.fit(quad, 25, 8)["divergent"]["count"], 625)
    cub = {t_: {"x": t_ ** 3} for t_ in (1, 2, 3, 4)}
    rc = fit.fit(cub, 10, 4)["x"]
    check("a cubic cell fails the 3-point check", (rc["check_ok"], rc["count"]), (False, None))
    cub5 = {t_: {"x": t_ ** 3} for t_ in (1, 2, 3, 4, 5)}
    check("and passes with one more point (the extension)", fit.fit(cub5, 10, 5)["x"]["count"], 1000)
    half = {1: {"x": 0}, 3: {"x": 1}, 5: {"x": 2}, 7: {"x": 3}}
    check("a fit that is not a count at the real size is refused",
          (fit.fit(half, 2, 7)["x"]["count"], "not a count" in fit.fit(half, 2, 7)["x"]["why"]), (None, True))
    neg = {t_: {"x": 100 - t_} for t_ in (1, 2, 3, 4)}
    check("a negative count at the real size is refused", fit.fit(neg, 200, 4)["x"]["count"], None)
    cap = {t_: {"remaining": 1 if 256 * t_ <= 3000 else 0} for t_ in (4, 8, 12, 16)}
    check("a cap crossed between the fit points fails the check", fit.fit(cap, 64, 16)["remaining"]["check_ok"],
          False)
    line = fit.cells_at_t_line(8, {"removed": 1, "equivalent": 5, "trivially_equivalent": 2}, 8)
    parsed = fit.parse_cells_at_t("noise\n  t=8 | " + line + " counting=exact uncounted=0\n")
    check("count.py's per-t line is read back, equivalent made disjoint from trivially_equivalent",
          fit.counts_of(parsed)[8]["equivalent"], 3)
    check("an estimate at some t is not exact", fit.inexact({4: {"counting": "split"}}) != {}, True)

    print()
    if FAILS:
        print(f"{len(FAILS)} FAILED:\n  " + "\n  ".join(FAILS))
        return 1
    print("ALL TESTS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
