#!/usr/bin/env python3
"""Counting under havoc stubs (vp_hv_*): one input on paths of several cells is counted once, in
its worst cell (remaining, introduced, divergent, removed, equivalent), so the cells partition the
inputs and COUNT_MISMATCH is not raised; V is then an upper bound and the equivalent share a
lower bound, and the report says so.

Synthetic run: a 1-byte input x and a havoc value h. Path A (remaining) x < 10 and h == 0; path B
(equivalent) x < 20 and h != 0; path C (equivalent) x >= 20. Per path, x < 10 sits in both A and B
(10 + 20 + 236 = 266 > 256); in its worst cell the cells are remaining 10, equivalent 246.

Needs the counting interpreter (z3, ganak): the image's /opt/counting/bin/python.
"""
import io, os, sys, tempfile
from contextlib import redirect_stdout

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common"))
import vp_layout as L                                                      # noqa: E402
sys.path.insert(0, L.PATCH_IMPACT_ANALYSIS)
try:
    import count                                                           # noqa: E402
except SystemExit as e:
    print(f"SKIPPED: {e}")
    sys.exit(0)

FAILS = []


def check(name, got, want):
    ok = got == want
    if not ok:
        FAILS.append(f"{name}: got {got!r}, wanted {want!r}")
    print(("  ok:   " if ok else "  FAIL: ") + name)


HEAD = ("(set-logic QF_AUFBV )\n(declare-fun vp_input () (Array (_ BitVec 32) (_ BitVec 8) ) )\n"
        "(declare-fun vp_hv_f () (Array (_ BitVec 32) (_ BitVec 8) ) )\n")
X = "(select vp_input (_ bv0 32) )"
H = "(select vp_hv_f (_ bv0 32) )"
PATHS = {"test000001": (f"(assert (bvult {X} (_ bv10 8) ) )\n(assert (= {H} (_ bv0 8) ) )\n",
                        "candidate_violates_bound"),
         "test000002": (f"(assert (bvult {X} (_ bv20 8) ) )\n(assert (not (= {H} (_ bv0 8) ) ) )\n",
                        "effects_agree"),
         "test000003": (f"(assert (bvuge {X} (_ bv20 8) ) )\n", "effects_agree")}


def main():
    tmp = tempfile.mkdtemp(prefix="vp_test_havoc_")
    out = os.path.join(tmp, "kleeout")
    os.makedirs(out)
    for k, (body, _) in PATHS.items():
        with open(os.path.join(out, k + ".smt2"), "w") as fh:
            fh.write(HEAD + body + "(check-sat)\n(exit)\n")
    handoff = {"verdict": {"verdict": "Incomplete fix", "completeness": "EXHAUSTIVE"},
               "paths": [{"ktest": k, "class": c, "regression": False, "v_ran": True} for k, (_, c) in PATHS.items()],
               "domain": 256, "space": 256}
    arrays = {"vp_input": 1, "vp_hv_f": 1, "vp_rec": 16, "vp_win": 16}
    check("the havoc array is told apart", count.havoc_arrays(arrays), {"vp_hv_f"})
    buf = io.StringIO()
    with redirect_stdout(buf):
        per, fb, unknown, unmeasured, estimated = count.impact(out, arrays, handoff)
    check("no COUNT_MISMATCH: the cells partition the domain", fb, None)
    check("remaining: the inputs some stub result makes violate", per["remaining"], 10)
    check("equivalent: the rest", per["equivalent"], 246)
    check("the assignment is recorded", count.ASSIGNMENT, "worst_cell")
    buf = io.StringIO()
    with redirect_stdout(buf):
        count.report(per, 256, unknown, "ganak", 256, unmeasured, estimated)
    text = buf.getvalue()
    check("the report says V is an upper bound", "V is an upper bound" in text, True)
    check("and marks the cells line", "assignment=worst_cell" in text, True)
    # without a havoc array nothing changes: each path in its own cell
    arrays2 = {"vp_input": 1, "vp_rec": 16, "vp_win": 16}
    PATHS2 = {"test000004": (f"(assert (bvult {X} (_ bv10 8) ) )\n", "candidate_violates_bound"),
              "test000005": (f"(assert (bvuge {X} (_ bv10 8) ) )\n", "effects_agree")}
    for k, (body, _) in PATHS2.items():
        with open(os.path.join(out, k + ".smt2"), "w") as fh:
            fh.write(HEAD.replace("(declare-fun vp_hv_f () (Array (_ BitVec 32) (_ BitVec 8) ) )\n", "")
                     + body + "(check-sat)\n(exit)\n")
    handoff2 = dict(handoff, paths=[{"ktest": k, "class": c, "regression": False, "v_ran": True}
                                    for k, (_, c) in PATHS2.items()])
    with redirect_stdout(io.StringIO()):
        per2, fb2, *_ = count.impact(out, arrays2, handoff2)
    check("no havoc array: each path counts in its own cell, as before",
          (fb2, per2["remaining"], per2["equivalent"], count.ASSIGNMENT), (None, 10, 246, None))
    print()
    if FAILS:
        print(f"{len(FAILS)} FAILED:\n  " + "\n  ".join(FAILS))
        return 1
    print("ALL TESTS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
