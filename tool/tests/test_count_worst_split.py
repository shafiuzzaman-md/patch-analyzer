#!/usr/bin/env python3
"""Under a havoc stub the cells are counted with each input in its worst cell (count.worst_cells). A path where the
candidate violates and the vulnerable version never ran is split by the vulnerable version's own run
(split_by_spec); that path must take part in the worst-cell unions too, else its remaining inputs vanish.
Runs under the counting interpreter. Ends with ALL TESTS PASSED."""
import os, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "patch_impact_analysis")]
os.environ.setdefault("VP_TARGET", "strntol")
import count                                                                   # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:500]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


d = tempfile.mkdtemp(prefix="vp_test_worst_split_", dir=os.environ.get("TMPDIR"))
HEAD = ("(set-logic QF_AUFBV )\n(declare-fun vp_input () (Array (_ BitVec 32) (_ BitVec 8) ) )\n"
        "(declare-fun vp_hv_1_0_0 () (Array (_ BitVec 32) (_ BitVec 8) ) )\n")
open(os.path.join(d, "test000001.smt2"), "w").write(
    HEAD + "(assert (bvult (select vp_input (_ bv0 32) ) (_ bv16 8) ) )\n(check-sat)\n(exit)\n")
open(os.path.join(d, "test000002.smt2"), "w").write(
    HEAD + "(assert (and (bvuge (select vp_input (_ bv0 32) ) (_ bv16 8) ) "
    "(= (select vp_hv_1_0_0 (_ bv0 32) ) (_ bv3 8) ) ) )\n(check-sat)\n(exit)\n")
arrays = {"vp_input": 1, "vp_hv_1_0_0": 1, "vp_rec": 12, "vp_win": 12}
count.PATH_DEPENDENT = set()
count.split_by_spec = lambda smt2, n, split, arrays: {"remaining": n, "introduced": 0, "excluded": 0}
handoff = {"verdict": {"completeness": "EXHAUSTIVE"}, "domain": 256, "spec_split": {"complete": True},
           "paths": [{"ktest": "test000001", "class": "candidate_violates_bound", "v_ran": False},
                     {"ktest": "test000002", "class": "patch_not_reached"}]}
per, fb, unk, _unm, _est = count.impact(d, arrays, handoff)
check("the worst-cell assignment is used (a havoc array decides a path)", count.ASSIGNMENT == "worst_cell", count.ASSIGNMENT)
check("the split path's inputs stay remaining under the worst-cell count", per and per["remaining"] == 16, per)
check("the cells partition the domain", per and sum(per.values()) == 256 and fb is None, (per, fb))
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
