#!/usr/bin/env python3
"""The worst-cell assignment under havoc: paths are grouped so no input lies in two groups, the fork tree deciding most pairs;
two paths split on a havoc value share inputs and are counted once, in the worst cell; a havoc-free path is its own
group. Needs z3 and ganak (run under /opt/counting/bin/python). Ends with ALL TESTS PASSED."""
import os, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "patch_impact_analysis"), os.path.join(SRC, "common"),
                os.path.join(SRC, "contract_synthesis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
try:
    import count as CT
except SystemExit as e:
    print(f"counting needs z3: {e}")
    sys.exit(1)

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:400]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


d = tempfile.mkdtemp(prefix="vp_test_worst_groups_", dir=os.environ.get("TMPDIR"))
DECL = ("(set-logic QF_AUFBV )\n(declare-fun vp_input () (Array (_ BitVec 32) (_ BitVec 8) ) )\n"
        "(declare-fun vp_hv_1_0_0 () (Array (_ BitVec 32) (_ BitVec 8) ) )\n")
IN = "(select vp_input (_ bv0 32))"
HV = "(select vp_hv_1_0_0 (_ bv0 32))"


def path(name, *cs):
    p = os.path.join(d, name + ".smt2")
    body = cs[0]
    for c in cs[1:]:
        body = f"(and {body} {c})"
    open(p, "w").write(DECL + f"(assert {body})\n(check-sat)\n(exit)\n")
    return p


A = path("a", f"(bvult {IN} (_ bv10 8))", f"(= {HV} (_ bv0 8))")
B = path("b", f"(bvult {IN} (_ bv10 8))", f"(not (= {HV} (_ bv0 8)))")
C = path("c", f"(not (bvult {IN} (_ bv10 8)))")
arrays = {"vp_input": 1, "vp_hv_1_0_0": 1}
CT.PATH_DEPENDENT = set()
keep = CT.input_arrays(arrays) - CT.havoc_arrays(arrays)
groups, stats = CT.components_fast([A, B, C], arrays, keep)
gs = sorted(sorted(os.path.basename(x) for x in g) for g in groups)
check("the paths split on a havoc value are one group, the havoc-free path its own", gs == [["a.smt2", "b.smt2"], ["c.smt2"]],
      (gs, stats))
check("the fork tree decided the pairs with the havoc-free path, without the full check", stats["by_prefix"] >= 1, stats)
single = {A: 10, B: 10, C: 246}
per, why, est, failed = CT.worst_cells({"divergent": [A], "equivalent": [B], "removed": [C]}, arrays, "ganak",
                                       single=single)
check("each input counted once, in its worst cell: divergent 10, equivalent 0, removed 246",
      per and per["divergent"] == 10 and per["equivalent"] == 0 and per["removed"] == 246, (per, why, failed))
check("the cells sum to the domain (256), never past it", per and sum(per.values()) == 256, per)
check("nothing estimated, nothing left out", not est and not failed, (est, failed))

# the phase's deadline bounds the grouping
import time                                                                    # noqa: E402
try:
    CT.components_fast([A, B, C], arrays, keep, deadline=time.time() - 1)
    stopped = False
except TimeoutError:
    stopped = True
check("past the deadline the grouping stops", stopped)
per, why, est, failed = CT.worst_cells({"divergent": [A], "equivalent": [B], "removed": [C]}, arrays, "ganak",
                                       single=single, deadline=time.time() - 1)
check("and worst_cells says so, as a count that did not return in time",
      per is None and "did not return in time" in (why or ""), (per, why))
per, why, est, failed = CT.worst_cells({"divergent": [A], "equivalent": [B], "removed": [C]}, arrays, "ganak",
                                       single=single, deadline=time.time() + 600)
check("a deadline not yet reached changes nothing", per and per["divergent"] == 10 and per["removed"] == 246
      and not failed, (per, why, failed))
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
