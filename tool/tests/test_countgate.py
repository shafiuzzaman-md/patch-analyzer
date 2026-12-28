#!/usr/bin/env python3
"""test_countgate.py -- the count runs only where differential analysis reached a verdict.

The same run directory is offered to the counter twice, once with its verdict and once
as feedback built from the same paths. The second must produce no numbers.
"""
from __future__ import annotations
import glob, json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")     # the target these checks are written against
os.environ.setdefault("VP_HARNESS", "reference")   # never spend agent rounds in a test
sys.path.insert(0, HERE); sys.path.insert(0, os.path.dirname(HERE))
import count, ktest                                        # noqa: E402
import signals as SIG                                      # noqa: E402

fails = []


def check(ok, msg):
    print(("  ok:   " if ok else "  FAIL: ") + msg)
    if not ok:
        fails.append(msg)


work = os.path.join(L.WORK, "work_strntol_patched_N2_zs")
hpath = os.path.join(work, "handoff.json")
outdir = os.path.join(work, "kleeout")
if not os.path.exists(hpath):
    sys.exit(f"no differential analysis handoff at {hpath}; run.py has not been run for this target")

handoff = json.load(open(hpath))
arrays = count.declared_arrays(outdir)

per, fb, unknown, _, _ = count.impact(outdir, arrays, handoff)
check(per is not None and sum(per.values()) == handoff["domain"],
      f"a verdict that stands is counted, and the cells sum to the domain "
      f"({sum(per.values()) if per else 0})")

# the same paths, the same constraints, the same everything except that differential analysis
# reached feedback rather than a verdict
nov = json.loads(json.dumps(handoff))
nov.pop("verdict")
nov["feedback"] = {"signal": "HARNESS_UNSOUND",
                   "detail": "a store landed outside the registered pre-state",
                   "agent_visible": True, "recheckable": True}
per2, fb2, _, _, _ = count.impact(outdir, arrays, nov)
check(per2 is None, "a run that reached no verdict produces no counts at all")
check(fb2 is not None and fb2.signal == "HARNESS_UNSOUND",
      "and it carries the differential run's own signal through, rather than inventing one")

# A path the counter cannot account for: the rest are counted as lower bounds, and the signal says the table is partial.
short = json.loads(json.dumps(handoff))
short["paths"].append({"ktest": "test999999", "class": "effects_agree",
                       "regression": False})
per3, fb3, unk3, _, _ = count.impact(outdir, arrays, short)
check(per3 is not None and fb3 is not None and fb3.signal == "COUNT_INCOMPLETE" and unk3 == 1
      and sum(per3.values()) == short["domain"],
      f"a path that cannot be counted yields COUNT_INCOMPLETE beside the cells it did count, "
      f"never a total presented as complete ({unk3} uncounted)")
check(not SIG.agent_visible("COUNT_INCOMPLETE")
      and not SIG.agent_visible("COUNT_MISMATCH"),
      "the counting signals are engine facts and never reach the agent")

# the regression bit splits the vulnerability family into staying broken and newly broken
check(count.cell_of("candidate_violates_bound", False) == "remaining"
      and count.cell_of("candidate_violates_bound", True) == "introduced",
      "a bound violation is filed as remaining or introduced by the regression bit")
# Where the engine killed the state in the candidate's frame, the vulnerable version never
# ran. The input is filed as no change by the patch, and the verdict flags VULNERABLE_NOT_RUN.
check(count.cell_of("candidate_violates_bound", False, False) == "remaining",
      "a violation the vulnerable version never ran against is filed as remaining, "
      "never as a crash the patch introduced")
check(count.cell_of("unexplained_difference", False) is None,
      "the class that forces feedback instead of a verdict has no cell to count into")
# Covered and equal, covered and unequal, and not covered each get their own cell.
check(count.cell_of("effects_agree", False) == "equivalent"
      and count.cell_of("patch_not_reached", False) == count.TRIVIAL,
      "equivalence witnessed on a covered path is counted apart from trivial "
      "equivalence on a path the change never reached, even though the two are "
      "reported as one cell")

# Every path class has a cell or produces feedback instead of a verdict, so none is dropped from the count.
import classify as C                                        # noqa: E402
cells_of = {}
orphans = []
for k in C.ALL_CLASSES:
    name = C.CLASS_NAME[k]
    got = {count.cell_of(name, r) for r in (False, True)} - {None}
    if got:
        cells_of[name] = got
    else:
        orphans.append(name)

# the trivial cell is counted apart and reported inside `equivalent`
declared = {n for n, _ in count.VULN_CELLS + count.FUNC_CELLS} | {count.TRIVIAL}
reachable = {c for got in cells_of.values() for c in got}
check(reachable == declared,
      f"every declared cell is reachable from some path class ({len(declared)} cells)")
check(orphans == ["unexplained_difference"],
      f"exactly one class has no cell, and it is the one that forces feedback "
      f"({orphans})")
check(cells_of.get("candidate_violates_bound") == {"remaining", "introduced"},
      "the one class that splits is the bound violation, and it splits in two")
check(sum(len(v) for v in cells_of.values()) == len(declared),
      "no cell is fed by two classes, so the six do not double count")

print("\n[a domain the native replay cannot enumerate is measured by the counter]")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import contract as contract_mod                             # noqa: E402
import io, contextlib                                       # noqa: E402

SINK = {"other_symbolic": 0}
small = contract_mod._admission_sink(2, {"checked": True, "full": True, "excluded": 256,
                                         "excluded_listed": 256, "excluded_file": "x", "assumes": 4}, SINK)
check(small["by"] == "enumeration" and small["inputs"] == 65536 - 256 and small["counted"],
      "a domain small enough to run through the harness in full is still enumerated")
big = contract_mod._admission_sink(13, {"checked": True, "full": False, "assumes": 7,
                                        "witness_replayed": 5, "sampled": 4096}, SINK)
check(big["by"] == "counting" and big["inputs"] is None and big["counted"],
      f"one too large is deferred to the counter, not refused ({big['by']}, counted={big['counted']})")
check("the counter measures" in big["scope"], f"and says so: {big['scope'][:90]}")
none = contract_mod._admission_sink(13, {"checked": False}, SINK)
check(not none.get("counted"), "a bound that was never validated admits nothing, as before")
quiet = contract_mod._admission_sink(13, {"checked": True, "full": False, "assumes": 0,
                                          "witness_replayed": 5, "sampled": 4096}, SINK)
check(quiet["by"] == "enumeration" and quiet["inputs"] == quiet["space"],
      "a harness that evaluates no assume admits the whole space, whatever its size")
# the deferred domain reaches the counter, which names it from the cells it counted
per = {n: 0 for n, _ in count.VULN_CELLS + count.FUNC_CELLS}
per["remaining"] = 300
buf = io.StringIO()
with contextlib.redirect_stdout(buf):
    ok = count.report(per, None, 0, "ganak", space=1 << 104)
out = buf.getvalue()
check(ok and "the domain is the 300 inputs the harness admits" in out and "counted here" in out,
      "the counter reports the domain it measured, and the cells are its own sum")
check("domain=300" in out, "and the machine-readable line carries that number")
buf = io.StringIO()
with contextlib.redirect_stdout(buf):
    ok2 = count.report(per, 301, 0, "ganak", space=65536)
check(not ok2, "an enumerated domain the cells do not sum to is still a mismatch")

print(f"\n{'ALL TESTS PASSED' if not fails else 'FAILURES: ' + '; '.join(fails)}")
sys.exit(1 if fails else 0)
