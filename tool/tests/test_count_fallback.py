"""A functionality-space path whose exact count times out is counted approximately; a
vulnerability-space path never is, and stays uncounted."""
import os, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "patch_impact_analysis"))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common"))
try:
    import count
except SystemExit as e:                     # needs the counting interpreter
    print(f"SKIPPED: {e}")
    sys.exit(0)

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


def fake_count(smt2, arrays, counter="ganak", cnf=None):
    """ganak times out on every path whose name says slow; approxmc answers 100."""
    if counter == "ganak":
        return (None, "did not return in time") if "slow" in smt2 else (10, "ganak")
    return 100, "approxmc"


tmp = tempfile.mkdtemp(prefix="vp_test_count_fallback_")
paths = [("fast_removed", "crash_removed"), ("slow_equiv", "effects_agree"),
         ("slow_remaining", "candidate_violates_bound")]
for name, _ in paths:
    open(os.path.join(tmp, name + ".smt2"), "w").close()
handoff = {"verdict": {"completeness": "EXHAUSTIVE"}, "domain": 110,
           "paths": [{"ktest": n, "class": c} for n, c in paths]}
count.count_path = fake_count

print("[with the fallback on]")
count.FALLBACK = True
# The fallback's own criteria (a trusted binary, calibration) are tested in test_approx_criteria.py
count.approx_ready = lambda: (True, "test")
count.APPROX_CALIBRATE = 0
per, fb, unknown, _, estimated = count.impact(tmp, {}, handoff)
check("the timed-out equivalent path is counted approximately", per["equivalent"] == 100, str(per))
check("and marked as an estimate", estimated == {"equivalent"}, str(estimated))
check("the timed-out remaining path is not approximated", per["remaining"] == 0 and unknown == 1,
      f"{per} unknown={unknown}")
check("the exact path keeps its exact count", per["removed"] == 10, str(per))

print("[with the fallback off]")
count.FALLBACK = False
per, fb, unknown, _, estimated = count.impact(tmp, {}, handoff)
check("both timed-out paths stay uncounted", unknown == 2 and not estimated, f"{unknown} {estimated}")

for name, _ in paths:
    os.unlink(os.path.join(tmp, name + ".smt2"))
os.rmdir(tmp)
print("ALL TESTS PASSED" if not fails else f"FAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
