"""The count as a whole is bounded (VP_COUNT_TOTAL): paths left when it is spent stay uncounted
at the time limit, so the verdict stands and the count is a budget shortfall."""
import os, re, sys, tempfile, time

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


def slow_count(smt2, arrays, counter="ganak", cnf=None):
    """Every path takes 0.6s and counts 10."""
    time.sleep(0.6)
    return 10, "ganak"


tmp = tempfile.mkdtemp(prefix="vp_test_count_phase_")
names = [f"p{i}" for i in range(5)]
for n in names:
    open(os.path.join(tmp, n + ".smt2"), "w").close()
handoff = {"verdict": {"completeness": "EXHAUSTIVE"}, "domain": 50,
           "paths": [{"ktest": n, "class": "effects_agree"} for n in names]}
count.count_path = slow_count

os.environ["VP_COUNT_TOTAL"] = "1"
per, fb, unknown, _, _ = count.impact(tmp, {}, handoff)
check("paths past the phase's budget stay uncounted", 0 < unknown < 5 and per["equivalent"] == 10 * (5 - unknown),
      f"{per} unknown={unknown}")
check("and are a time-limit shortfall (COUNT_BUDGET_EXHAUSTED, the verdict stands)",
      fb is not None and fb.signal == "COUNT_INCOMPLETE"
      and not re.search(r", 0 at the counter's time limit", fb.detail), fb and fb.detail)

del os.environ["VP_COUNT_TOTAL"]
os.environ["VP_COUNT_TIME"] = "600"
check("by default the phase has four paths' time", count.phase_budget() == 2400, count.phase_budget())
per, fb, unknown, _, _ = count.impact(tmp, {}, handoff)
check("within the budget every path is counted", unknown == 0 and fb is None, f"{unknown} {fb}")

for n in names:
    os.unlink(os.path.join(tmp, n + ".smt2"))
os.rmdir(tmp)
print("ALL TESTS PASSED" if not fails else f"FAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
