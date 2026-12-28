"""test_redzone_violation_placed.py -- a violation M found inside the redzone is placed, and says so when it is not.

klee_feedback.locate places such a violation by replaying its input natively, and returns nothing at all
without a replay binary. The loop passes one whether or not the round has a bound t. A violation the replay
could not place does not meet V, and the round says the replay could not place it, not that there is none
at the reported access. Ends with ALL TESTS PASSED."""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import klee_feedback, loop                                                         # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:400]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


COV = {"slice": {"missing": [], "covered": 3, "total": 3}, "impacted": {}}
VAL = {"replayed": 2, "confirmed": 2}
KF = {"exploration_completed": True}
SC = {"slice": {"in": []}, "impacted": {}}


def crit(violations):
    return loop.criteria({"violations": violations, "violations_total": len(violations), "coverage": COV},
                         SC, VAL, KF)


# a run whose violations the replay could not place
cr = crit([{"ktest": f"test{i}", "at_reported_access": None} for i in range(3)])
check("an unplaced violation does not meet V", not cr["V"], cr)
check("and the round counts it as unplaced", cr["unlocated"] == 3, cr)
sig, det = loop.signal_of(cr)
check("the signal is the site one", sig == loop.SIG_SITE, (sig, det))
check("and the detail says the replay could not place them", "could not place 3" in det, det)

# a run whose violations the replay placed, at another access
cr = crit([{"ktest": "test1", "at_reported_access": False}, {"ktest": "test2", "at_reported_access": False}])
check("a placed violation elsewhere does not meet V either", not cr["V"], cr)
check("but it is not counted as unplaced", cr["unlocated"] == 0, cr)
sig, det = loop.signal_of(cr)
check("and the detail does not claim the replay failed", "could not place" not in det, det)

# a run with the violation where the report puts it
cr = crit([{"ktest": "test1", "at_reported_access": True}, {"ktest": "test2", "at_reported_access": None}])
check("one violation at the reported access meets V", cr["V"], cr)

# the mechanism the loop depends on: no replay, nothing placed
check("locate places nothing without a replay binary",
      klee_feedback.locate([("test1", object())], {"f": {"name": "f"}}, None, HERE) == {})
check("and nothing when the build of one raises",
      klee_feedback.locate([("test1", object())], {"f": {"name": "f"}},
                           lambda: (_ for _ in ()).throw(RuntimeError("no build")), HERE) == {})

src = open(os.path.join(SRC, "contract_synthesis", "loop.py")).read()
i = src.find("fb, text = round_feedback(kleeout")
seg = src[i:i + 300] if i >= 0 else ""
check("the round passes a replay whatever its t",
      "replay=replay_t)" in seg and "if self.t is not None else None" not in seg, seg[:250])

print()
if fails:
    print(f"{len(fails)} FAILURE(S): {', '.join(fails)}")
    sys.exit(1)
print("ALL TESTS PASSED")
