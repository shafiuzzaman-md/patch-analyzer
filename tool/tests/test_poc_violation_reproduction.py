"""test_poc_violation_reproduction.py -- the PoC's own violation at the reported access satisfies symbolic reproduction.

C4 runs the PoC natively through the harness: the sanitizer reports the report's class at the report's
line, and M fails on it. Exploration may find violating paths that all fail M at an earlier access to the
same object and stop before the PoC's path. The PoC counts for V, but only where exploration
found some violation of M too. Ends with ALL TESTS PASSED."""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import loop                                                                       # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:400]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


COV = {"slice": {"missing": [], "covered": 3, "total": 3}, "impacted": {}}
VAL = {"replayed": 2, "confirmed": 2}
SC = {"slice": {"in": []}, "impacted": {}}
ELSEWHERE = [{"ktest": f"test{i}", "at_reported_access": False} for i in range(3)]


def crit(viol, poc):
    return loop.criteria({"violations": viol, "violations_total": len(viol), "coverage": COV},
                         SC, VAL, {"exploration_completed": False}, poc_at_access=poc)


cr = crit(ELSEWHERE, False)
check("violations elsewhere alone still fail V", not cr["V"] and cr["V_by"] is None, cr)
check("and the round still names the site", loop.signal_of(cr)[0] == loop.SIG_SITE, loop.signal_of(cr))

cr = crit(ELSEWHERE, True)
check("the PoC's confirmed violation at the access meets V", cr["V"], cr)
check("and says so", cr["V_by"] == "poc", cr)
check("so the round is not refused for the site", loop.signal_of(cr)[0] != loop.SIG_SITE, loop.signal_of(cr))
check("the log line names the PoC", "PoC's own path" in loop.criteria_line(cr), loop.criteria_line(cr))

cr = crit([], True)
check("the PoC alone, with no violation explored, does not", not cr["V"], cr)

cr = crit([{"ktest": "t1", "at_reported_access": True}] + ELSEWHERE, True)
check("an explored violation at the access is credited to the exploration", cr["V"] and cr["V_by"] == "exploration", cr)
check("and the log line does not mention the PoC", "PoC's own path" not in loop.criteria_line(cr), loop.criteria_line(cr))

src = open(os.path.join(SRC, "contract_synthesis", "loop.py")).read()
i = src.find('_san = ((c or {}).get("bound_validation")')
seg = src[i:i + 400] if i >= 0 else ""
check("the round reads C4's sanitizer result, line included",
      'get("reproduced")' in seg and 'get("assertion_failed")' in seg and 'get("line_matches")' in seg
      and "poc_at_access=_poc_at" in seg, seg[:300])

print()
if fails:
    print(f"{len(fails)} FAILURE(S): {', '.join(fails)}")
    sys.exit(1)
print("ALL TESTS PASSED")
