#!/usr/bin/env python3
"""A round whose harness does not build returns the build failure as its signal, with BUILD FAILED as the
agent's feedback. Ends with ALL TESTS PASSED."""
import os, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import loop                                                                    # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:600]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


s = loop.LoopState.__new__(loop.LoopState)
s.census_done, s.facts_source, s.t, s.rounds = True, "facts.py", None, []
s.last_text = s.last_criteria = None
work = tempfile.mkdtemp(prefix="vp_test_after_round_", dir=os.environ.get("TMPDIR"))
try:
    r = s.after_round(0, None, "harness.c", 2, work, None, None, [], "harness.c:12: error: unknown type",
                      "BUILD_FAILED", "the harness does not build", True, lambda: None)
except Exception as e:
    r = e
check("a failed build ends the round without an exception", isinstance(r, tuple), repr(r))
check("the round's signal is the build failure", isinstance(r, tuple) and r[0] == "BUILD_FAILED", r)
check("the agent's feedback says the build failed", (s.last_text or "").startswith("BUILD FAILED"), s.last_text)
check("the round is recorded", len(s.rounds) == 1 and s.rounds[0].get("signal") == "BUILD_FAILED", s.rounds)
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
