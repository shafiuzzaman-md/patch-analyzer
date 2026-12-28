#!/usr/bin/env python3
"""Synthesis runs again at a wider plan's width while the plan keeps widening, up to WIDTH_RERUNS runs
(2 -> 12 -> 28).
Ends with ALL TESTS PASSED."""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import synthesize as SY                                                        # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:400]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


def at(k):
    if k is None:
        os.environ.pop("VP_DOMAIN_REEXEC", None)
    else:
        os.environ["VP_DOMAIN_REEXEC"] = str(k)


try:
    at(None)
    check("the first run may move either way", SY.width_may_move(2, 12) and SY.width_may_move(36, 28))
    at(1)
    check("after one re-run, a wider plan moves again (12 -> 28)", SY.width_may_move(12, 28))
    check("a narrower one does not (36 -> 28)", not SY.width_may_move(36, 28))
    at(SY.WIDTH_RERUNS - 1)
    check("the last allowed re-run still widens", SY.width_may_move(28, 40))
    at(SY.WIDTH_RERUNS)
    check("and then the width stops", not SY.width_may_move(40, 60) and "the most it may" in SY._ran_again(),
          SY._ran_again())
    at(1)
    check("the message counts the re-runs", SY._ran_again() == "synthesis has already run again once")
    at(2)
    check("in times past the first", SY._ran_again() == "synthesis has already run again 2 times")
    at("1")
    os.environ["VP_DOMAIN_REEXEC"] = "yes"
    check("an old marker reads as one re-run", SY._reexecs() == 1)
    src = open(os.path.join(SRC, "contract_synthesis", "synthesize.py")).read()
    check("main re-runs while the width may move and counts it",
          "and width_may_move(a.N, w):" in src and "VP_DOMAIN_REEXEC=str(_reexecs() + 1)" in src)
finally:
    os.environ.pop("VP_DOMAIN_REEXEC", None)
print(f"\n{'ALL TESTS PASSED' if not fails else 'FAILURES: ' + ', '.join(fails)}")
sys.exit(1 if fails else 0)
