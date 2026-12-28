#!/usr/bin/env python3
"""A count that falls short names the phase that fell short.

Uncounted paths that hit the counter's time limit are COUNT_BUDGET_EXHAUSTED. A shortfall
with every path counted is the exploration stopping before it covered the domain.
"""
import os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))


def label(unknown, detail):
    """The rule count.py applies, read back out of it so the test moves when it does."""
    src = open(os.path.join(HERE, "..", "patch_impact_analysis", "count.py")).read()
    m = re.search(r"budget = unknown > 0 and not re\.search\(\s*(r\"[^\"]*\"), fb\.detail\)", src)
    assert m, "count.py no longer decides the label the way this test reads it"
    return "COUNT_BUDGET_EXHAUSTED" if (
        unknown > 0 and not re.search(eval(m.group(1)), detail)) else "COUNT_INCOMPLETE"


CASES = [
    ("the counter ran out of time", 3,
     "3 of 90 path(s) could not be counted, 2 at the counter's time limit: ...",
     "COUNT_BUDGET_EXHAUSTED"),
    ("the counter failed for another reason", 3,
     "3 of 90 path(s) could not be counted, 0 at the counter's time limit: ...",
     "COUNT_INCOMPLETE"),
    ("the exploration stopped short", 0,
     "the exploration stopped before its domain was covered, so the cells account for "
     "12 of 64 input(s) and every one of them is a lower bound",
     "COUNT_INCOMPLETE"),
]


def main():
    fails = []
    for name, unknown, detail, want in CASES:
        got = label(unknown, detail)
        ok = got == want
        print("  %-5s %s -> %s" % ("ok:" if ok else "FAIL:", name, got))
        if not ok:
            fails.append("%s: got %s, wanted %s" % (name, got, want))
    print()
    if fails:
        for f in fails:
            print("FAILED: %s" % f)
        return 1
    print("ALL TESTS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
