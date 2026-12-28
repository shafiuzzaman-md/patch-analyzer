#!/usr/bin/env python3
"""cycling() stops a run that repeats itself, and not one whose harness keeps changing.

For signals whose detail is the same whichever harness raised it (POC_NOT_FOUND,
CALL_LEAVES_MODULE, NO_VIOLATION), the signal and detail alone do not show a repeat.
"""
import os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
for d in ("common", "contract_synthesis"):
    sys.path.insert(0, os.path.join(HERE, "..", d))
import synthesize  # noqa: E402

D = "no 2-byte input faults at line 293, the report's, through this harness"


def r(sig, detail=D, harness="h1"):
    return {"signal": sig, "detail": detail, "harness": harness}


def check(label, cond, fails, detail=""):
    print("  %-5s %s" % ("ok:" if cond else "FAIL:", label) + ("   " + str(detail) if detail and not cond else ""))
    if not cond:
        fails.append(label)


def main():
    fails = []

    print("[a new harness answering the same way is an attempt, not a loop]")
    check("three different harnesses keep going",
          synthesize.cycling([r("POC_NOT_FOUND", harness=h) for h in "abcd"]) is None, fails)

    print("\n[the same harness answering the same way is a loop]")
    why = synthesize.cycling([r("POC_NOT_FOUND", harness="a") for _ in range(4)])
    check("it stops", why is not None, fails)
    check("and says which signal", "POC_NOT_FOUND" in (why or ""), fails, why)

    print("\n[alternation still ends a run]")
    alt = [r("POC_NOT_REPRODUCED", harness="a"), r("GATE_INCOMPLETE", "other", "b"),
           r("POC_NOT_REPRODUCED", harness="a"), r("GATE_INCOMPLETE", "other", "b")]
    check("each change undoing the other", "alternating" in (synthesize.cycling(alt) or ""), fails)

    print("\n[the rule needs four rounds before it can fire]")
    check("three rounds are never a loop",
          synthesize.cycling([r("POC_NOT_FOUND", harness="a")] * 3) is None, fails)

    print("\n[records written before the harness was tracked still work]")
    check("no harness falls back to the old key",
          synthesize.cycling([r("POC_NOT_FOUND", harness=None) for _ in range(4)]) is not None, fails)

    print("\n[a run that is getting somewhere is left alone]")
    moving = [r("BUILD_FAILED", "a", "1"), r("POC_NOT_FOUND", "b", "2"),
              r("NO_VIOLATION", "c", "3"), r("GATE_INCOMPLETE", "d", "4")]
    check("four different signals keep going", synthesize.cycling(moving) is None, fails)

    print()
    if fails:
        for f in fails:
            print("FAILED: %s" % f)
        return 1
    print("ALL TESTS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
