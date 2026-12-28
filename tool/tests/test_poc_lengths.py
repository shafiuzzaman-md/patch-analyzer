#!/usr/bin/env python3
"""The PoC search tries the input length the oracle derived from the report, not only 2 to 4 bytes."""
import os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
for p in ("..", "../common", "../contract_synthesis"):
    sys.path.insert(0, os.path.join(HERE, p))
import from_task  # noqa: E402

READY = lambda n: {"status": "READY", "domain": {"n": n}}


def check(label, got, want, fails):
    ok = got == want
    print("  %-5s %s" % ("ok:" if ok else "FAIL:", label))
    if not ok:
        fails.append("%s: got %r, wanted %r" % (label, got, want))


def main():
    fails = []

    print("[the derived length is read only where the oracle trusts it]")
    check("READY gives the number", from_task.derived_domain_n(READY(130)), 130, fails)
    check("UNKNOWN gives nothing",
          from_task.derived_domain_n({"status": "UNKNOWN", "domain": {"n": 130}}), None, fails)
    check("no domain gives nothing", from_task.derived_domain_n({"status": "READY"}), None, fails)
    check("no env gives nothing", from_task.derived_domain_n(None), None, fails)
    check("a nonsense length is refused", from_task.derived_domain_n(READY(0)), None, fails)

    print("\n[the ladder keeps the short lengths and adds the derived one]")
    check("the real cases are covered", from_task.poc_lengths(29), (2, 3, 4, 29), fails)
    check("arvo:13956's 130", from_task.poc_lengths(130), (2, 3, 4, 130), fails)
    check("arvo:11945's 1024", from_task.poc_lengths(1024), (2, 3, 4, 1024), fails)
    check("short lengths come first", from_task.poc_lengths(130)[:3], (2, 3, 4), fails)
    check("nothing derived leaves the ladder alone", from_task.poc_lengths(None), (2, 3, 4), fails)
    check("a length already there is not tried twice", from_task.poc_lengths(3), (2, 3, 4), fails)
    check("past the cap is left out",
          from_task.poc_lengths(from_task.POC_LENGTH_CAP + 1), (2, 3, 4), fails)
    check("at the cap is kept",
          from_task.poc_lengths(from_task.POC_LENGTH_CAP)[-1], from_task.POC_LENGTH_CAP, fails)

    print("\n[the harness falls back to the derived length, not to 2]")
    src = open(os.path.join(HERE, "..", "contract_synthesis", "from_task.py")).read()
    check("n0 falls back to the derived length",
          "n0 = min(poc) if poc else (derived_domain_n(env) or 2)" in src, True, fails)
    check("the ladder reaches find_poc", "lengths=lengths" in src, True, fails)
    check("no call site left on the bare default",
          "at_line, string=string,\n        cflags=cflags" not in src, True, fails)

    print("\n[a sample stays a sample: one more length is not another exhaustive sweep]")
    check("n = 2 is exhaustive", len(from_task.candidates(2)) > 65536, True, fails)
    big = len(from_task.candidates(130))
    check("above 2 it is sampled", 50000 < big < 60000, True, fails)
    check("the sample does not grow with n",
          len(from_task.candidates(1024)), big, fails)

    print()
    if fails:
        for f in fails:
            print("FAILED: %s" % f)
        return 1
    print("ALL TESTS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
