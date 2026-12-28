#!/usr/bin/env python3
"""The crashing-input search is seeded with the parser's own string literals.

candidates() samples random inputs, which rarely spell a structured input. Each literal
is placed against several digits, so a chunk header such as `-f\r\n` is reached.
"""
import os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "contract_synthesis"))
import from_task  # noqa: E402

CHUNKED = 'p = strstr(r->chunk_processed_end, "\\r\\n");\nprint_error("Bad timestamp", utc);\n'


def check(label, cond, fails, detail=""):
    print("  %-5s %s" % ("ok:" if cond else "FAIL:", label) + ("   " + str(detail) if detail and not cond else ""))
    if not cond:
        fails.append(label)


def main():
    fails = []
    seeds = from_task.literal_seeds(CHUNKED, 4)

    print("[the module's literals become inputs]")
    check("the CRLF it matches on is one", any(b"\r\n" in c for c in seeds), fails, seeds)
    check("at every offset it fits",
          {c.index(b"\r\n") for c in seeds if b"\r\n" in c} == {0, 1, 2}, fails, seeds)
    check("every seed is exactly n bytes", all(len(c) == 4 for c in seeds), fails)

    print("\n[and the shape the bug actually needs is among them]")
    check("a sign, a hex digit large enough to go negative, then the CRLF",
          b"-f\r\n" in seeds, fails, seeds)
    check("and the forms that do not crash, so the search is not tuned to one bug",
          b"-0\r\n" in seeds and b"-1\r\n" in seeds, fails)

    print("\n[a literal longer than the domain is not forced into it]")
    check("nothing is truncated", from_task.literal_seeds('x = "abcdefgh";', 4) == [], fails)

    print("\n[the fixed shapes still lead]")
    cands = from_task.candidates(4, False, CHUNKED)
    check("the six shapes come first", cands[:6] == from_task.candidates(4, False)[:6], fails)
    check("the seeds follow them", b"-f\r\n" in cands[6:6 + len(seeds)], fails)
    check("and a module with no literals changes nothing",
          from_task.candidates(4, False, "int f(void) { return 0; }")[:6] == cands[:6], fails)

    print()
    if fails:
        for f in fails:
            print("FAILED: %s" % f)
        return 1
    print("ALL TESTS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
