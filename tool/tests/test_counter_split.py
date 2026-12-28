"""The vulnerability cells are counted exactly and the functionality cells approximately.

`removed` and `remaining` decide whether the fix is complete, so they must be exact. The
functionality cells, `equivalent` above all, are a measurement and may carry an error bound.
"""
import os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "patch_impact_analysis"))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common"))
try:
    import count
except SystemExit as e:                     # needs the counting interpreter
    print(f"SKIPPED: {e}")
    sys.exit(0)


def check(name, got, want, fails):
    if got != want:
        fails.append(f"{name}: got {got!r}, wanted {want!r}")
    print(("  ok:   " if got == want else "  FAIL: ") + name)


def main():
    fails = []
    vuln = [n for n, _ in count.VULN_CELLS]
    func = [n for n, _ in count.FUNC_CELLS]

    check("the vulnerability cells are the two that carry claims",
          sorted(vuln), ["remaining", "removed"], fails)

    # `removed` and `remaining` partition the inputs that violated the bound in the vulnerable
    # version. `introduced` did not violate it before, so it is a functionality cell.
    for cell in ("removed", "remaining"):
        check(f"{cell} is exact: it is the vulnerability space",
              count.counter_for(cell, "split"), "ganak", fails)
    for cell in ("introduced", "divergent", "equivalent"):
        check(f"{cell} is approximate: it is safe space",
              count.counter_for(cell, "split"), "approxmc", fails)
    check("the minimised surface is remaining alone",
          count.VULN_SURFACE, ("remaining",), fails)
    check("and the safe space is everything that did not crash before",
          sorted(count.SAFE_SPACE),
          ["divergent", "equivalent", "introduced", "trivially_equivalent"], fails)
    check("the trivially equivalent share is approximate too",
          count.counter_for(count.TRIVIAL, "split"), "approxmc", fails)

    for cell in vuln + func + [count.TRIVIAL]:
        check(f"{cell} is exact when nothing was asked for",
              count.counter_for(cell, "ganak"), "ganak", fails)

    check("the error is a figure worth printing, not the old 0.8",
          count.EPSILON <= 0.2 and count.DELTA <= 0.1, True, fails)

    src = open(os.path.join(os.path.dirname(HERE), "patch_impact_analysis",
                            "count.py")).read()
    check("counting every cell approximately is still refused",
          "those two cells are claims" in src, True, fails)
    check("an estimated cell is marked as one in the report",
          '"  (estimate)"' in src, True, fails)
    check("and the machine-readable line says which mode ran",
          'counting={' in src or "counting='" in src or 'f" counting=' in src, True, fails)
    check("the old 0.8/0.2 call is gone",
          "0.8, 0.2, 1" in src, False, fails)

    print("FAILURES" if fails else "ALL TESTS PASSED")
    for f in fails:
        print(" -", f)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
