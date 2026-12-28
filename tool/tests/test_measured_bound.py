"""A bound can end on the object that was measured, where the report gives no size.

The pre-state capture measures the object either side of the pointer with the
sanitizer's shadow while the PoC runs. Where the report gives a size it still decides,
and the two are recorded together.
"""
import os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
for sub in ("contract_synthesis", "common"):
    sys.path.insert(0, os.path.join(os.path.dirname(HERE), sub))
import oracle                                                              # noqa: E402

SL = {"sink": {"origin": {"kind": "param", "index": 0, "name": "buf"}},
      "access": {"line": 477, "kind": "read", "write": False}}
# the measurement is keyed by the argument the slice says the access goes through, so a
# witness for some other argument is not this bound's
SEEN = lambda n: {"buf": n}


def rep(size):
    obj = {"kind": "heap", "size": size, "name": None, "frame": None}
    return {"kind": "heap-buffer-overflow", "object": obj, "access": "READ of size 1"}


def check(name, got, want, fails):
    if got != want:
        fails.append(f"{name}: got {got!r}, wanted {want!r}")
    print(("  ok:   " if got == want else "  FAIL: ") + name)


def main():
    fails = []

    none = oracle.checker(rep(None), SL)
    check("no size and no measurement is still refused", none["status"], oracle.UNKNOWN, fails)
    check("and says both were missing", "none was measured" in none["reason"], True, fails)

    got = oracle.checker(rep(None), SL, measured=SEEN(601))
    check("a measured object ends a bound the report could not",
          (got["status"], got["size"]), (oracle.READY, 601), fails)
    check("and the contract records where the size came from",
          got["size_from"], "the object measured while the PoC ran", fails)
    check("with nothing to agree or disagree with", got["agrees"], None, fails)

    same = oracle.checker(rep(601), SL, measured=SEEN(601))
    check("where both are present the report decides", same["size"], 601, fails)
    check("and the source says so", same["size_from"], "the report", fails)
    check("agreement is recorded", same["agrees"], True, fails)

    differ = oracle.checker(rep(33), SL, measured=SEEN(4096))
    check("a disagreement does not change the bound", differ["size"], 33, fails)
    check("but it is recorded", (differ["agrees"], differ["measured"]), (False, 4096), fails)

    check("nothing measured leaves every field honest",
          (same["measured"], oracle.checker(rep(601), SL)["measured"]), (601, None), fails)
    other = oracle.checker(rep(None), SL, measured={"somewhere_else": 601})
    check("a measurement of another argument is not this bound's",
          other["status"], oracle.UNKNOWN, fails)

    # and from_task must actually pass it to the oracle
    src = open(os.path.join(os.path.dirname(HERE), "contract_synthesis",
                            "from_task.py")).read()
    check("the extents are passed to the oracle, not just computed",
          "witness_extents(tdir))" in src, True, fails)
    check("and the whole object is measured, both sides of the pointer",
          '(v.get("before") or 0) + (v.get("extent") or 0)' in src, True, fails)
    check("a capped measurement is a floor, so it is not used as a size",
          'not v.get("capped")' in src, True, fails)

    print("FAILURES" if fails else "ALL TESTS PASSED")
    for f in fails:
        print(" -", f)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
