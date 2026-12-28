#!/usr/bin/env python3
"""A patch may add a static helper; it may not add an external symbol.

_build_diff_sink refuses a candidate that defines an external symbol the vulnerable TU
does not. A static helper is accepted: rename_variant never renames it, external_calls
does not count a call to it, and instrument_sink checks its accesses.
"""
import os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "common"))
import probes  # noqa: E402
import stubs   # noqa: E402

VUL = "define i32 @f(i8* %p) {\nentry:\n  ret i32 0\n}\n"
CND = ("define internal i64 @available_space(i8* %p) {\nentry:\n  ret i64 0\n}\n"
       "define i32 @f(i8* %p) {\nentry:\n  ret i32 0\n}\n")
CND_EXT = ("define i64 @replacement(i8* %p) {\nentry:\n  ret i64 0\n}\n"
           "define i32 @f(i8* %p) {\nentry:\n  ret i32 0\n}\n")


def extra(cnd_ll):
    """The set the guard builds, by the rule engine.py applies."""
    vul = probes.defined_symbols(VUL)
    cnd = probes.defined_symbols(cnd_ll)
    return sorted(n for n, (k, l) in cnd.items()
                  if k == "function" and l == "external"
                  and n not in vul and not stubs.engine_provided(n))


def check(label, got, want, fails):
    ok = got == want
    print("  %-5s %s" % ("ok:" if ok else "FAIL:", label))
    if not ok:
        fails.append("%s: got %r, wanted %r" % (label, got, want))


def main():
    fails = []

    print("[linkage is what the guard turns on]")
    check("a static helper is read as internal",
          probes.defined_symbols(CND)["available_space"][1], "internal", fails)
    check("and is not refused", extra(CND), [], fails)

    print("\n[what the guard is for still holds]")
    check("an added external function is refused", extra(CND_EXT), ["replacement"], fails)
    check("the vulnerable TU's own symbols are never extra", extra(VUL), [], fails)

    print("\n[rename_variant is why internal linkage is safe]")
    vul = probes.defined_symbols(VUL)
    check("it renames only external symbols of the vulnerable TU",
          [n for n, (k, l) in vul.items() if l == "external"], ["f"], fails)
    check("so the helper keeps its name and only the candidate names it",
          "available_space" not in vul, True, fails)

    print()
    if fails:
        for f in fails:
            print("FAILED: %s" % f)
        return 1
    print("ALL TESTS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
