"""A generated unit defines _GNU_SOURCE before it includes anything.

glibc fixes the feature-test macros when the first header pulls in features.h, so a later
definition has no effect and names such as MAP_ANONYMOUS stay undeclared.
"""
import os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
for sub in ("contract_synthesis", "common"):
    sys.path.insert(0, os.path.join(os.path.dirname(HERE), sub))
import replaygen                                                           # noqa: E402


def check(name, got, want, fails):
    if got != want:
        fails.append(f"{name}: got {got!r}, wanted {want!r}")
    print(("  ok:   " if got == want else "  FAIL: ") + name)


def main():
    fails = []
    for name in ("TEMPLATE", "SINK_TEMPLATE"):
        text = getattr(replaygen, name)
        first_include = text.find("#include")
        gnu = text.find("#define _GNU_SOURCE")
        check(f"{name} defines _GNU_SOURCE at all", gnu >= 0, True, fails)
        check(f"{name} defines it before the first include",
              0 <= gnu < first_include, True, fails)
        # anything the unit itself uses from the GNU set must be reachable
        for ident, header in (("MAP_ANONYMOUS", "sys/mman.h"),):
            if ident in text:
                check(f"{name} includes {header} for {ident}",
                      f"#include <{header}>" in text, True, fails)

    print("FAILURES" if fails else "ALL TESTS PASSED")
    for f in fails:
        print(" -", f)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
