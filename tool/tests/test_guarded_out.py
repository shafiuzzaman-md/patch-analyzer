#!/usr/bin/env python3
"""test_guarded_out.py -- a definition the build's preprocessor left out is named as that.

Where the extracted build does not set a project `#ifdef` (e.g. `WITH_TLS`) around the
function, the function compiles to nothing, and the conditional that removed it is reported.
"""
import os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
VP = os.path.dirname(HERE)
sys.path[:0] = [VP, os.path.join(VP, "common")]
import engine                                                  # noqa: E402

SRC = """#include <stddef.h>

int other(int x) { return x + 1; }

#ifdef WITH_TLS
#if defined(HAVE_BN)
int hex2bin(const char *hex, unsigned char *bin, int max)
{
	(void)hex; (void)bin; return max;
}
#endif
#endif

int last(void) { return 0; }
"""

CASES = [
    ("hex2bin", ["#ifdef WITH_TLS", "#if defined(HAVE_BN)"]),
    ("other", []),                       # before any conditional
    ("last", []),                        # after the #endif, so nothing is open
    ("absent", []),                      # not in the module at all
]


def main():
    fail = 0
    for fn, want in CASES:
        got = engine.open_conditionals(SRC, fn)
        if got != want:
            print(f"FAIL: {fn}: {got}, wanted {want}")
            fail += 1
    # the comment a conditional's line carries is not part of the condition
    got = engine.open_conditionals(SRC, "hex2bin")
    if got[:1] != ["#ifdef WITH_TLS"]:
        print(f"FAIL: the comment came with the condition: {got}")
        fail += 1
    # an #else flips the condition rather than closing it
    got = engine.open_conditionals("#ifdef A\n#else\nint f(void) { return 0; }\n#endif\n", "f")
    if got != ["#else"]:
        print(f"FAIL: the #else arm reads as {got}")
        fail += 1
    print("a definition the preprocessor left out names its conditionals" if not fail
          else f"{fail} check(s) failed")
    return 1 if fail else 0


if __name__ == "__main__":
    sys.exit(main())
