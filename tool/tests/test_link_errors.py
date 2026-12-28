#!/usr/bin/env python3
"""The build-error filter keeps the linker's own lines, which name the symbol and the cause.

Those lines carry the linker's path as a prefix, so they do not start with `ld:`.
"""
import os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "common"))
import engine  # noqa: E402

LINK = """/usr/bin/ld: flb_worker_ctx: TLS reference in v.o mismatches non-TLS definition in stubs.o section .text
/usr/bin/ld: stubs.o: error adding symbols: bad value
clang: error: linker command failed with exit code 1 (use -v to see invocation)"""

COMPILE = """In file included from /src/a.c:3:
/src/b.h:9:5: error: unknown type name 'TIFF'
/src/b.h:12:1: error: expected ';'"""


def check(label, cond, fails, detail=""):
    print("  %-5s %s" % ("ok:" if cond else "FAIL:", label) + ("   " + detail if detail and not cond else ""))
    if not cond:
        fails.append(label)


def main():
    fails = []

    print("[a link failure names the symbol]")
    out = engine.compiler_errors(LINK)
    check("the linker's own line survives", "TLS reference" in out, fails, out)
    check("so does the symbol", "flb_worker_ctx" in out, fails, out)
    check("and `error adding symbols`, which has no `: error: `",
          "error adding symbols" in out, fails, out)

    print("\n[and the line nothing can act on is not what leads]")
    first = out.splitlines()[0]
    check("the summary does not come first", "linker command failed" not in first, fails, first)
    check("but it is still there", "linker command failed" in out, fails, out)

    print("\n[a compile failure is unchanged]")
    out = engine.compiler_errors(COMPILE)
    check("its errors are kept", "unknown type name 'TIFF'" in out, fails, out)
    check("the include chain is dropped", "In file included from" not in out, fails, out)

    print()
    if fails:
        for f in fails:
            print("FAILED: %s" % f)
        return 1
    print("ALL TESTS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
