#!/usr/bin/env python3
"""test_region_bytes.py -- what the changed code needs of the object, the functionality
side of the question the checker asks on the vulnerability side.

The domain is fixed from the report and the vulnerable program, before the patch is
read. This is the same question asked of the change: how many of the object's first
bytes have to vary for the changed code to go both ways. A domain shorter than the
answer compares the two versions over inputs the change cannot be seen on.
"""
import os, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common"))
import slice as vp_slice                                                       # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


VUL = """#include <string.h>
int last_byte(const char *s)
{
    size_t n = strlen(s);
    return s[n - 1];
}
"""


def ll_of(src, tmp, name):
    c = os.path.join(tmp, name + ".c")
    o = os.path.join(tmp, name + ".ll")
    with open(c, "w") as fh:
        fh.write(src)
    subprocess.run(["clang-14", "-S", "-emit-llvm", "-g", "-Wno-everything", c, "-o", o],
                   check=True, capture_output=True)
    return open(o).read()


def needs(patched, tmp, n, size=16):
    v = ll_of(VUL, tmp, "v%d" % n)
    p = ll_of(patched, tmp, "p%d" % n)
    return vp_slice.region_bytes(v, p, "last_byte", 0, size)


tmp = tempfile.mkdtemp(prefix="vp_region_")
try:
    print("[a guard on the scan's result]")
    g0 = needs(VUL.replace("    return s[n - 1];",
                           "    if (n == 0) return 0;\n    return s[n - 1];"), tmp, 0)
    check("a guard against zero needs one byte", g0["bytes"] == 1 and not g0["whole"], str(g0))
    g4 = needs(VUL.replace("    return s[n - 1];",
                           "    if (n < 4) return 0;\n    return s[n - 1];"), tmp, 1)
    check("a guard against four needs four bytes", g4["bytes"] == 4 and not g4["whole"], str(g4))
    check("and it says which comparison set the number", "below 4" in g4["why"], g4["why"])

    print("[a read the patch adds]")
    r3 = needs(VUL.replace("    return s[n - 1];",
                           "    if (s[3] == 'x') return 0;\n    return s[n - 1];"), tmp, 2)
    check("a read at a fixed offset needs that offset and one more",
          r3["bytes"] == 4 and not r3["whole"], str(r3))

    print("[an index the slice cannot pin]")
    VUL2 = VUL.replace("int last_byte(const char *s)", "int last_byte(const char *s, int k)")
    P2 = VUL2.replace("    return s[n - 1];", "    if (s[k] == 'x') return 0;\n    return s[n - 1];")
    v = ll_of(VUL2, tmp, "v3"); p = ll_of(P2, tmp, "p3")
    w = vp_slice.region_bytes(v, p, "last_byte", 0, 16)
    check("a read at an argument's index needs the object, and says so",
          w["bytes"] == 16 and w["whole"] and "cannot pin" in w["why"], str(w))

    print("[nothing changed]")
    same = needs(VUL, tmp, 4)
    check("a candidate identical to the vulnerable version needs nothing",
          same["bytes"] == 1, str(same))
finally:
    import shutil
    shutil.rmtree(tmp, ignore_errors=True)

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
