#!/usr/bin/env python3
"""test_deep_formula.py -- a path condition deeper than the interpreter's stack is counted.

Where the domain is a prefix of the object, every byte outside it is pinned, and the
path condition carries one constraint per pinned byte. The object the report names can
be hundreds of bytes, so the formula nests far deeper than Python's default recursion
limit, and the walk that substitutes the array selects has to survive it. Run under the
counting interpreter, the one with z3.
"""
import sys, os

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "patch_impact_analysis"))
try:
    import z3
except ImportError:
    print("  no z3 in this interpreter; nothing to check")
    sys.exit(0)
import bvcount                                                                 # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


DEPTH = 900          # well past the default limit of 1000 frames, two frames per level
a = z3.Array("vp_sink", z3.BitVecSort(32), z3.BitVecSort(8))
f = z3.BoolVal(True)
for i in range(DEPTH):
    f = z3.And(z3.Select(a, z3.BitVecVal(i, 32)) == 0, f)

check("the default limit is the one this would have exhausted",
      sys.getrecursionlimit() <= 2 * DEPTH, str(sys.getrecursionlimit()))
try:
    core, by, free, _ = bvcount.substitute_selects(f, {"vp_sink": DEPTH + 16}, [])
    check(f"a path condition {DEPTH} deep is walked", core is not None)
    check("and every selected byte is bound", len(by["vp_sink"]) == DEPTH + 16,
          str(len(by["vp_sink"])))
except RecursionError:
    check(f"a path condition {DEPTH} deep is walked", False, "RecursionError")
check("the limit it ran under is put back", sys.getrecursionlimit() <= 2 * DEPTH,
      str(sys.getrecursionlimit()))

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
