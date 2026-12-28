"""The counter reads a constant table KLEE indexes symbolically as constants, not as an input.

KLEE writes such a table as its own array, `const_arr1`, pinned element by element. A
table that is not fully pinned is still refused.
"""
import os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "patch_impact_analysis"))
try:
    import z3
    import bvcount
except (ImportError, SystemExit) as e:
    print(f"SKIPPED: {e}")
    sys.exit(0)

TABLE = [7, 3, 9, 1, 250, 0, 42, 5]


def smt2(elements, cond):
    decl = ("(declare-fun vp_input () (Array (_ BitVec 32) (_ BitVec 8) ) )\n"
            "(declare-fun const_arr1 () (Array (_ BitVec 32) (_ BitVec 8) ) )\n")
    pins = "".join(f"(assert (= (select const_arr1 (_ bv{k} 32) ) (_ bv{v} 8) ) )\n"
                   for k, v in elements)
    return decl + pins + f"(assert {cond})\n"


# the path: x = vp_input[0], x < 8, table[x] > 4
COND = ("(and (bvult (select vp_input (_ bv0 32)) (_ bv8 8)) "
        "(bvugt (select const_arr1 ((_ zero_extend 24) (select vp_input (_ bv0 32)))) (_ bv4 8)))")


def check(name, got, want, fails):
    if got != want:
        fails.append(f"{name}: got {got!r}, wanted {want!r}")
    print(("  ok:   " if got == want else "  FAIL: ") + name)


def main():
    import tempfile
    fails = []
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "path.smt2")
        open(p, "w").write(smt2(enumerate(TABLE), COND))
        f = bvcount.load_formula(p)
        consts = bvcount.constant_arrays(f, {"vp_input": 1})
        check("the pinned table is read as constants", consts.get("const_arr1"), TABLE, fails)
        core, bytes_by, _, ranges = bvcount.substitute_selects(f, {"vp_input": 1}, [])
        g = z3.And(core, *ranges) if ranges else core
        x = bytes_by["vp_input"][0]
        want = [v for v in range(256) if v < 8 and TABLE[v] > 4]
        got = [v for v in range(256)
               if z3.Solver().check(z3.And(g, x == v)) == z3.sat]
        check("exactly the inputs the path admits are counted", got, want, fails)
        check("and no variable is added for the table",
              sorted(str(s) for s in z3.z3util.get_vars(g)), ["vp_input!0"], fails)

        # one element missing: the table is not fully pinned, so it is refused
        gap = [(k, v) for k, v in enumerate(TABLE) if k != 3]
        open(p, "w").write(smt2(gap, COND))
        f2 = bvcount.load_formula(p)
        check("a table with an element unpinned is not taken",
              "const_arr1" in bvcount.constant_arrays(f2, {"vp_input": 1}), False, fails)
        try:
            bvcount.substitute_selects(f2, {"vp_input": 1}, [])
            refused = False
        except bvcount.Unsupported:
            refused = True
        check("and a read of it is still refused", refused, True, fails)

        # a path that writes the table at a computed position and reads it back
        STORE = ("(and (bvult (select vp_input (_ bv0 32)) (_ bv8 8)) "
                 "(= (select (store (store const_arr1 (_ bv2 32) (_ bv200 8)) "
                 "((_ zero_extend 24) (select vp_input (_ bv1 32))) (_ bv77 8)) "
                 "((_ zero_extend 24) (select vp_input (_ bv0 32)))) (_ bv77 8)))")
        open(p, "w").write(smt2(enumerate(TABLE), STORE))
        f3 = bvcount.load_formula(p)
        core, bytes_by, _, ranges = bvcount.substitute_selects(f3, {"vp_input": 2}, [])
        g = z3.And(core, *ranges) if ranges else core
        x0, x1 = bytes_by["vp_input"][0], bytes_by["vp_input"][1]
        # the table holds no 77, so reading 77 back at x0 happens exactly when x0 is
        # where the path wrote it (the store at 2 writes 200, not 77)
        want = [(a, a) for a in range(8)]
        got = sorted((a, b) for a in range(8) for b in range(256)
                     if z3.Solver().check(z3.And(g, x0 == a, x1 == b)) == z3.sat)
        check("a read through writes at a computed position is exact", got, want, fails)

    print("FAILURES" if fails else "ALL TESTS PASSED")
    for f in fails:
        print(" -", f)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
