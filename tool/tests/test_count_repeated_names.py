#!/usr/bin/env python3
"""KLEE names the second object a path makes under a name it already used "<name>_1" in the path's
constraints (vp_hvr, one marker per havoc call), while the ktest keeps the plain name. The counter must
declare it under KLEE's name and treat it as the object it repeats (a record, never an input), else a path
that selects it is refused: "select on undeclared array 'vp_hvr_1'". Runs under the
counting interpreter (z3, ganak). Ends with ALL TESTS PASSED."""
import os, struct, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "patch_impact_analysis")]
os.environ.setdefault("VP_TARGET", "strntol")
import count                                                                   # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:500]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


def ktest(path, objs):
    b = b"KTEST" + struct.pack(">I", 3) + struct.pack(">I", 0) + struct.pack(">II", 0, 0) + struct.pack(">I", len(objs))
    for nm, data in objs:
        b += struct.pack(">I", len(nm)) + nm.encode() + struct.pack(">I", len(data)) + data
    open(path, "wb").write(b)


d = tempfile.mkdtemp(prefix="vp_test_count_rep_", dir=os.environ.get("TMPDIR"))
ktest(os.path.join(d, "test000001.ktest"), [("vp_input", b"\x01"), ("vp_hvr", b"\0" * 4), ("vp_hvr", b"\0" * 4)])
arrays = count.declared_arrays(d)
check("the repeated object is declared under KLEE's name", "vp_hvr_1" in arrays and arrays["vp_hvr_1"] == 4, arrays)
check("and it is a record like the name it repeats, never an input",
      "vp_hvr_1" not in count.input_arrays(arrays) and "vp_hvr" not in count.input_arrays(arrays)
      and count.input_arrays(arrays) == {"vp_input"}, count.input_arrays(arrays))
smt = os.path.join(d, "test000001.smt2")
open(smt, "w").write(
    "(set-logic QF_AUFBV )\n"
    "(declare-fun vp_input () (Array (_ BitVec 32) (_ BitVec 8) ) )\n"
    "(declare-fun vp_hvr_1 () (Array (_ BitVec 32) (_ BitVec 8) ) )\n"
    "(assert (and (bvult (select vp_input (_ bv0 32) ) (_ bv16 8) ) "
    "(= (select vp_input (_ bv0 32) ) (select vp_hvr_1 (_ bv0 32) ) ) ) )\n"
    "(check-sat)\n(exit)\n")
n, log = count.count_path(smt, arrays)
check("a path that selects the repeated object is counted over the input (16 of 256)", n == 16, (n, log))
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
