"""A constant tseitin-cnf leaves in a clause is pinned, not counted as a free variable.

For (b & 3) * 4 >= 12 over a 64-bit zero extension, z3 keeps a clause such as
Or(k!136, Not(True)). Written as a variable, `true` would leave the clause free and the path
would count 65536 of a 2-byte domain instead of 16384.
"""
import os, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "patch_impact_analysis"))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common"))
try:
    import bvcount, z3
except (ImportError, SystemExit) as e:      # needs the counting interpreter
    print(f"SKIPPED: {e}")
    sys.exit(0)

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


inp = z3.Array("vp_input", z3.BitVecSort(32), z3.BitVecSort(8))
b0, b1 = z3.Select(inp, z3.BitVecVal(0, 32)), z3.Select(inp, z3.BitVecVal(1, 32))
off = z3.BitVecVal(4, 64) * z3.ZeroExt(32, z3.ZeroExt(24, b0) & z3.BitVecVal(3, 32))
f = z3.Not(z3.ULT(off, z3.BitVecVal(12, 64)))
tmp = tempfile.mkdtemp(prefix="vp_test_cnf_constants_")
cnf = os.path.join(tmp, "p.cnf")
n, log = bvcount.count_exact(f, {"vp_input": 2}, cnf, [], project={"vp_input"}, timeout=120)
check("the path counts the quarter of byte 0 it admits, times byte 1", n == 64 * 256, f"got {n}: {log[:120]}")
n, _ = bvcount.count_exact(z3.And(f, b1 == 7), {"vp_input": 2}, cnf, [], project={"vp_input"}, timeout=120)
check("and with byte 1 pinned, 64", n == 64, f"got {n}")
n, _ = bvcount.count_exact(z3.ULT(off, z3.BitVecVal(12, 64)), {"vp_input": 2}, cnf, [], project={"vp_input"}, timeout=120)
check("its complement counts the other three quarters", n == 192 * 256, f"got {n}")

print("ALL TESTS PASSED" if not fails else f"FAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
