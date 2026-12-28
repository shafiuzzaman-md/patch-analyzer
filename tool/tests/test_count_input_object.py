#!/usr/bin/env python3
"""The counter counts the input object at the size the run recorded, not at the N bytes the domain declares.

In the split layout vp_input is RZ + N + RZ bytes (vp_probes.c vp_input), the zero-slack run assumes both
redzones 0, and the domain's bytes sit at offset RZ. The shape here is N 2, RZ 8, an 18-byte
object, a path condition on byte 8. Held to N bytes, every such path would be refused with
"select index 8 outside declared width 2 of 'vp_input'". Runs under the counting interpreter (z3, ganak).
Ends with ALL TESTS PASSED."""
import os, struct, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "patch_impact_analysis")]
os.environ.setdefault("VP_TARGET", "strntol")
import count                                                                   # noqa: E402

fails = []
RZ, N = 8, 2


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:500]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


def ktest(path, objs):
    b = b"KTEST" + struct.pack(">I", 3) + struct.pack(">I", 0) + struct.pack(">II", 0, 0) + struct.pack(">I", len(objs))
    for nm, data in objs:
        b += struct.pack(">I", len(nm)) + nm.encode() + struct.pack(">I", len(data)) + data
    open(path, "wb").write(b)


def smt2(path, cond):
    """A path as KLEE writes it: both redzones assumed 0, then the path's own condition."""
    zero = [f"(=  (_ bv0 8) (select  vp_input (_ bv{i} 32) ) )" for i in list(range(RZ)) + list(range(RZ + N, RZ + N + RZ))]
    body = zero[0]
    for c in zero[1:] + [cond]:
        body = f"(and  {body} {c} )"
    open(path, "w").write("(set-logic QF_AUFBV )\n(declare-fun vp_input () (Array (_ BitVec 32) (_ BitVec 8) ) )\n"
                          f"(assert {body} )\n(check-sat)\n(exit)\n")


d = tempfile.mkdtemp(prefix="vp_test_count_inobj_", dir=os.environ.get("TMPDIR"))
for stem in ("test000001", "test000002"):
    ktest(os.path.join(d, stem + ".ktest"), [("vp_input", b"\0" * (RZ + N + RZ))])
smt2(os.path.join(d, "test000001.smt2"), f"(=  (_ bv0 8) (select  vp_input (_ bv{RZ} 32) ) )")
smt2(os.path.join(d, "test000002.smt2"), f"(not (=  (_ bv0 8) (select  vp_input (_ bv{RZ} 32) ) ) )")

arrays = count.declared_arrays(d)
check("the input object is declared at its recorded size, redzones included",
      arrays.get("vp_input") == RZ + N + RZ, arrays)
a, la = count.count_path(os.path.join(d, "test000001.smt2"), arrays)
b, lb = count.count_path(os.path.join(d, "test000002.smt2"), arrays)
check("a path that fixes the first domain byte counts the other byte's 256 values", a == 256, (a, la))
check("its complement counts the rest", b == 256 * 255, (b, lb))
check("the two paths sum to the domain, 2^(8N): the pinned redzones add nothing", a + b == 256 ** N, (a, b))

n, log = count.count_path(os.path.join(d, "test000001.smt2"), dict(arrays, vp_input=N))
check("held to N bytes the same path is refused, which is what an earlier version did",
      n is None and "outside declared width" in str(log), (n, log))

text = open(os.path.join(SRC, "patch_impact_analysis", "count.py")).read()
check("count.py no longer narrows the input object", 'arrays["vp_input"] = N' not in text)
check("and the test that pinned the narrowing is gone",
      not os.path.exists(os.path.join(HERE, "test_input_object_narrowing.py")))
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
