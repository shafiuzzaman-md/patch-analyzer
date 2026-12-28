#!/usr/bin/env python3
"""carvecrit._mem_ptr reads the pointer operand of a load or store whatever its type, a
function-pointer type included (r->get_metrics(r,..) on F's first line, loaded as
`i32 (%struct.ttfReader_s*, i32, ..)*`), so Step 7 carves the reader object self->r.

clang-14 for the IR part (skipped without it). Ends with ALL TESTS PASSED.
"""
import os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import carvecrit                                                       # noqa: E402
import slice as S                                                      # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name)
    if not ok:
        fails.append(f"{name}: {detail}")


FP = ("%29 = load i32 (%struct.ttfReader_s*, i32, i32, i16*, i16*)*, "
      "i32 (%struct.ttfReader_s*, i32, i32, i16*, i16*)** %28, align 8")
check("a function-pointer load names its pointer", carvecrit._mem_ptr(FP) == "%28", carvecrit._mem_ptr(FP))
check("a plain load", carvecrit._mem_ptr("%31 = load i32, i32* %30, align 8") == "%30")
check("a store", carvecrit._mem_ptr("store i32 %37, i32* %38, align 4") == "%38")
check("a store of a function pointer", carvecrit._mem_ptr(
    "store void (i8*, i32)* @cb, void (i8*, i32)** %slot, align 8") == "%slot")
check("a store to a global", carvecrit._mem_ptr("store i8* null, i8** @g, align 8") == "@g")
check("a call is no memory access", carvecrit._mem_ptr("%y = call i32 @f(i32 1)") is None)

MOD = """struct rd { int pad; int (*get)(struct rd *, int); };
struct ol { long a; struct rd *r; int *buf; };
int f(struct ol *self, int i) {
  struct rd *r = self->r;
  if (r->get(r, i) < 0)
    return 0;
  return self->buf[i];
}
"""
if shutil.which("clang-14"):
    d = tempfile.mkdtemp(prefix="vp_mp_")
    c = os.path.join(d, "m.c")
    open(c, "w").write(MOD)
    subprocess.run(["clang-14", "-S", "-emit-llvm", "-g", "-O0", c, "-o", c[:-2] + ".ll"], check=True)
    ll = open(c[:-2] + ".ll").read()
    p_, _l, t_ = S._function(S.ssa_form(ll), "f")
    got = carvecrit.vulnerability_rules(ll, "f", 7, False, [["struct ol *", "self"], ["int", "i"]], t_,
                                        {"object_size": 16, "heap": True}, sink_arg=0)
    check("Step 7 carves the object a called function pointer is read from (self->r)",
          any(r["hops"] and r["hops"][0]["off"] == 8 and r["why"] == "dominates" for r in got),
          [(r["why"], r["hops"]) for r in got])
else:
    print("    (skipped the IR part: no clang-14)")

print()
if fails:
    print("%d CHECK(S) FAILED" % len(fails))
    for f in fails:
        print("  " + f)
    sys.exit(1)
print("ALL TESTS PASSED")
