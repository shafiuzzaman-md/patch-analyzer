#!/usr/bin/env python3
"""A store of a width SanitizerCoverage's trace-stores gives no callback (probes.cover_odd_stores): a
48-bit bitfield in a packed struct is stored as `store i48`, which the undo log does not see.
Checked: clang emits the i48 store; without cover_odd_stores, check_store_instrumentation refuses
it; after cover_odd_stores it passes, with store4 at the address and store2 four bytes on; a 3-byte store gets 2 + 1;
a second pass changes nothing; the module still compiles. Needs clang-14 (the image). Ends with ALL TESTS PASSED."""
import os, re, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), SRC]
import probes, engine                                                      # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:700]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


d = tempfile.mkdtemp(prefix="vp_test_odd_", dir=os.environ.get("TMPDIR"))
C = """struct __attribute__((packed)) S { unsigned long long x : 48; unsigned char t; };
struct __attribute__((packed)) R { unsigned int y : 24; };
void set(struct S *s, unsigned long long v) { s->x = v; }
void set3(struct R *r, unsigned v) { r->y = v; }
"""
open(os.path.join(d, "m.c"), "w").write(C)
subprocess.run(["clang-14", "-O0", "-g", "-S", "-emit-llvm", engine.SANCOV, os.path.join(d, "m.c"), "-o",
                os.path.join(d, "m.ll")], check=True)
ll = open(os.path.join(d, "m.ll")).read()
check("clang emits a store i48 (and an i24) trace-stores leaves bare", "store i48" in ll and "store i24" in ll,
      [l for l in ll.splitlines() if l.strip().startswith("store")])
try:
    probes.check_store_instrumentation(ll)
    before = None
except probes.SpliceError as e:
    before = str(e)
check("before: refused, a store the undo log does not see", before and "undo log does not see" in before, before)
fixed, n = probes.cover_odd_stores(ll)
try:
    probes.check_store_instrumentation(fixed)
    after = None
except probes.SpliceError as e:
    after = str(e)
check("after: accepted", after is None, after)
body = fixed[fixed.index("@set("):]
i48 = body[:body.index("store i48")]
check("i48: store4 at the address, then store2 at +4", re.search(
    r"getelementptr i8, i8\* %vpos\d+, i64 0\n\s*%\S+ = bitcast i8\* %\S+ to i32\*\n\s*call void @__sanitizer_cov_store4"
    r"\(i32\* %\S+\)\n\s*%\S+ = getelementptr i8, i8\* %vpos\d+, i64 4\n\s*%\S+ = bitcast i8\* %\S+ to i16\*\n\s*call "
    r"void @__sanitizer_cov_store2", i48), i48[-700:])
b3 = fixed[fixed.index("@set3("):]
b3 = b3[:b3.index("store i24")]
check("i24: store2 then store1 at +2", "@__sanitizer_cov_store2" in b3 and "i64 2" in b3 and "@__sanitizer_cov_store1" in b3,
      b3[-500:])
again, n2 = probes.cover_odd_stores(fixed)
check("a second pass changes nothing", n2 == 0 and again == fixed, n2)
fixed_path = os.path.join(d, "f.ll")
open(fixed_path, "w").write(fixed)
r = subprocess.run(["clang-14", "-c", fixed_path, "-o", os.path.join(d, "f.o")], capture_output=True, text=True)
check("the module still compiles", r.returncode == 0, r.stderr)
shutil.rmtree(d, ignore_errors=True)
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
