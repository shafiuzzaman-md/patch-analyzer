#!/usr/bin/env python3
"""A length argument F gets beside the pointer it measures is at most what is left of that pointer's object
(materialize.arg_pairs, PAIR_BOUND; runtime vp_object_end), and an allocator stand-in returns a fresh object
(harness_check.alloc_standin_check).

  1. arg_pairs: memsearch(x0, m, y0, n) calling qs(x0, m, y0, n) and memchr(y0, c, n) pairs m with x0 and n with
     y0; scan(data, length) calling memchr(data, '<', length) pairs length with data; an unrelated int pairs with
     nothing.
  2. the emitted call: a plan with arg_pairs gives vp_pair_bound before F's call, and PAIR_BOUND above it;
     under KLEE a length beside a pointer 4 bytes into a 29-byte object is never more than 25.
  3. the C3 lock: an edited vp_pair_bound is refused.
  4. the allocator check: pef_namebuf_end - size refused, malloc(size) and a non-allocator accepted.
Needs clang-14 and KLEE (the image). Ends with ALL TESTS PASSED."""
import glob, os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import vp_layout as L                                                       # noqa: E402
import materialize, harness_check as hc                                     # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:700]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


if not shutil.which("clang-14"):
    print("SKIPPED: no clang-14"); sys.exit(0)
d = tempfile.mkdtemp(prefix="vp_test_pair_", dir=os.environ.get("TMPDIR"))


def ll(src, name):
    p = os.path.join(d, name + ".c")
    open(p, "w").write(src)
    subprocess.run(["clang-14", "-S", "-emit-llvm", "-g", "-O0", "-Wno-everything", p, "-o", p[:-2] + ".ll"], check=True)
    return open(p[:-2] + ".ll").read()


print("[1. arg_pairs]")
MEM = """#include <string.h>
int qs(const char *x, long m, const char *y, long n);
int memsearch(const char *x0, long m, const char *y0, long n, int flags) {
    if (flags) return qs(x0, m, y0, n);
    return memchr(y0, x0[0], n) != 0;
}
"""
got = materialize.arg_pairs(ll(MEM, "mem"), "memsearch")
check("m is x0's length and n is y0's; flags is nobody's", got == [(0, 1), (2, 3)], got)
SCAN = """#include <string.h>
int scan(const char *data, unsigned long length) { return memchr(data, '<', length) != 0; }
"""
got = materialize.arg_pairs(ll(SCAN, "scan"), "scan")
check("length is data's across a constant argument", got == [(0, 1)], got)

print("[2. the bound under KLEE]")
carve = materialize.Carve({"format": "carve/v1", "target": "t", "function": "scan", "target_region": 0,
                           "pointer_bytes": 8, "crash": {"line": 2, "object_size": 29},
                           "args": [{"index": 0, "name": "data", "kind": "ptr", "to_region": 0, "to_off": 4},
                                    {"index": 1, "name": "length", "kind": "int", "value": 6}],
                           "regions": [{"id": 0, "size": 29, "role": "target", "bytes_inline": ("ab" * 15)[:58]}]},
                          "/nonexistent")
plan = {"n": 1, "decide_region": 0, "decide_off": 0, "decide_len": 1, "reason": "toy", "arg_pairs": [[0, 1]]}
sig = {"ret": "int", "params": [["const char *", "data"], ["unsigned long", "length"]], "tags": []}
h = materialize.emit_harness(carve, plan, "", sig)
call = hc.function_text(h, "vp_harness_call") or ""
check("vp_pair_bound(vp_a0, vp_a1) before the call", "vp_pair_bound(vp_a0, (unsigned long long)(uintptr_t)vp_a1);" in call
      and call.index("vp_pair_bound") < call.index("scan("), call)
check("and PAIR_BOUND above it", "static void vp_pair_bound(" in h and h.index("static void vp_pair_bound(") < h.index(
      "int vp_harness_call(void)"))
klee, kinc = L.klee(), L.klee_include()
if os.path.exists(klee):
    prog = ('#include <stdint.h>\n#include "klee/klee.h"\nstatic unsigned char obj[29];\n'
            'unsigned long vp_object_end(const void *p) { return (unsigned long)(uintptr_t)(obj + 29); }\n'
            + "\n".join(l for l in materialize.PAIR_BOUND if not l.startswith("__attribute__")) + "\n"
            'int main(void) { unsigned long long n; klee_make_symbolic(&n, sizeof n, "n");\n'
            '  vp_pair_bound(obj + 4, n);\n  klee_assert(n <= 25);\n  return 0; }\n')
    open(os.path.join(d, "pb.c"), "w").write(prog)
    subprocess.run(["clang-14", "-emit-llvm", "-c", "-g", "-O0", "-Xclang", "-disable-O0-optnone", "-I", kinc,
                    os.path.join(d, "pb.c"), "-o", os.path.join(d, "pb.bc")], check=True)
    out = os.path.join(d, "ko")
    subprocess.run([klee, f"--output-dir={out}", "--max-time=60", os.path.join(d, "pb.bc")], capture_output=True)
    errs = glob.glob(os.path.join(out, "*.err"))
    check("no path has n > 25 (29 - 4)", os.path.isdir(out) and not errs, [open(e).read()[:200] for e in errs])
else:
    print("  skip: no KLEE")

print("[3. the C3 lock]")
edited = h.replace("klee_assume(n <= (unsigned long long)(e - (unsigned long)(uintptr_t)p));", "(void)n;")
check("an edited vp_pair_bound is refused", any("vp_pair_bound differs" in m for m in hc.locked_check(h, edited, "scan")),
      hc.locked_check(h, edited, "scan"))
check("the draft's own passes", not any("vp_pair_bound" in m for m in hc.locked_check(h, h, "scan")))

print("[3b. the build's engine-symbol check]")
import engine                                                               # noqa: E402
check("vp_object_end is in the API a harness may name",
      "vp_object_end" in engine.SINK_API)
check("and vp_harness.h declares it", "vp_object_end" in open(os.path.join(L.CONTRACT_SYNTHESIS, "vp_harness.h")).read())

print("[4. the allocator check]")
bad = "extern unsigned char *pef_namebuf_end;\nvoid *bfd_alloc(void *abfd, unsigned long size)\n{\n    return pef_namebuf_end - size;\n}\n"
good = "#include <stdlib.h>\nvoid *bfd_alloc(void *abfd, unsigned long size)\n{\n    (void)abfd;\n    return malloc(size);\n}\n"
other = "unsigned char *name_of(void *abfd)\n{\n    return (unsigned char *)abfd + 4;\n}\n"
check("pef_namebuf_end - size is refused",
      any("bfd_alloc" in m and "pef_namebuf_end - size" in m for m in hc.alloc_standin_check(bad)),
      hc.alloc_standin_check(bad))
check("malloc(size) passes", not hc.alloc_standin_check(good), hc.alloc_standin_check(good))
check("a function that is no allocator is left alone", not hc.alloc_standin_check(other), hc.alloc_standin_check(other))

shutil.rmtree(d, ignore_errors=True)
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
