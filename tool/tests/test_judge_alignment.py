#!/usr/bin/env python3
"""What the two versions of a judge share must be the same for both.

1. own_harness.poc_input: the own-harness check replays the PoC run's input. Under C (the impact extension) it is
   C_vul's PoC with the impact deltas left at zero, not C's own "poc", a witness its derivation searched for with
   arbitrary deltas.
2. engine.paired_symbolic: shared code that calls klee_make_symbolic (an agent stand-in in closure.h) calls
   vp_make_symbolic, which pairs the versions' values by name and call number.
3. havoc arguments: a pointee's pointer words compare by null-ness only, since each version allocates its own
   blocks. havoc.shape gives the offsets, havoc.body emits vp_hv_arg_ptrwords, and
   vp_havoc.c's comparison uses them (a native build of the runtime with stand-ins for KLEE's calls).

Needs a C compiler (clang-14 in the image). Ends with ALL TESTS PASSED.
"""
import json, os, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
TMP = tempfile.mkdtemp(prefix="vp_test_judgealign_")
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "differential_analysis"), SRC]
fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:600]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


# 1. the PoC input of a contract
import own_harness                                                      # noqa: E402
cv = {"poc": {"bytes": [0x88, 0x20]}}
json.dump(cv, open(os.path.join(TMP, "contract_t_N2_sink.json"), "w"))
c = {"poc": {"bytes": [0x61, 0x61] + [0xff] * 14, "searched": {"found": True}},
     "impact_extension": {"extends": "contract_t_N2_sink.json"}}
cp = os.path.join(TMP, "contract_t_N2_sink_impact_patched.json")
check("1. under C: C_vul's PoC (the deltas left at zero), not C's searched witness",
      own_harness.poc_input(c, cp, "C") == [0x88, 0x20], own_harness.poc_input(c, cp, "C"))
check("   under C_vul: its own PoC", own_harness.poc_input(cv, os.path.join(TMP, "x.json"), "C_vul") == [0x88, 0x20])
check("   C_vul's contract missing: C's own, as before",
      own_harness.poc_input(dict(c, impact_extension={"extends": "nope.json"}), cp, "C") == c["poc"]["bytes"])

# 2. shared klee_make_symbolic made paired
import engine                                                           # noqa: E402
LL = """define internal i64 @find_tag(i8* %p) {
  call void @klee_make_symbolic(i8* noundef bitcast (i64* @off to i8*), i64 noundef 8, i8* noundef getelementptr ([4 x i8], [4 x i8]* @.n, i64 0, i64 0))
  ret i64 0
}
declare void @klee_make_symbolic(i8* noundef, i64 noundef, i8* noundef)
"""
out = engine.paired_symbolic(LL)
check("2. the call goes through vp_make_symbolic, declared", "call void @vp_make_symbolic(" in out
      and "call void @klee_make_symbolic(" not in out and "declare void @vp_make_symbolic(" in out, out)
check("   a module without it is unchanged", engine.paired_symbolic("define i32 @f() {\n  ret i32 0\n}\n")
      == "define i32 @f() {\n  ret i32 0\n}\n")

# 3. havoc: pointer words by null-ness
import havoc                                                            # noqa: E402
TY = "%struct.S = type { i64, i8*, i64 }\n"
shp = havoc.shape(TY, "void", ["%struct.S*"])
cmp_ = shp["args"][0][0]
check("3. shape: the pointee's pointer-word offsets", cmp_[0] == "mem" and cmp_[1] == 24 and tuple(cmp_[2]) == (8,), cmp_)
lines, glob = havoc.body("void", ["%struct.S*"], 7, shp, "t0")
check("   body: vp_hv_arg_ptrwords after vp_hv_arg_mem", any("@vp_hv_arg_ptrwords(" in l for l in lines)
      and any("[1 x i64] [i64 8]" in g for g in glob), (lines, glob))
cc = shutil.which("clang-14") or shutil.which("gcc") or shutil.which("cc")
if not cc:
    print("  (no C compiler: the runtime check skipped)")
else:
    T = os.path.join(TMP, "t.c")
    open(T, "w").write(r"""#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static int cur_v; static unsigned char fill = 1;
void klee_make_symbolic(void *a, size_t n, const char *nm) { (void)nm; memset(a, fill++, n); }
void klee_assume(uintptr_t c) { (void)c; }
void klee_print_expr(const char *m, ...) { (void)m; }
void *vp_malloc(size_t n) { return malloc(n); }
void *vp_memcpy(void *d, const void *s, size_t n) { return memcpy(d, s, n); }
int vp__variant_running(void) { return cur_v; }
void (*vp__hs_hook)(void *p, size_t n, const char *name);
void vp_hv_begin(int key); void vp_hv_arg_mem(int k, const void *p, uint64_t n);
void vp_hv_arg_ptrwords(const uint64_t *offs, int n); uint64_t vp_hv_word(int slot);
struct S { long a; void *p; long b; };
static const uint64_t W[] = {8};
static uint64_t call(int v, struct S *s, int words) {
    cur_v = v; vp_hv_begin(7); vp_hv_arg_mem(0, s, sizeof *s); if (words) vp_hv_arg_ptrwords(W, 1); return vp_hv_word(0);
}
int main(void) {
    int x, y;
    struct S s0 = {1, &x, 2}, s1 = {1, &y, 2}, s2 = {1, &y, 3}, s3 = {1, 0, 2};
    uint64_t a = call(0, &s0, 1), b = call(1, &s1, 1);
    printf("ptr differs, words masked: %s\n", a == b ? "shared" : "own");
    uint64_t c = call(0, &s0, 1), d = call(1, &s2, 1);
    printf("data differs: %s\n", c == d ? "shared" : "own");
    uint64_t e = call(0, &s0, 1), f = call(1, &s3, 1);
    printf("null vs non-null: %s\n", e == f ? "shared" : "own");
    uint64_t g = call(0, &s0, 0), h = call(1, &s1, 0);
    printf("ptr differs, no mask: %s\n", g == h ? "shared" : "own");
    return 0;
}
""")
    b = os.path.join(TMP, "t")
    r = subprocess.run([cc, "-w", T, os.path.join(SRC, "runtime", "vp_havoc.c"), "-o", b], capture_output=True, text=True)
    check("   the runtime builds with the check's stand-ins", r.returncode == 0, r.stderr[-400:])
    if r.returncode == 0:
        got = subprocess.run([b], capture_output=True, text=True).stdout
        check("   pointers differ, masked: the versions share the havoc object", "ptr differs, words masked: shared" in got, got)
        check("   other bytes differ: each its own", "data differs: own" in got, got)
        check("   null against non-null: each its own", "null vs non-null: own" in got, got)
        check("   unmasked, as before: each its own", "ptr differs, no mask: own" in got, got)

print()
if fails:
    print(f"{len(fails)} FAILED: {fails}")
    sys.exit(1)
print("ALL TESTS PASSED")
