#!/usr/bin/env python3
"""A bulk copy through the module's own stand-ins (shim_memcpy, shim_memmove, shim_memset) is checked at
the call: a range wholly outside the target object's block, through a pointer based on the object, fails M;
a range that meets the block, an unbased pointer, or a module without such calls is left alone.
Host only (python3, gcc). Ends with ALL TESTS PASSED."""
import os, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common")]
import probes                                                        # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:600]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


IR = """declare void @use(i8*)
define dso_local i32 @parse(i8* noundef %buf, i32 noundef %len) #0 {
entry:
  %buf.addr = alloca i8*, align 8
  store i8* %buf, i8** %buf.addr, align 8
  %0 = load i8*, i8** %buf.addr, align 8
  %add.ptr = getelementptr inbounds i8, i8* %0, i64 4098
  %n = zext i32 %len to i64
  %call = call i8* @shim_memmove(i8* noundef %0, i8* noundef %add.ptr, i64 noundef %n), !dbg !13
  %call2 = call i8* @shim_memset(i8* noundef %add.ptr, i32 noundef 0, i64 noundef %n)
  call void @llvm.memcpy.p0i8.p0i8.i64(i8* align 1 %0, i8* align 1 %add.ptr, i64 %n, i1 false)
  ret i32 0
}
define internal i8* @shim_memmove(i8* noundef %0, i8* noundef %1, i64 noundef %2) #0 {
  ret i8* %0
}
define internal i8* @shim_memset(i8* noundef %0, i32 noundef %1, i64 noundef %2) #0 {
  ret i8* %0
}
declare void @llvm.memcpy.p0i8.p0i8.i64(i8*, i8*, i64, i1)
"""

print("[the stand-in's ranges are checked at the call]")
out, n_bulk, k = probes.interpose_bulk_memory_checked(IR, 0)
lines = out.split("\n")
far = [i for i, l in enumerate(lines) if "call void @vp_bound_check_far(" in l]
check("shim_memmove: the source and the destination are checked, shim_memset: the destination", len(far) == 3, far)
mm = next((i for i, l in enumerate(lines) if "@shim_memmove(i8* noundef %0, i8* noundef %add.ptr" in l), -1)
check("the checks come before the call", far and far[0] < mm and far[1] < mm, (far, mm))
check("the source's check names its base, the loaded buf", far and "call void @vp_base(" in lines[far[0] - 1]
      and "%0" in lines[far[0] - 2], lines[far[0] - 2: far[0] + 1] if far else "")
check("the check carries the call's length", far and "i64 %n)" in lines[far[0]], lines[far[0]] if far else "")
check("the far check is declared", "declare void @vp_bound_check_far(i32, i8*, i64)" in out)
check("the intrinsic memcpy keeps its range checks", out.count("call void @vp_bound_check_range(") == 2)
plain = IR.replace("@shim_memmove(i8* noundef %0, i8* noundef %add.ptr, i64 noundef %n), !dbg !13",
                   "@use(i8* noundef %0)").replace(
    "  %call2 = call i8* @shim_memset(i8* noundef %add.ptr, i32 noundef 0, i64 noundef %n)\n", "")
out2, _, _ = probes.interpose_bulk_memory_checked(plain, 0)
check("a module without stand-in calls gets no far check and no declaration of it",
      "vp_bound_check_far" not in out2)

print("[the runtime: only a range wholly outside the block, based on the object, fails M]")
C = r"""
#include <stdio.h>
#include <stdint.h>
#include <stddef.h>
void  vp_sink_configure(size_t n, size_t rz);
void *vp_sink_object(void);
void  vp_probe_running(int variant);
void  vp_probe_clear_viol(void);
int   vp_probe_viol(int variant);
void  vp_base(const void *b);
void  vp_bound_check_far(int variant, const void *addr, uint64_t len);
static unsigned char other[64];
int main(void) {
    vp_sink_configure(184, 8);
    unsigned char *o = vp_sink_object();
    vp_probe_running(0);
    vp_probe_clear_viol(); vp_base(o + 1); vp_bound_check_far(0, o + 4099, 4294963381ULL);
    printf("far_based %d\n", vp_probe_viol(0));
    vp_probe_clear_viol(); vp_base(o); vp_bound_check_far(0, o - 5000, 16);
    printf("far_left_based %d\n", vp_probe_viol(0));
    vp_probe_clear_viol(); vp_bound_check_far(0, o + 4099, 16);
    printf("far_unbased %d\n", vp_probe_viol(0));
    vp_probe_clear_viol(); vp_base(other); vp_bound_check_far(0, other + 32, 4096);
    printf("other_object %d\n", vp_probe_viol(0));
    vp_probe_clear_viol(); vp_base(o + 1); vp_bound_check_far(0, o + 10, 300);
    printf("meets_block %d\n", vp_probe_viol(0));
    vp_probe_clear_viol(); vp_base(o + 1); vp_bound_check_far(0, o + 4099, 0);
    printf("zero_length %d\n", vp_probe_viol(0));
    return 0;
}
"""
with tempfile.TemporaryDirectory() as td:
    open(os.path.join(td, "t.c"), "w").write(C)
    exe = os.path.join(td, "t")
    b = subprocess.run(["gcc", "-O0", "-DVP_SINK_OBJECT", "-o", exe, os.path.join(td, "t.c"),
                        os.path.join(SRC, "runtime", "vp_probes.c")], capture_output=True, text=True)
    check("the runtime builds with the far check", b.returncode == 0, b.stderr[-800:])
    got = {}
    if b.returncode == 0:
        r = subprocess.run([exe], capture_output=True, text=True, timeout=60)
        got = dict(l.split() for l in r.stdout.split("\n") if l.strip())
    check("a range wholly past the block, based on the object (arvo-style 4099 + 2^32), fails M", got.get("far_based") == "1", got)
    check("a range wholly before the block, based on the object, fails M", got.get("far_left_based") == "1", got)
    check("a range with no named base is left to the gate", got.get("far_unbased") == "0", got)
    check("a range based on another object is not M's", got.get("other_object") == "0", got)
    check("a range that meets the block is left to the stand-in's byte checks", got.get("meets_block") == "0", got)
    check("a zero-length call checks nothing", got.get("zero_length") == "0", got)

print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
