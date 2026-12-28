#!/usr/bin/env python3
"""A memory intrinsic clang emits with no debug location takes its neighbour's (probes.dbg_for_mem_intrinsics). A coerced { i64, i48 } struct return is copied by llvm.memcpy with no !dbg; KLEE lowers it to a
call of its own memcpy, and LLVM's verifier refuses such a module. Checked on hand-made IR: the location is the nearest one
before the call; a call that has one is left alone; and with KLEE's memcpy linked in and the intrinsic lowered as a call,
llvm's verifier reports the original (as KLEE's abort does) and not the fixed module. Needs clang-14 and opt-14 (the image). Ends with
ALL TESTS PASSED."""
import os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), SRC]
import probes                                                               # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:500]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


IR = """target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-f80:128-n8:16:32:64-S128"
target triple = "x86_64-pc-linux-gnu"
define dso_local void @f(i8* %d, i8* %s) !dbg !7 {
  %x = load i8, i8* %s, align 1, !dbg !10
  call void @llvm.memcpy.p0i8.p0i8.i64(i8* align 1 %d, i8* align 1 %s, i64 14, i1 false)
  call void @llvm.memcpy.p0i8.p0i8.i64(i8* align 1 %d, i8* align 1 %s, i64 2, i1 false), !dbg !11
  ret void, !dbg !11
}
declare void @llvm.memcpy.p0i8.p0i8.i64(i8* noalias nocapture writeonly, i8* noalias nocapture readonly, i64, i1 immarg)
define dso_local i8* @memcpy(i8* %d, i8* %s, i64 %n) !dbg !12 {
  ret i8* %d, !dbg !13
}
!llvm.dbg.cu = !{!0}
!llvm.module.flags = !{!3, !4}
!0 = distinct !DICompileUnit(language: DW_LANG_C99, file: !1, producer: "t", isOptimized: false, runtimeVersion: 0, emissionKind: FullDebug)
!1 = !DIFile(filename: "t.c", directory: "/tmp")
!3 = !{i32 7, !"Dwarf Version", i32 4}
!4 = !{i32 2, !"Debug Info Version", i32 3}
!7 = distinct !DISubprogram(name: "f", scope: !1, file: !1, line: 1, type: !8, scopeLine: 1, spFlags: DISPFlagDefinition, unit: !0)
!8 = !DISubroutineType(types: !9)
!9 = !{null}
!10 = !DILocation(line: 2, column: 3, scope: !7)
!11 = !DILocation(line: 3, column: 3, scope: !7)
!12 = distinct !DISubprogram(name: "memcpy", scope: !1, file: !1, line: 9, type: !8, scopeLine: 9, spFlags: DISPFlagDefinition, unit: !0)
!13 = !DILocation(line: 9, column: 3, scope: !12)
"""
fixed, n = probes.dbg_for_mem_intrinsics(IR)
check("one call fixed", n == 1, n)
check("with the location before it (!10)", "i64 14, i1 false), !dbg !10" in fixed, fixed[:600])
check("the call that had one keeps it", "i64 2, i1 false), !dbg !11" in fixed)
opt = shutil.which("opt-14")
if opt:
    d = tempfile.mkdtemp(prefix="vp_test_mdbg_", dir=os.environ.get("TMPDIR"))
    lower = lambda s: s.replace("call void @llvm.memcpy.p0i8.p0i8.i64(i8* align 1 %d, i8* align 1 %s, i64 14, i1 false)",
                                "%r = call i8* @memcpy(i8* %d, i8* %s, i64 14)")
    for name, text in (("orig", IR), ("fixed", fixed)):
        open(os.path.join(d, name + ".ll"), "w").write(lower(text))
    ro = subprocess.run([opt, "-verify", "-disable-output", os.path.join(d, "orig.ll")], capture_output=True, text=True)
    rf = subprocess.run([opt, "-verify", "-disable-output", os.path.join(d, "fixed.ll")], capture_output=True, text=True)
    check("the verifier reports the original once lowered (KLEE aborts on it)", "must have a !dbg location" in ro.stderr,
          ro.stderr[:300])
    check("and not the fixed one", "!dbg location" not in rf.stderr and rf.returncode == 0, rf.stderr[:300])
    shutil.rmtree(d, ignore_errors=True)
else:
    print("  skip: no opt-14")
# every -g module of the link gets it, not only the variant: the wrapper and the instrumented harness too
esrc = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "common", "engine.py")).read()
check("the wrapper's IR is given locations", "probes.dbg_for_mem_intrinsics(read_text(wll))" in esrc)
check("the instrumented harness's IR is given locations", "probes.dbg_for_mem_intrinsics(read_text(hll))" in esrc)
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
