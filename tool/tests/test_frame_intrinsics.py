#!/usr/bin/env python3
"""A variadic function's va_start and va_end do not leave the module (probes.module_escapes): they act on
the calling frame's va_list, which KLEE implements and the undo log need not see.
Checked on a compiled module: no escape for va_start, va_copy or va_end; an unlisted intrinsic and a
declared-only callee still escape. Needs clang-14 (the image). Ends with ALL TESTS PASSED."""
import os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), SRC]
import probes, engine                                                      # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:600]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


d = tempfile.mkdtemp(prefix="vp_test_va_", dir=os.environ.get("TMPDIR"))
C = """#include <stdarg.h>
int ext(int);
int sum(int n, ...)
{
    va_list ap, cp;
    int s = 0;
    va_start(ap, n);
    va_copy(cp, ap);
    for (int i = 0; i < n; i++) s += va_arg(ap, int);
    va_end(cp);
    va_end(ap);
    return s + ext(s);
}
"""
open(os.path.join(d, "m.c"), "w").write(C)
subprocess.run(["clang-14", "-O0", "-g", "-S", "-emit-llvm", engine.SANCOV, os.path.join(d, "m.c"), "-o",
                os.path.join(d, "m.ll")], check=True)
ll = open(os.path.join(d, "m.ll")).read()
esc, _ = probes.module_escapes(ll)
names = [e[0] for e in esc]
check("the module calls va_start, va_copy and va_end", all(f"llvm.va_{x}" in ll for x in ("start", "copy", "end")))
check("none of them escapes", not any("llvm.va_" in n for n in names), names)
syn = "define i32 @g() {\n  call void @llvm.vp.unlisted.intrinsic(i8* null)\n  ret i32 0\n}\n"
check("an unlisted intrinsic still escapes", any("llvm.vp.unlisted" in e[0] for e in probes.module_escapes(syn)[0]),
      probes.module_escapes(syn))
check("the declared-only callee ext still escapes", any("ext" in n for n in names) or any("ext" in e[1] for e in esc), esc)
shutil.rmtree(d, ignore_errors=True)
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
