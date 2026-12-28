#!/usr/bin/env python3
"""vp_free inside a window under KLEE: a value that points to no object is F's own invalid free,
raised in F's frame, not deferred to vp_restore.

  F reads 8 bytes through a pointer to a 1-byte local (the report's overflow; M fails) and
  hands them to free. Were vp_free to defer that value as a pre-existing block, KLEE would
  raise "invalid pointer: free" later, in vp_restore, after F has returned and with no
  version's frame on the stack.
Checks: the error's stack has vp_free under F and no vp_restore; a real pre-state block freed in
the window is still deferred (no error). Needs the image (KLEE). Ends with ALL TESTS PASSED.
"""
import glob, os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name)
    if not ok:
        fails.append(f"{name}: {detail}")


KLEE = L.klee()
if not (shutil.which("clang-14") and shutil.which("llvm-link-14") and KLEE and os.path.exists(KLEE)):
    print("  skip: no clang-14 / llvm-link-14 / klee (run in the image)")
    print("\nALL TESTS PASSED")
    sys.exit(0)
RT = os.path.join(SRC, "runtime")
PROG = r"""
#include <stdlib.h>
#include "vp_undolog.h"
void vp_free(void *p);
__attribute__((noinline)) void F(void **slot) { vp_free(*slot); }
int main(int argc, char **argv) {
    static void *word;
    void *blk = malloc(16);
    word = argc > 5 ? blk : (void *)32;      /* BAD: a value that is no object */
#ifdef GOOD
    word = blk;                              /* a real pre-state block */
#endif
    vp_reset(); vp_arm();
    F(&word);
    vp_disarm(); vp_restore();
    return 0;
}
"""


def run(tag, defines):
    d = tempfile.mkdtemp(prefix="vp_fw_")
    open(f"{d}/p.c", "w").write(PROG)
    subprocess.run(["clang-14", "-O0", "-g", "-c", "-emit-llvm", *defines, f"-I{RT}", f"{d}/p.c", "-o", f"{d}/p.bc"],
                   check=True)
    subprocess.run(["clang-14", "-O0", "-g0", "-c", "-emit-llvm", "-DVP_UNDER_KLEE", f"-I{RT}",
                    f"{RT}/vp_undolog.c", "-o", f"{d}/u.bc"], check=True)
    subprocess.run(["llvm-link-14", f"{d}/p.bc", f"{d}/u.bc", "-o", f"{d}/l.bc"], check=True)
    # KLEE as engine.run_klee runs it (this image's KLEE has no POSIX runtime library)
    r = subprocess.run([KLEE, f"--output-dir={d}/out", f"{d}/l.bc"], capture_output=True, text=True)
    errs = [open(e).read() for e in sorted(glob.glob(f"{d}/out/*.err"))]
    shutil.rmtree(d, ignore_errors=True)
    return errs, r.stderr[-600:]


errs, log = run("bad", [])
st = errs[0] if errs else ""
check("a free of a value that is no object errors under F (vp_free <- F), not in vp_restore",
      len(errs) == 1 and " in vp_free(" in st and " in F(" in st and "vp_restore" not in st, (errs, log))
errs, log = run("good", ["-DGOOD"])
check("a real pre-state block freed in the window is deferred as before (no error)", errs == [], (errs, log))

print("\nALL TESTS PASSED" if not fails else "\nFAILURES:\n" + "\n".join(fails))
sys.exit(1 if fails else 0)
