#!/usr/bin/env python3
"""The C library's errno is pre-state the undo log records and restores.

  A function may set errno = 0 before a call such as strtol. errno is no carved region, so
  under a registered pre-state (the whitelist) the store is outside it. The store is logged,
  the run stays sound, and vp_restore puts the old value back. Any other untracked store
  stays unsound.

Needs a C compiler (clang-14 or cc). Ends with ALL TESTS PASSED.
"""
import os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
RT = os.path.join(os.path.dirname(HERE), "runtime")

fails = []


def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name)
    if not ok:
        fails.append(f"{name}: {detail}")


MAIN = r"""
#include <errno.h>
#include <stdio.h>
#include <stdint.h>
#include "vp_undolog.h"
void __sanitizer_cov_store4(uint32_t *a);
static int obj[4], other[4];
int main(void) {
    vp_track(obj, sizeof obj);
    errno = 34;
    vp_reset(); vp_arm();
    __sanitizer_cov_store4((uint32_t *)&errno); errno = 0;
    __sanitizer_cov_store4((uint32_t *)&obj[1]); obj[1] = 5;
    vp_disarm();
    int u1 = vp_unsound();
    vp_restore();
    printf("%d %d %d\n", u1, errno, obj[1]);
    vp_reset(); vp_arm();
    __sanitizer_cov_store4((uint32_t *)&other[0]); other[0] = 1;
    vp_disarm();
    printf("%d\n", vp_unsound());
    return 0;
}
"""

cc = shutil.which("clang-14") or shutil.which("cc")
if cc:
    d = tempfile.mkdtemp(prefix="vp_errno_")
    open(f"{d}/m.c", "w").write(MAIN)
    b = subprocess.run([cc, "-O0", f"-I{RT}", f"{d}/m.c", f"{RT}/vp_undolog.c", "-o", f"{d}/a"],
                       capture_output=True, text=True)
    run = subprocess.run([f"{d}/a"], capture_output=True, text=True) if b.returncode == 0 else None
    out = run.stdout.split() if run else []
    check("a store to errno in the window is logged, not unsound, and restored",
          out[:3] == ["0", "34", "0"], (b.stderr[-500:], out))
    check("a store to untracked memory is still unsound", out[3:] == ["1"], out)
else:
    print("  skip: no C compiler")

print("\nALL TESTS PASSED" if not fails else "\nFAILURES:\n" + "\n".join(fails))
sys.exit(1 if fails else 0)
