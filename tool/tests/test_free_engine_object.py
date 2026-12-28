#!/usr/bin/env python3
"""F freeing the engine's object is a no-op, under KLEE as natively.

  F may end with a free of the engine's object, for instance where a replayed realloc
  returns it. A free of the object's interior pointer deferred to vp_restore would end the
  path in KLEE's "memory error: invalid pointer: free" after F returned, and the path's
  record (and its violation) would be lost. Every block the engine pinned is spared, under
  KLEE as in the native replay's placement (vp__placed_block). A pre-existing block that is
  not the engine's is still freed at restore.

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
#include <stdio.h>
#include <stdlib.h>
#include "vp_undolog.h"
void vp_free(void *p);
int main(void) {
    unsigned char *obj = malloc(64), *other = malloc(16);
    vp__pin(obj, 64);                  /* the engine's object, 8 bytes of redzone first */
    vp_track(other, 16);
    vp_reset(); vp_arm();
    vp_free(obj + 8);                  /* F frees the buffer it was handed */
    vp_free(other);                    /* a pre-existing block: deferred */
    vp_disarm();
    vp_restore();                      /* frees `other`, never the object */
    obj[8] = 1;
    printf("ok %d\n", obj[8]);
    return 0;
}
"""

cc = shutil.which("clang-14") or shutil.which("cc")
if cc:
    d = tempfile.mkdtemp(prefix="vp_free_")
    open(f"{d}/m.c", "w").write(MAIN)
    b = subprocess.run([cc, "-O0", "-DVP_SINK_OBJECT=1", f"-I{RT}", f"{d}/m.c", f"{RT}/vp_undolog.c",
                        "-o", f"{d}/a"], capture_output=True, text=True)
    run = subprocess.run([f"{d}/a"], capture_output=True, text=True) if b.returncode == 0 else None
    check("the engine's object survives F's free and the restore",
          run is not None and run.returncode == 0 and run.stdout.strip() == "ok 1",
          (b.stderr[-500:], run and (run.returncode, run.stdout, run.stderr[-200:])))
else:
    print("  skip: no C compiler")

print("\nALL TESTS PASSED" if not fails else "\nFAILURES:\n" + "\n".join(fails))
sys.exit(1 if fails else 0)
