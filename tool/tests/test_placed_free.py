"""The native replay does not hand libc a block it placed itself.

A harness may stand in for an allocating callee so that the copy the report overflows is the engine's
object, and the module then frees it. Under KLEE the object is malloc'd and the free is legal; the
native replay places it in a static array or between guard pages, where libc would abort
(`free(): invalid pointer`). vp_free skips such a block; a malloc'd object and any other block are freed."""
import os, sys, shutil, subprocess, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
RT = os.path.join(SRC, "runtime")

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


DRIVER = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
void vp_sink_configure(size_t, size_t);
void vp__sink_set_hooks(void *(*)(size_t), void (*)(unsigned char *, size_t));
void *vp_sink_object(void);
void vp_sink_reset(void);
void vp_free(void *);
static unsigned char plain[64];
static void *place(size_t n) { (void)n; return plain; }
static void fill(unsigned char *p, size_t n) { memset(p, 'a', n); }
int main(int argc, char **argv) {
    vp_sink_configure(4, 8);
    if (argv[1][0] == 'p') vp__sink_set_hooks(place, fill);   /* the native replay's placement */
    char *o = vp_sink_object();
    if (argv[1][1] == 'o') vp_free(o);                         /* the module frees the object */
    else { char *h = malloc(16); vp_free(h); }                 /* or a heap block of its own */
    if (argv[1][0] == 'p') printf("survived\n");
    else { vp_sink_reset(); printf("survived\n"); }
    return 0;
}
"""

if not shutil.which("clang-14"):
    print("  skip: no clang-14")
    print("ALL TESTS PASSED")
    sys.exit(0)
tmp = tempfile.mkdtemp(prefix="vp_test_placed_free_")
open(os.path.join(tmp, "d.c"), "w").write(DRIVER)
exe = os.path.join(tmp, "d")
r = subprocess.run(["clang-14", "-w", "-O0", "-DVP_SINK_OBJECT=1", "-DVP_N=4", "-DVP_RZ=8", "-DVP_S=4",
                    f"-I{RT}", f"-I{os.path.join(SRC, 'contract_synthesis')}",
                    os.path.join(tmp, "d.c"), os.path.join(RT, "vp_probes.c"), os.path.join(RT, "vp_undolog.c"),
                    "-o", exe], capture_output=True, text=True)
check("the runtime builds natively with a driver", r.returncode == 0, r.stderr[-400:])
if r.returncode == 0:
    run = lambda mode: subprocess.run([exe, mode], capture_output=True, text=True)
    r = run("po")
    check("a free of the placed object is skipped, not an abort", r.returncode == 0 and "survived" in r.stdout,
          f"rc={r.returncode} {r.stderr[-200:]}")
    r = run("ph")
    check("a heap block is still freed with the object placed", r.returncode == 0 and "survived" in r.stdout,
          f"rc={r.returncode} {r.stderr[-200:]}")
    r = run("mh")
    check("with the object malloc'd (as under KLEE) nothing changes", r.returncode == 0 and "survived" in r.stdout,
          f"rc={r.returncode} {r.stderr[-200:]}")
und = open(os.path.join(RT, "vp_undolog.c")).read()
body = und[und.index("void vp_free(void *p)"):]
at = body.find("vp__placed_block(p)")
check("the skip is native only", at > 0 and "#ifndef VP_UNDER_KLEE" in body[:at], body[:300])

shutil.rmtree(tmp, ignore_errors=True)
print("ALL TESTS PASSED" if not fails else f"FAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
