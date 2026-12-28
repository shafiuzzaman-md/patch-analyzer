#!/usr/bin/env python3
"""The native sink replay does not call F on an input the harness's setup excludes.

  Under KLEE a klee_assume false in the setup drops the path before the call. An excluded input can
  drive F far off the object and break the replay's heap, so the native replay records the exclusion
  and does not call F.

Needs clang-14 (skipped without it). Ends with ALL TESTS PASSED.
"""
import os, shutil, subprocess, sys, tempfile, types
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
sys.path.insert(0, L.CONTRACT_SYNTHESIS); import replaygen               # noqa: E402
RT = os.path.join(SRC, "runtime")

fails = []


def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name)
    if not ok:
        fails.append(f"{name}: {detail}")


HARNESS = r"""
#include <stdio.h>
#include <stdint.h>
void *vp_sink_object(void); void *vp_input(void); void klee_assume(uintptr_t);
int f(unsigned char *p);
static unsigned char *obj;
void vp_harness_setup(void) {
    obj = vp_sink_object();
    unsigned char *in = vp_input();
    obj[0] = in[0];
    klee_assume(obj[0] != 7);          /* the domain leaves 7 out */
}
int vp_harness_call(void) { return f(obj); }
int f_vul(unsigned char *p) { fprintf(stderr, "CALLED %d\n", p[0]); return 0; }
"""

if not shutil.which("clang-14"):
    print("  skip: no clang-14")
    print("\nALL TESTS PASSED")
    sys.exit(0)
t = types.SimpleNamespace(headers=[], ret="int", function="f", decl_params="unsigned char *p",
                          call_args="p")
d = tempfile.mkdtemp(prefix="vp_excl_")
open(f"{d}/replay.c", "w").write(replaygen.generate_sink(t))
open(f"{d}/h.c", "w").write(HARNESS)
b = subprocess.run(["clang-14", "-w", "-O0", "-DVP_SINK_OBJECT=1", "-DVP_N=1", "-DVP_S=1", "-DVP_RZ=8",
                    f"-I{RT}", f"-I{L.CONTRACT_SYNTHESIS}", f"{d}/replay.c", f"{d}/h.c",
                    f"{RT}/vp_probes.c", f"{RT}/vp_undolog.c", "-o", f"{d}/r"], capture_output=True, text=True)
check("the sink driver builds with a harness", b.returncode == 0, b.stderr[-600:])
if b.returncode == 0:
    r = subprocess.run([f"{d}/r"], input="07\n01\n", capture_output=True, text=True)
    recs = [ln.split() for ln in r.stdout.splitlines() if ln.strip()]
    check("both inputs are answered, the first as excluded",
          len(recs) == 2 and recs[0][5] == "1" and recs[1][5] == "0", r.stdout)
    check("F runs on the input in the domain only", "CALLED 1" in r.stderr and "CALLED 7" not in r.stderr,
          r.stderr[-300:])

print("\nALL TESTS PASSED" if not fails else "\nFAILURES:\n" + "\n".join(fails))
sys.exit(1 if fails else 0)
