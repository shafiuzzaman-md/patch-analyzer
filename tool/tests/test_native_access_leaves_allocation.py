#!/usr/bin/env python3
"""Natively, an access based on the engine's object that leaves its allocation ends the run, as it ends
the path under KLEE (vp__violation, vpm.err), instead of being performed.

  A replayed return of 2^64-33 from a strlen stand-in makes F's memmove copy backward from
  inside the object. Performed natively, the copy would run down through the driver's .bss (vp_jb_live, vp_jb
  and the GOT) and kill the replay. The plain run (mode 0) stops at the first store
  that leaves the allocation, M having failed there; a guard run stops one only off the object's mapping and
  guard spans, as a fault off the object, and lets the guards answer for the rest.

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


# F as the instrumentation leaves it: each store checked against M, based on the pointer it is made through
HARNESS = r"""
#include <stdio.h>
#include <stddef.h>
#include <stdint.h>
void *vp_sink_object(void); void vp_base(const void *); void vp_bound_check_w(int, const void *, uint64_t);
int f(unsigned char *p);
static unsigned char *obj;
void vp_harness_setup(void) { obj = vp_sink_object(); }
int vp_harness_call(void) { return f(obj); }
int f_vul(unsigned char *p) {
    if (p[0] == 0xFE) {                         /* a store 2^40 bytes past the object: off any mapping of it */
        unsigned char *q = p + ((size_t)1 << 40);
        vp_base(p); vp_bound_check_w(7, q, 1);
        *q = 1;
    }
    /* the memmove: a backward byte copy inside the object, its length 2^64-32 where the input says so */
    size_t n = p[0] == 0xFF ? (size_t)-32 : 4;
    unsigned char *d = p + 20, *s = p + 16;
    for (size_t i = n; i > 0; i--) {
        vp_base(d); vp_bound_check_w(7, d + i - 1, 1);
        d[i - 1] = s[i - 1];
    }
    fprintf(stderr, "RETURNED %02x\n", p[0]);
    return 0;
}
"""

src = replaygen.generate_sink(types.SimpleNamespace(headers=[], ret="int", function="f",
                                                    decl_params="unsigned char *p", call_args="p"))
asan_main, plain_main = src.split("#ifdef VP_ASAN\n/* The harness validation", 1)[1].split("#else", 1)
print("[the driver arms the stop for its own runs, never under the sanitizer]")
check("the native driver arms vp_onleave", "vp_leave_arm(vp_onleave);" in plain_main)
check("the sanitizer's driver does not", "vp_leave_arm" not in asan_main)
probes = open(os.path.join(RT, "vp_probes.c")).read()
body = probes[probes.index("static void vp__violation"):]
body = body[:body.index("\n}\n")]
check("natively, vp__violation hands an access that leaves the allocation to the driver's stop",
      "if (leaves && vp__leave_hook) vp__leave_hook(a);" in body)

if not shutil.which("clang-14"):
    print("  skip: no clang-14")
    print("\nALL TESTS PASSED" if not fails else "\nFAILURES:\n" + "\n".join(fails))
    sys.exit(1 if fails else 0)
d = tempfile.mkdtemp(prefix="vp_native_access_leaves_allocation_")
open(f"{d}/replay.c", "w").write(src)
open(f"{d}/h.c", "w").write(HARNESS)
b = subprocess.run(["clang-14", "-w", "-O0", "-g", "-no-pie", "-DVP_SINK_OBJECT=1", "-DVP_N=1", "-DVP_S=32",
                    "-DVP_RZ=8", f"-I{RT}", f"-I{L.CONTRACT_SYNTHESIS}", f"{d}/replay.c", f"{d}/h.c",
                    f"{RT}/vp_probes.c", f"{RT}/vp_undolog.c", "-o", f"{d}/r"], capture_output=True, text=True)
check("the sink driver builds with the harness", b.returncode == 0, b.stderr[-600:])
if b.returncode == 0:
    print("[a backward copy of 2^64-32 bytes from inside the object, between inputs that stay inside it]")
    r = subprocess.run([f"{d}/r"], input="01\nff\n02\nfe\n03\n", capture_output=True, text=True, timeout=120)
    recs = [ln.split() for ln in r.stdout.splitlines() if ln.strip()]
    check("the driver answers every input and exits cleanly", r.returncode == 0 and len(recs) == 5,
          f"rc={r.returncode} {r.stdout[-300:]}")
    if len(recs) == 5:
        ff, fe = recs[1], recs[3]
        check("M fails on the copy, at its first store: 13 bytes before the object",
              ff[0] == "1" and ff[2] == "-13", ff)
        check("the guards answer for the copy: a fault at the object", ff[1] == "1" and ff[7] == "1", ff)
        check("the store off the object's mapping fails M and is a fault off the object",
              fe[0] == "1" and fe[2] == str(1 << 40) and fe[1] == "1" and fe[7] == "0", fe)
        check("the inputs inside the object stay clean, before and after the copy",
              all(x[0] == "0" and x[1] == "0" for x in (recs[0], recs[2], recs[4])), recs)
    ret = [ln for ln in r.stderr.splitlines() if ln.startswith("RETURNED")]
    check("F returns on the clean inputs in all three runs, and never after a store that left the allocation",
          ret == ["RETURNED 01"] * 3 + ["RETURNED 02"] * 3 + ["RETURNED 03"] * 3, ret)
shutil.rmtree(d, ignore_errors=True)

print("\nALL TESTS PASSED" if not fails else "\nFAILURES:\n" + "\n".join(fails))
sys.exit(1 if fails else 0)
