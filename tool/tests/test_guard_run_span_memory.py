#!/usr/bin/env python3
"""A guard run ends at an access that leaves the object's allocation into the span's own memory.

  F indexes the engine's object with a value from the input, then its own nextcode[] with the same value.
  With index 523 the guard run whose object starts its span finds mapped memory there and no guard answers.
  vp_onleave ends that run without a fault, so it does not go on past the access where the symbolic run ends
  and write into the driver's frames; the guard run of the other placement answers for the access.
  Where F overfills a local of its own and returns through an overwritten frame, the frames are read under a
  jump of their own (vp_frames), so a fault in backtrace() does not end the driver.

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


# An index from the input into the object, then the same index into a local of F
HARNESS = r"""
#include <stdio.h>
#include <stdlib.h>
#include <stddef.h>
#include <stdint.h>
void *vp_sink_object(void); void vp_base(const void *); void vp_bound_check(int, const void *, uint64_t);
void vp_bound_check_range(int, const void *, uint64_t);
int f(unsigned char *p);
static unsigned char *obj;
void vp_harness_setup(void) { obj = vp_sink_object(); }
int vp_harness_call(void) { return f(obj); }
int f_vul(unsigned char *p) {
    volatile unsigned int nextcode[16];
    unsigned int idx = p[0] | (unsigned int)p[1] << 8;
    unsigned char *q = p[2] == 1 ? p - idx : p + idx;
    vp_base(p); vp_bound_check(7, q, 1);
    (*q)++;
    if (p[2] == 2) {                            /* from the redzone across the allocation's end */
        vp_base(p); vp_bound_check_range(7, p + 38, 4);
        fprintf(stderr, "STRADDLE %08x\n", *(volatile unsigned int *)(p + 38));
    }
    fprintf(stderr, "WENT ON %02x%02x%02x\n", p[0], p[1], p[2]);
    if (idx >= 16 && p[2] != 2) nextcode[idx]++;
    if (p[2] == 3) {                            /* F overwrites its own frame and returns through it */
        volatile unsigned long *ra = (volatile unsigned long *)__builtin_frame_address(0);
        ra[0] = 0x9681100096810ul; ra[1] = 0x9681100096810ul;
    }
    return 0;
}
"""

src = replaygen.generate_sink(types.SimpleNamespace(headers=[], ret="int", function="f",
                                                    decl_params="unsigned char *p", call_args="p"))
print("[vp_onleave: a guard run goes on only where a guard answers]")
hook = src[src.index("static void vp_onleave"):src.index("#endif", src.index("static void vp_onleave"))]
check("the hook reads the allocation", "vp_sink_info(&o, &n, &b, &e);" in hook)
check("and lets a straddle through only into the trailing guard", "hi >= d + vp_span" in hook)
check("an address in the span off the allocation ends the run with no fault",
      "x >= d + vp_span" in hook and hook.count("siglongjmp(vp_jb, 3);") == 2, hook)
check("an address off the mapping is still a fault off the object", hook.count("siglongjmp(vp_jb, 1);") == 1)
check("the frames at a fault are read under their own jump", src.count("backtrace(vp_bt, 32)") == 1
      and "if (vp_bt_live) { vp_bt_live = 0; siglongjmp(vp_bt_jb, 1); }" in src and src.count("vp_frames();") == 2)

if not shutil.which("clang-14"):
    print("  skip: no clang-14")
    print("\nALL TESTS PASSED" if not fails else "\nFAILURES:\n" + "\n".join(fails))
    sys.exit(1 if fails else 0)
d = tempfile.mkdtemp(prefix="vp_guard_run_span_memory_")
open(f"{d}/replay.c", "w").write(src)
open(f"{d}/h.c", "w").write(HARNESS)
b = subprocess.run(["clang-14", "-w", "-O0", "-g", "-no-pie", "-DVP_SINK_OBJECT=1", "-DVP_N=3", "-DVP_S=32",
                    "-DVP_RZ=8", f"-I{RT}", f"-I{L.CONTRACT_SYNTHESIS}", f"{d}/replay.c", f"{d}/h.c",
                    f"{RT}/vp_probes.c", f"{RT}/vp_undolog.c", "-o", f"{d}/r"], capture_output=True, text=True)
check("the sink driver builds with the harness", b.returncode == 0, b.stderr[-600:])
if b.returncode == 0:
    #         in the object, past it into the span, past the span, before it into the span, a straddle,
    #         a return through an overwritten frame, clean
    INPUTS = ["050000", "0b0200", "881300", "640001", "050002", "050003", "060000"]
    r = subprocess.run([f"{d}/r"], input="".join(x + "\n" for x in INPUTS), capture_output=True, text=True, timeout=120)
    recs = [ln.split() for ln in r.stdout.splitlines() if ln.strip()]
    check("the driver answers every input and exits cleanly", r.returncode == 0 and len(recs) == len(INPUTS),
          f"rc={r.returncode} {r.stdout[-300:]} {r.stderr[-300:]}")
    on = [ln.split()[2] for ln in r.stderr.splitlines() if ln.startswith("WENT ON")]
    if len(recs) == len(INPUTS):
        inobj, span, far, under, straddle, smashed, clean = recs
        check("an access in the object: no violation, no fault, all three runs return",
              inobj[:2] == ["0", "0"] and on.count("050000") == 3, (inobj, on))
        check("index 523: M fails at offset 523 and the guard run faults at the object",
              span[0] == "1" and span[1] == "1" and span[2] == "523" and span[7] == "1", span)
        check("and no run goes on past it", on.count("0b0200") == 0, on)
        check("index 5000, past the span: the same answer, no run goes on",
              far[0] == "1" and far[1] == "1" and far[7] == "1" and on.count("881300") == 0, (far, on))
        check("100 bytes before the object, in the span of the other placement: the same answer",
              under[0] == "1" and under[1] == "1" and under[7] == "1" and on.count("640001") == 0, (under, on))
        check("an access from inside the allocation across its end still faults at the guard",
              straddle[0] == "1" and straddle[1] == "1" and straddle[7] == "1", straddle)
        check("and no run performs it", on.count("050002") == 0 and "STRADDLE" not in r.stderr, on)
        check("a return through an overwritten frame is a fault off the object, with no frames, and no violation",
              smashed[0] == "0" and smashed[1] == "1" and smashed[7] == "0" and smashed[8] == "bt=", smashed)
        check("the input after them is clean", clean[:2] == ["0", "0"] and on.count("060000") == 3, (clean, on))
shutil.rmtree(d, ignore_errors=True)

print("\nALL TESTS PASSED" if not fails else "\nFAILURES:\n" + "\n".join(fails))
sys.exit(1 if fails else 0)
