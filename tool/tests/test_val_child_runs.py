#!/usr/bin/env python3
"""Where the native driver stops, VAL runs it again with each run of an input in a child.

The shape: F copies from the target object into malloc(8 + count) through shim_memcpy. With count 2^64-2 the
block is 6 bytes and the first read is past the object; M's check does not see an access made through a callee's
parameter, so the run goes on over live memory and the copy writes past the block into the driver's own heap,
where the driver aborts in malloc. VAL runs a stopped driver again under VP_RUN_APART, where each run is a
child's: the guard run still answers with the fault at the object, and what the other runs break ends with
them. Without VP_RUN_APART the driver makes every run itself (census.py and pocreads.py keep a run's log in
its memory).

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


# A copy out of the object into a block too small for it, made where M's check does not look
HARNESS = r"""
#include <stdio.h>
#include <stdlib.h>
#include <stddef.h>
#include <stdint.h>
void *vp_sink_object(void); void vp_base(const void *); void vp_bound_check(int, const void *, uint64_t);
void klee_assume(uintptr_t);
int f(unsigned char *p);
static unsigned char *obj;
void vp_harness_setup(void) { obj = vp_sink_object(); klee_assume(obj[0] != 0x7F); }
int vp_harness_call(void) { return f(obj); }
__attribute__((noinline)) static void copy(unsigned char *d, const unsigned char *s, size_t n)
{
    for (size_t i = 0; i < n; i++) d[i] = s[i];
}
int f_vul(unsigned char *p) {
    if (p[0] == 0xFF) {                         /* the read starts past the object, the write runs past the block */
        unsigned char *c = malloc(6);
        copy(c, p + 48, 1 << 20);
        free(c);
    }
    if (p[0] == 0xFD) abort();                  /* a run that dies outright, in every placement */
    if (p[0] == 0xFE) {                         /* a read M's check sees: one byte past the object */
        vp_base(p); vp_bound_check(7, p + 32, 1);
        fprintf(stderr, "READ %02x\n", p[32]);
    }
    fprintf(stderr, "RETURNED %02x\n", p[0]);
    return 0;
}
"""

src = replaygen.generate_sink(types.SimpleNamespace(headers=[], ret="int", function="f",
                                                    decl_params="unsigned char *p", call_args="p"))
asan_main, plain_main = src.split("#ifdef VP_ASAN\n/* The harness validation", 1)[1].split("#else", 1)
print("[under VP_RUN_APART every run of the native driver is a child's]")
loop_body = plain_main[plain_main.index("while (vp_io_gets(line"):]
check("the three runs of an input go through vp_run_apart",
      [loop_body.count(f"vp_run_apart({m})") for m in (0, 1, 2)] == [1, 1, 1] and "vp_run(" not in loop_body)
check("the sanitizer's driver runs its one input itself", "vp_run_apart" not in asan_main and "vp_run(3);" in asan_main)
check("the outcome crosses on a shared page", "MAP_SHARED | MAP_ANONYMOUS" in plain_main)
check("a child is made only under VP_RUN_APART",
      'vp_apart = getenv("VP_RUN_APART") != NULL;' in plain_main and "vp_apart ? fork() : -1" in plain_main)

if not shutil.which("clang-14"):
    print("  skip: no clang-14")
    print("\nALL TESTS PASSED" if not fails else "\nFAILURES:\n" + "\n".join(fails))
    sys.exit(1 if fails else 0)
d = tempfile.mkdtemp(prefix="vp_val_child_runs_")
open(f"{d}/replay.c", "w").write(src)
open(f"{d}/h.c", "w").write(HARNESS)
b = subprocess.run(["clang-14", "-w", "-O0", "-g", "-no-pie", "-DVP_SINK_OBJECT=1", "-DVP_N=1", "-DVP_S=32",
                    "-DVP_RZ=8", f"-I{RT}", f"-I{L.CONTRACT_SYNTHESIS}", f"{d}/replay.c", f"{d}/h.c",
                    f"{RT}/vp_probes.c", f"{RT}/vp_undolog.c", "-o", f"{d}/r"], capture_output=True, text=True)
check("the sink driver builds with the harness", b.returncode == 0, b.stderr[-600:])
if b.returncode == 0:
    print("[a copy that breaks the heap, a run that aborts, an excluded input, between clean inputs]")
    INPUTS = ["01", "ff", "02", "fd", "03", "fe", "7f", "04"]
    r = subprocess.run([f"{d}/r"], input="".join(x + "\n" for x in INPUTS), capture_output=True, text=True,
                       timeout=120, env=dict(os.environ, VP_RUN_APART="1"))
    recs = [ln.split() for ln in r.stdout.splitlines() if ln.strip()]
    check("the driver answers every input and exits cleanly", r.returncode == 0 and len(recs) == 8,
          f"rc={r.returncode} {r.stdout[-300:]} {r.stderr[-300:]}")
    if len(recs) == 8:
        ff, fd, fe, ex = recs[1], recs[3], recs[5], recs[6]
        check("the copy: M's check does not fire, the guard run faults at the object",
              ff[0] == "0" and ff[1] == "1" and ff[7] == "1" and any(x.startswith("bt=") and len(x) > 3 for x in ff), ff)
        check("the run that aborts answers nothing: no check, no fault", fd[0] == "0" and fd[1] == "0", fd)
        check("a child's M failure comes back with its offset", fe[0] == "1" and fe[2] == "32", fe)
        check("and so does the guard run's fault at the object", fe[1] == "1" and fe[7] == "1", fe)
        check("a false klee_assume in a child excludes the input", ex[5] == "1" and ex[0] == "0" and ex[1] == "0", ex)
        clean = (recs[0], recs[2], recs[4], recs[7])
        check("the inputs after a broken run stay clean", all(x[0] == "0" and x[1] == "0" for x in clean), recs)
        check("the assumes of an input's three runs are counted together", all(x[6] == "3" for x in clean), recs)
    ret = [ln for ln in r.stderr.splitlines() if ln.startswith("RETURNED")]
    check("F returns on the clean inputs in all three runs",
          [x for x in ret if x[-2:] in ("01", "02", "03", "04")]
          == [f"RETURNED {k}" for k in ("01", "02", "03", "04") for _ in range(3)], ret)
    print("[without VP_RUN_APART the driver makes every run itself]")
    r0 = subprocess.run([f"{d}/r"], input="01\n02\nfd\n03\n", capture_output=True, text=True, timeout=120)
    recs0 = [ln.split() for ln in r0.stdout.splitlines() if ln.strip()]
    check("the run that aborts ends the driver after the inputs before it", r0.returncode != 0 and len(recs0) == 2,
          f"rc={r0.returncode} {r0.stdout[-200:]}")
    check("the answers are the child runs' answers", recs0 == recs[0:1] + recs[2:3] if len(recs) == 8 else False, recs0)
    print("[contract._replay_lines: a stopped driver is run again apart only where the caller asks]")
    import contract, engine
    try:
        list(contract._replay_lines(f"{d}/r", INPUTS, f"{d}/plain"))
        check("apart=False: the stopped driver raises, as before", False, "no error")
    except engine.BuildError as e:
        check("apart=False: the stopped driver raises, as before", "the native replay stopped" in str(e), str(e)[:200])
    try:
        got = list(contract._replay_lines_full(f"{d}/r", INPUTS, f"{d}/apart", apart=True))
        check("apart=True: every input is answered", len(got) == 8 and all(g is not None for g in got), got)
        check("the copy's fault at the object and the excluded input come through",
              len(got) == 8 and got[1].declared == 0 and got[1].faulted == 1 and got[6].excluded == 1, got)
    except engine.BuildError as e:
        check("apart=True: every input is answered", False, str(e)[:300])
    clean = ["01", "02", "03", "04"]
    a = list(contract._replay_lines(f"{d}/r", clean, f"{d}/c1"))
    b2 = list(contract._replay_lines(f"{d}/r", clean, f"{d}/c2", apart=True))
    check("a driver that does not stop is run once: the same answers, no second run",
          a == b2 and len(a) == 4, (a, b2))
shutil.rmtree(d, ignore_errors=True)

print("\nALL TESTS PASSED" if not fails else "\nFAILURES:\n" + "\n".join(fails))
sys.exit(1 if fails else 0)
