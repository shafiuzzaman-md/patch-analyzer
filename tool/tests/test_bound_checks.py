#!/usr/bin/env python3
"""The bound checks that need a build: the runtime's vp_bounded natively, the build at t
(VP_S follows "target", C4 stays at the real size), and the native traces behind B1 (traced) and B2.

Toy modules, each with a buffer of n bytes bounded as n(t) = 8 t (t_real 25, n real 200; "byte" uses
n real 300), traced on the PoC, all-0x00 and all-0xff inputs at the real size and at a plan's t values:
  loop    `for (r = 130; r < 140; r++) if (r >= n) break;` a progression from 130: t must keep n > 130
  wrap    `avail = n - 64` wraps once n(t) < 64
  div     `k = 65536 / n` divides by a bounded value
  byte    an input byte compared with n: n(t) below 255 changes the outcome on the all-0xff input
  plain   none of these: no item at any t

Needs the image (clang-14). Ends with ALL TESTS PASSED.
"""
import json, os, shutil, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
TMP = tempfile.mkdtemp(prefix="vp_test_bound_checks_")
TD = os.path.join(TMP, "targets")
os.makedirs(TD)
FAILS = []


def check(name, got, want):
    ok = got == want
    if not ok:
        FAILS.append(f"{name}: got {got!r}, wanted {want!r}")
    print(("  ok:   " if ok else "  FAIL: ") + name + ("" if ok else f"   got {got!r}"))


SHIM = """#ifndef TOY_SHIM_H
#define TOY_SHIM_H
#include <stddef.h>
#include <stdint.h>
struct B { unsigned char *p; unsigned n; };
#endif
"""
BODIES = {
    "loop": ["int get(struct B *b, unsigned i)", "{", "    int s = 0;",
             "    for (unsigned r = 130; r < 140; r++) {", "        if (r >= b->n) break;", "        s += b->p[r];",
             "    }", "    if (i > b->n) return -1;", "    return s + b->p[i];", "}"],
    "wrap": ["int get(struct B *b, unsigned i)", "{", "    unsigned avail = b->n - 64;",
             "    if (i > avail + 64) return -1;", "    return b->p[i];", "}"],
    "div": ["int get(struct B *b, unsigned i)", "{", "    unsigned k = 65536 / b->n;",
            "    if (i > b->n) return (int)k;", "    return b->p[i];", "}"],
    "byte": ["int get(struct B *b, unsigned i)", "{", "    unsigned x = i & 255;",
             "    if (x < b->n) return -1;", "    if (i > b->n) return -1;", "    return b->p[i];", "}"],
    "plain": ["int get(struct B *b, unsigned i)", "{", "    if (i > b->n) return -1;", "    return b->p[i];", "}"],
}
HARNESS = """#include "vp_harness.h"
#include "shim.h"
int get(struct B *b, unsigned i);
#ifndef VP_N
#define VP_N 2
#endif
#define VP_INPUT_LAYOUT VP_INPUT_OWN
#define VP_BOUND_REAL 25
static struct B vp_b;
static unsigned char *in;
void vp_harness_setup(void)
{
    unsigned char *obj = (unsigned char *)vp_sink_object();
    in = (unsigned char *)vp_input();
    vp_b.p = obj;
    vp_b.n = (unsigned)vp_bounded("target", @REALSIZE@, 8);
    vp_track(&vp_b, sizeof vp_b);
}
int vp_harness_call(void) { return get(&vp_b, (unsigned)in[0] | ((unsigned)in[1] << 8)); }
"""


def make(name, real):
    d = os.path.join(TD, name)
    os.makedirs(d)
    open(os.path.join(d, "shim.h"), "w").write(SHIM)
    open(os.path.join(d, "vul.c"), "w").write('#include "shim.h"\n\n' + "\n".join(BODIES[name]) + "\n")
    open(os.path.join(d, "harness_reference.c"), "w").write(HARNESS.replace("@REALSIZE@", str(real)))
    line = 2 + next(i for i, l in enumerate(BODIES[name], 1) if "return" in l and "p[i]" in l)
    report = {"kind": "heap-buffer-overflow", "access": "READ of size 1", "file": "vul.c", "lines": [3, 14],
              "frame": [0, "get", "vul.c", line], "object": {"kind": "heap", "size": real, "name": None,
                                                           "line": None, "frame": None, "at": {"bytes": 0, "side": "right"}}}
    poc = real.to_bytes(2, "little").hex()
    spec = {"name": name, "function": "get", "ret": "int", "params": [["struct B *", "a_b"], ["unsigned", "a_i"]],
            "sink_arg": 0, "dir": name, "headers": ["shim.h"], "vulnerable": "vul.c", "runtime": "object-gated",
            "replay_call": "{ vp_obs = 0; }", "truth_call": "{ vp_obs = 0; }", "expect": {}, "poc": {"2": poc},
            "report": report}
    json.dump(spec, open(os.path.join(TD, name + ".json"), "w"), indent=1)


for nm in BODIES:
    make(nm, 300 if nm == "byte" else 200)
os.environ.update(VP_TARGETS=TD, VP_SINK_OBJECT="1", VP_RZ="8")
os.environ.pop("VP_BOUND_T", None)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
import vp_layout as L                                                      # noqa: E402
L.WORK = os.path.join(TMP, "work"); os.makedirs(L.WORK, exist_ok=True)
import targetspec, engine, bounded, bounds, contract                       # noqa: E402


def main():
    if not shutil.which("clang-14") or not os.path.exists(os.path.join(L.klee_include(), "klee", "klee.h")):
        print("SKIPPED: no clang-14 or no KLEE headers (run it in the image)")
        return 0
    low = {"fit": [4, 8, 12], "check": 16, "t_real": 25, "delta": 4, "t_lo": 1}
    high = {"fit": [18, 19, 20], "check": 21, "t_real": 25, "delta": 1, "t_lo": 18}
    print("[the build at t]")
    t = targetspec.TARGETS["plain"]
    h = os.path.join(TD, "plain", "harness_reference.c")
    with bounded.at(4):
        d = engine.sink_defines(t, 2, h)
        check("at t=4 the object is 32 bytes and the harness is built at t=4", ("VP_S=32" in d, "VP_BOUND_T=4" in d),
              (True, True))
        sc = contract.sanitizer_check(t, h, 2, os.path.join(TMP, "san"))
        check("C4 under a bound: the PoC (n real) replays at the real size and reproduces",
              (sc.get("checked"), sc.get("reproduced")), (True, True))
    with bounded.at(4):
        b, sites, dump = bounds.trace_build(t, h, 2, os.path.join(TMP, "rt_t4"))
        runs = bounds.trace_runs(b, sites, dump, [bytes(2)], os.path.join(TMP, "rt_t4"))
    check("the trace build runs and records the comparison sites", bool(runs and runs[0]), True)
    for name, plan, want, why in (
            ("loop", low, "B1", "a progression from 130 compared with n: t=4 (n=32) falls below it"),
            ("loop", high, None, "every planned n stays above 130"),
            ("wrap", low, "B2", "n - 64 wraps at t=4 (n=32)"),
            ("div", high, "B2", "65536 / n divides by a bounded value"),
            ("byte", high, "B1", "an input byte compared with n: n(t) < 255 changes the all-0xff outcome"),
            ("plain", low, None, "nothing to flag")):
        tt = targetspec.TARGETS[name]
        hh = os.path.join(TD, name, "harness_reference.c")
        res = bounds.native_check(tt, hh, 2, plan, bounds.trace_inputs(tt, 2), os.path.join(TMP, f"nc_{name}_{plan['check']}"),
                                  functions={"get"})
        got = sorted({it.split(": ")[1].split(":")[0] for it in res["items"]}) if res["items"] else []
        check(f"{name} at t={plan['fit']},{plan['check']}: {why}", (want in got) if want else got, True if want else [])
    print()
    shutil.rmtree(TMP, ignore_errors=True)
    if FAILS:
        print(f"{len(FAILS)} FAILED:\n  " + "\n  ".join(FAILS))
        return 1
    print("ALL TESTS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
