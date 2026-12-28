#!/usr/bin/env python3
"""A sanitizer SEGV on the access M first failed on is the report's overflow.

A PoC may read far before the object at the report's line. The report's run has memory mapped there and
reports the line's next read; the replay has none, so the sanitizer gives SEGV there. That SEGV is taken as
the report's overflow, not as SANITIZER_NOT_REPRODUCED.

1. _wild_overflow: the SEGV's address against the replay's M_AT, and the report's class.
2. two toy targets under the sanitizer: an overflow onto unmapped memory reproduces the report, an overflow
   into the padding reproduces it too.

Needs the image (clang-14) for 2. Ends with ALL TESTS PASSED.
"""
import json, os, shutil, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
TMP = tempfile.mkdtemp(prefix="vp_test_sanitizer_segv_overflow_")
TD = os.path.join(TMP, "targets")
os.makedirs(TD)
fails = []


def check(name, ok, detail=""):
    print(("PASS  " if ok else "FAIL  ") + name + ("" if ok else "\n        " + str(detail)[:600]))
    if not ok:
        fails.append(name)


SHIM = """#ifndef TOY_SHIM_H
#define TOY_SHIM_H
#include <stddef.h>
#include <stdint.h>
struct B { unsigned char *p; unsigned n; };
#endif
"""
BODY = ["int get(struct B *b, unsigned i)", "{", "    return b->p[i];", "}"]
HARNESS = """#include "vp_harness.h"
#include "shim.h"
int get(struct B *b, unsigned i);
#ifndef VP_N
#define VP_N 2
#endif
#define VP_INPUT_LAYOUT VP_INPUT_OWN
static struct B vp_b;
static unsigned char *in;
void vp_harness_setup(void)
{
    unsigned char *obj = (unsigned char *)vp_sink_object();
    in = (unsigned char *)vp_input();
    vp_b.p = obj;
    vp_b.n = 200;
    vp_track(&vp_b, sizeof vp_b);
}
int vp_harness_call(void) { return get(&vp_b, ((unsigned)in[0] | ((unsigned)in[1] << 8)) << @SHIFT@); }
"""


def make(name, shift, poc):
    d = os.path.join(TD, name)
    os.makedirs(d)
    open(os.path.join(d, "shim.h"), "w").write(SHIM)
    open(os.path.join(d, "vul.c"), "w").write('#include "shim.h"\n\n' + "\n".join(BODY) + "\n")
    open(os.path.join(d, "harness_reference.c"), "w").write(HARNESS.replace("@SHIFT@", str(shift)))
    report = {"kind": "heap-buffer-overflow", "access": "READ of size 1", "file": "vul.c", "lines": [3, 6],
              "frame": [0, "get", "vul.c", 5], "object": {"kind": "heap", "size": 200, "name": None,
                                                        "line": None, "frame": None, "at": {"bytes": 0, "side": "right"}}}
    spec = {"name": name, "function": "get", "ret": "int", "params": [["struct B *", "a_b"], ["unsigned", "a_i"]],
            "sink_arg": 0, "dir": name, "headers": ["shim.h"], "vulnerable": "vul.c", "runtime": "object-gated",
            "replay_call": "{ vp_obs = 0; }", "truth_call": "{ vp_obs = 0; }", "expect": {}, "poc": {"2": poc},
            "report": report}
    json.dump(spec, open(os.path.join(TD, name + ".json"), "w"), indent=1)


make("near", 0, (200).to_bytes(2, "little").hex())     # the byte after the object: the poisoned padding
make("far", 14, "ffff")                                # about 1 GiB past the object: nothing mapped
os.environ.update(VP_TARGETS=TD, VP_SINK_OBJECT="1", VP_RZ="8")
os.environ.pop("VP_BOUND_T", None)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
import vp_layout as L                                                      # noqa: E402
L.WORK = os.path.join(TMP, "work"); os.makedirs(L.WORK, exist_ok=True)
import targetspec, contract, replaygen                                     # noqa: E402

print("\n[1.] the SEGV's address against the access M first failed on")
SEGV = "==8==ERROR: AddressSanitizer: SEGV on unknown address 0x629ffffeea34 (pc 0x4e5b5a bp 0x7ffe sp 0x7ffe T0)\n"
OVER = "==8==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x62a000004f50 at pc 0x4e5b5a\n"
W = contract._wild_overflow
check("a SEGV on that access is the report's overflow", W("heap-buffer-overflow", SEGV, "M 1\nM_AT 0x629ffffeea34\n"))
check("a stack or global report alike", W("stack-buffer-overflow", SEGV, "M 1\nM_AT 0x629ffffeea34\n")
      and W("global-buffer-overflow", SEGV, "M 1\nM_AT 0x629ffffeea34\n"))
check("the fault inside a wider access counts", W("heap-buffer-overflow", SEGV, "M 1\nM_AT 0x629ffffeea30\n"))
check("a SEGV on another address does not", not W("heap-buffer-overflow", SEGV, "M 1\nM_AT 0x629ffffee000\n")
      and not W("heap-buffer-overflow", SEGV, "M 1\nM_AT 0x629ffffeea38\n"))
check("nor one where M did not fail", not W("heap-buffer-overflow", SEGV, "M 0\n"))
check("nor one for a report of another class", not W("heap-use-after-free", SEGV, "M 1\nM_AT 0x629ffffeea34\n")
      and not W("SEGV", SEGV, "M 1\nM_AT 0x629ffffeea34\n") and not W(None, SEGV, "M 1\nM_AT 0x629ffffeea34\n"))
check("a report with a class of its own is not this case", not W("heap-buffer-overflow", OVER, "M 1\nM_AT 0x62a000004f50\n"))
check("empty output is not", not W("heap-buffer-overflow", "", "") and not W("heap-buffer-overflow", None, None))
check("the replay prints M_AT where M failed", 'vp_io_s("M_AT 0x")' in replaygen.generate_sink(targetspec.TARGETS["far"]))

print("\n[2.] under the sanitizer")
if not shutil.which("clang-14") or not os.path.exists(os.path.join(L.klee_include(), "klee", "klee.h")):
    print("SKIPPED: no clang-14 or no KLEE headers (run it in the image)")
else:
    for name in ("far", "near"):
        t = targetspec.TARGETS[name]
        sc = contract.sanitizer_check(t, os.path.join(TD, name, "harness_reference.c"), 2, os.path.join(TMP, "san_" + name))
        got = (sc.get("got") or {})
        if name == "far":
            check("far: the sanitizer gives SEGV in F at the report's line", (got.get("kind"), got.get("function"),
                  got.get("line")) == ("SEGV", "get", 5), (got, sc.get("report", "")[-600:]))
            check("far: it is the access M first failed on", sc.get("wild") is True, sc.get("report", "")[-600:])
            check("far: the report is reproduced and M fails", sc.get("reproduced") and sc.get("assertion_failed"),
                  {k: sc.get(k) for k in ("reproduced", "assertion_failed", "line_matches")})
        else:
            check("near: the sanitizer reports the overflow itself", sc.get("wild") is False
                  and contract._overflow_class(got.get("kind")) == "buffer-overflow", got)
            check("near: the report is reproduced and M fails", sc.get("reproduced") and sc.get("assertion_failed"),
                  {k: sc.get(k) for k in ("reproduced", "assertion_failed", "line_matches")})

shutil.rmtree(TMP, ignore_errors=True)
print()
if fails:
    print("%d FAILURE(S): %s" % (len(fails), ", ".join(fails)))
    sys.exit(1)
print("ALL TESTS PASSED")
