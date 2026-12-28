#!/usr/bin/env python3
"""The domain lock reads the input's locations past a klee_assume.

test_guided's toy: F reads buf[len + *ext], len the one input location (region 1 offset 0, PoC value 6). The draft
here holds an assume the PoC with every byte changed violates (len < 7; 6 ^ 0xa5 = 0xa3). The replay returns before
F on an excluded input, so a plain run of it writes no entry state; run past the assume, it reaches F and the
lock has two location sets to compare.

Needs the image (clang-14, KLEE headers). Ends with ALL TESTS PASSED.
"""
import json, os, re, shutil, sys, tempfile


HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
TMP = tempfile.mkdtemp(prefix="vp_test_domain_lock_past_assume_")
TD = os.path.join(TMP, "targets")
T = os.path.join(TD, "gtoy")
os.makedirs(os.path.join(T, "task"))

SHIM = """#ifndef VP_SHIM_H
#define VP_SHIM_H
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
struct S { long len; unsigned char *buf; long *ext; };
#endif
"""
VUL = """#include "shim.h"
long helper(long x);
int F(struct S *s)
{
    long k = s->len;
    long h = helper(k);
    if (!s->ext)
        return (int)h;
    return s->buf[k + *s->ext] + (int)h;
}
"""
LINE = 9
PATCHED = VUL.replace("    if (!s->ext)\n", "    if (k + 2 >= 8) helper2(k);\n    if (!s->ext || k + *s->ext >= 8)\n").replace(
    "long helper(long x);", "long helper(long x);\nlong helper2(long x);")
open(os.path.join(T, "shim.h"), "w").write(SHIM)
open(os.path.join(T, "vul.c"), "w").write(VUL)
open(os.path.join(T, "patched.c"), "w").write(PATCHED)
open(os.path.join(T, "noop.c"), "w").write(VUL)
open(os.path.join(T, "closure.h"), "w").write("/* closure.h */\n")
REPORT = {"kind": "heap-buffer-overflow", "access": "READ of size 1", "file": "vul.c", "lines": [3, 10],
          "frame": [0, "F", "vul.c", LINE], "object": {"kind": "heap", "size": 8, "name": None, "line": None,
                                                       "frame": None, "at": {"bytes": 0, "side": "right"}}}
SPEC = {"name": "gtoy", "function": "F", "ret": "int", "params": [["struct S *", "a_s"]], "sink_arg": 0,
        "dir": "gtoy", "headers": ["shim.h"], "vulnerable": "vul.c", "runtime": "object-gated",
        "replay_call": "{ vp_obs = F_vul((struct S *)VPBUF); }", "truth_call": "{ vp_obs = FN((struct S *)buf); }",
        "expect": {}, "poc": {}, "report": REPORT,
        "environment": {"status": "READY", "sink": {"status": "READY", "origin": {"kind": "param", "index": 0, "name": "s"},
                                                    "size": 8, "object": REPORT["object"], "measured": None,
                                                    "access": {"line": LINE, "kind": "load", "write": False}}}}
json.dump(SPEC, open(os.path.join(TD, "gtoy.json"), "w"), indent=1)
S1 = (6).to_bytes(8, "little") + (0x2000000).to_bytes(8, "little") + (0x7f0000002000).to_bytes(8, "little")
CARVE = {"format": "carve/v1", "target": "gtoy", "function": "F", "file": "vul.c", "pointer_bytes": 8,
         "budget": {"total_bytes_carved": 32},
         "crash": {"kind": "heap-buffer-overflow", "file": "vul.c", "line": LINE, "access_bytes": 1, "write": False,
                   "side": "right", "object_size": 8, "past_bytes": 0},
         "regions": [
             {"id": 0, "role": "target", "base_addr": str(0x2000000), "size": 8, "alloc_size": 8, "alloc_kind": "heap",
              "bytes_inline": "0102030405060708", "pointers": [], "unresolved_pointers": [], "functions": []},
             {"id": 1, "role": "arg", "base_addr": str(0x3000000), "size": 24, "alloc_size": 24, "alloc_kind": "heap",
              "bytes_inline": S1.hex(), "pointers": [{"off": 8, "to_region": 0, "to_off": 0}],
              "unresolved_pointers": [{"off": 16}], "functions": []}],
         "args": [{"index": 0, "name": "s", "kind": "ptr", "to_region": 1, "to_off": 0}],
         "target_region": 0, "faulting": {}, "criteria": [],
         "calls": {"ids": {}, "records": {"helper": [{"seq": 0, "ret": "0600000000000000"}]}, "error": None}}
json.dump(CARVE, open(os.path.join(T, "carve.json"), "w"), indent=1)

os.environ.update(VP_TARGETS=TD, VP_TARGET="gtoy", VP_SINK_OBJECT="1", VP_RZ="8", VP_CANDIDATES="patched,noop")
os.environ.pop("VP_NO_AGENT", None)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
import vp_layout as L                                                  # noqa: E402
L.WORK = os.path.join(TMP, "work"); os.makedirs(L.WORK, exist_ok=True)
import targetspec, materialize, harness_check as hc                     # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:600]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

if not shutil.which("clang-14"):
    print("SKIPPED: no clang-14"); sys.exit(0)

t = targetspec.TARGETS["gtoy"]
carve = materialize.Carve.load(T)
N = 1
PLAN = {"layout": "OWN", "n": N, "assume": None, "rz": 8, "callee_returns": {},
        "parts": [{"kind": "region", "region": 1, "off": 0}], "poc": [6], "leaves": [], "determined_leaves": [],
        "unresolved_leaves": [], "decide_region": 1, "decide_off": 0, "decide_len": 0, "reason": "toy: len decides"}
SIG = {"ret": "int", "params": [["struct S *", "a_s"]], "tags": [], "headers": []}
DRAFT = materialize.emit_harness(carve, PLAN, "", SIG)
POC = bytes([6])

BEFORE = "    /* the arguments the call reads */"
check("setup: the draft has the anchor", BEFORE in DRAFT)
BOUND = DRAFT.replace(BEFORE, "    klee_assume(((unsigned char *)vp_r1)[0] < 7);\n" + BEFORE, 1)
PIN = BOUND.replace(BEFORE, "    ((unsigned char *)vp_r1)[0] = 6;\n" + BEFORE, 1)
work = lambda k: os.path.join(TMP, "chk_" + k)

print("[the second run]")
b = hc.run_native(t, BOUND, N, [POC, hc.perturbed(POC)], work("plain"), carve)
check("as before, an excluded input is not run", b[0] is not None and b[1] is None, [x is not None for x in b])
b = hc.run_native(t, BOUND, N, [POC, hc.perturbed(POC)], work("past"), carve, past_assume=True)
check("past_assume: the excluded second input reaches F", b[0] is not None and b[1] is not None,
      [x is not None for x in b])
check("and its entry state holds the changed byte", b[1] is not None and b[1]["regs"][1][1][0] == 0xa3,
      b[1] and b[1]["regs"][1][1][:4])
OUT = DRAFT.replace(BEFORE, "    klee_assume(((unsigned char *)vp_r1)[0] < 6);\n" + BEFORE, 1)
b = hc.run_native(t, OUT, N, [POC, hc.perturbed(POC)], work("out"), carve, past_assume=True)
check("the PoC run keeps the assume: a harness that excludes the PoC does not reach F", b[0] is None,
      [x is not None for x in b])

print("[the lock]")
r = hc.check(t, carve, BOUND, BOUND, POC, N, work("same"))
REF = r.get("ref_blocks")
check("the bounded draft passes against itself", r["ok"], r.get("message"))
check("its input location is located (it was 0)", r["domain"].get("locations_draft") == 1
      and r["domain"].get("locations_agent") == 1, r.get("domain"))
check("the lock has its reference", "no_reference" not in r["domain"], r.get("domain"))
r = hc.check(t, carve, BOUND, PIN, POC, N, work("pin"), ref_blocks=REF)
d = r["domain"]
check("an input location of the draft set back to its PoC value is refused", not r["ok"] and d["ok"] is False
      and any("pinned" in f for f in d["failures"]), r.get("message") or d)
check("the refusal names what replaces it", any("stays symbolic" in f and "VP_RANGE_PLAN" in f for f in d["failures"]),
      d["failures"])
check("the located sets differ", d.get("locations_draft") == 1 and d.get("locations_agent") == 0, d)

print("[a second run that does not reach F]")
got0 = hc.run_native
hc.run_native = lambda *a, **k: (lambda bl: [bl[0], None])(got0(*a, **k))
try:
    r = hc.check(t, carve, BOUND, BOUND, POC, N, work("lost_a"), ref_blocks=REF)
    check("the agent's does not, the draft's does: refused by name",
          not r["ok"] and any("no longer reaches F" in f for f in r["domain"]["failures"]), r.get("domain"))
    r = hc.check(t, carve, BOUND, BOUND, POC, N, work("lost_d"), ref_blocks=[REF[0], None])
    check("the draft's does not: recorded, no failure", r["domain"].get("no_reference") is True
          and not r["domain"]["failures"], r.get("domain"))
finally:
    hc.run_native = got0

print("[the prompt]")
src = open(os.path.join(SRC, "contract_synthesis", "loop.py")).read()
check("concretize is for a location the agent made symbolic", "concretize (a location you made symbolic back to its PoC value" in src)
check("an input location of the draft stays symbolic", "an input location of the draft stays symbolic" in src)

shutil.rmtree(TMP, ignore_errors=True)
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
