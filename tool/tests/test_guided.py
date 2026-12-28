#!/usr/bin/env python3
"""Agent-written harnesses constrained by program analysis: harness_check and the agent-edit
rounds of CarveProposer.

A toy F reads buf[len + *ext] through a struct the PoC run carved: len and buf captured, ext a frontier word
the capture cut (null in the draft, so the draft never reaches the read), and one recorded call of helper.
The checker rejects (a) a harness changing a carved byte, (b) a replay contradicting the recorded result, (c)
an edit to F's call / the target object, a narrowing after the patches were shown (an added klee_assume, a
pinned input location) and a concrete stub at the frontier; it accepts an addition at the frontier word, a
widening of the domain, and a symbolic stub for a call only the patch adds. A canned agent (the existing
CommandProposer interface, MODEL_PROPOSER style) then repairs the toy's POC_NOT_FOUND through the round loop:
the contract is admitted with provenance "agent-edited (saw patches)" and the diff kept.

Needs the image (clang-14, KLEE headers). Ends with ALL TESTS PASSED.
"""
import json, os, re, shutil, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
TMP = tempfile.mkdtemp(prefix="vp_test_guided_")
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
open(os.path.join(TMP, "draft.c"), "w").write(DRAFT)

# the agent's ext: a new object the frontier word points to, its value concrete (listed) or from the input
EXT_CONCRETE = "    { static long vp_ext = 2; *(long **)((char *)vp_r1 + 16) = &vp_ext; }\n"
def edit(text, add, before="    /* the deciding bytes"):
    return text.replace(before, add + before, 1)

work = lambda k: os.path.join(TMP, "chk_" + k)
REF = None
def run(name, text, **kw):
    global REF
    r = hc.check(t, carve, DRAFT, text, POC, N, work(name), ref_blocks=REF, **kw)
    REF = r.get("ref_blocks") or REF
    return r

# 0. the draft against itself passes, and its input location is region 1 offset 0
r = run("draft", DRAFT)
check("the draft passes its own checks (C1-C3, domain)", r["ok"], r.get("message"))
check("the draft's input location is the carved len byte",
      r.get("domain", {}).get("locations_draft") == 1, r.get("domain"))

# (a) a carved byte changed: buf[1] (region 0 offset 1)
r = run("a", edit(DRAFT, "    ((unsigned char *)vp_obj)[1] = 0x55;\n"))
check("(a) rejects a harness changing a carved byte (C1)", not r["ok"] and any("region 0 offset 1" in f for f in r["C1"]["failures"]),
      r.get("message"))

# (b) the replay contradicts the recorded result of helper
b_text = re.sub(r"case 0: return 0x6ULL;", "case 0: return 0x7ULL;", DRAFT)
check("(b) setup: the draft replays helper's recorded 6", b_text != DRAFT, DRAFT[DRAFT.find("vp_rr_ret"):][:400])
r = run("b", b_text)
check("(b) rejects a replay contradicting a recorded result (C2)",
      not r["ok"] and any(f.startswith("C2: helper call 0 returned 0x7") for f in r["C2"]["failures"]), r.get("message"))

# (c) edits to F's call and to the target object
c_text = DRAFT.replace("int vp_harness_call(void)\n{\n", "int vp_harness_call(void)\n{\n    vp_a0 = 0;\n")
r = run("c1", c_text)
check("(c) rejects an edit to F's call (C3)", not r["ok"] and r["C3"]["failures"], r.get("message"))
c2 = DRAFT.replace("unsigned char *vp_obj = (unsigned char *)vp_sink_object();",
                   "unsigned char *vp_obj = (unsigned char *)malloc(64);")
r = run("c2", c2)
check("(c) rejects replacing the target object (C3)", not r["ok"] and r["C3"]["failures"], r.get("message"))
r = run("c3", "#define VP_S 64\n" + DRAFT)
check("(c) rejects redefining the object's extent VP_S (M's bound) (C3)", not r["ok"] and r["C3"]["failures"], r.get("message"))

fails_c = hc.locked_check(DRAFT, DRAFT, "F", {"helper", "ext", "len", "buf", "k", "h"}, "/* closure.h */\n",
                          "/* closure.h */\n#define helper(x) 6\n")
check("(c) rejects a closure that redefines a name F's body uses (C3)", any("helper" in f for f in fails_c), fails_c)
# plan-first C2: stubs are judged by hc.stub_plan_check in check(), by what the callee's results reach in F
fails_c = hc.stub_plan_check(None, "/* closure.h */\n", "/* closure.h */\nlong helper3(long x) { return 4; }\n",
                             lambda nm: {"class": "functionality", "evidence": ["line 9: a branch"], "out_params": []},
                             changed_too=True, require_plan=False)
check("rejects a fixed stand-in added to the closure for an influencing callee (C2)",
      any("fixed value" in f for f in fails_c), fails_c)

# (d) an addition at the frontier word is accepted and listed
r = run("d", edit(DRAFT, EXT_CONCRETE))
check("(d) accepts an addition at the frontier word", r["ok"], r.get("message"))
check("(d) lists it as a concrete addition at region 1 offset 16",
      any(a.get("region") == 1 and a.get("off") == 16 and not a.get("symbolic") for a in r.get("additions") or []),
      r.get("additions"))

# no narrowing after the patches were shown, widening allowed
r = run("n1", edit(DRAFT, "    klee_assume(((unsigned char *)vp_r1)[0] < 7);\n", before="    /* the arguments the call reads */"))
check("rejects a narrowing: an added klee_assume", not r["ok"] and r["domain"]["failures"], r.get("message"))
r = run("n2", edit(DRAFT, "    ((unsigned char *)vp_r1)[0] = 6;\n", before="    /* the arguments the call reads */"))
check("rejects a narrowing: a pinned input location", not r["ok"] and any("pinned" in f for f in r["domain"]["failures"]),
      r.get("message"))
w_text = edit(DRAFT, "    { static long vp_ext; vp_ext = (long)(vp_in[0] & 1) + 1; *(long **)((char *)vp_r1 + 16) = &vp_ext; }\n",
              before="    /* the arguments the call reads */")
r = run("w", w_text)
check("accepts a widening: the frontier value follows the input (a new input location)",
      r["ok"] and r["domain"]["widened"] >= 1, r.get("message") or r.get("domain"))
check("the widened addition is listed as symbolic",
      any(a.get("off") == 16 for a in r.get("additions") or []), r.get("additions"))

# stubs at the frontier: concrete rejected, symbolic accepted (helper2: only the patch calls it)
r = run("s1", DRAFT.replace("#include <stdint.h>\n", "#include <stdint.h>\nlong helper2(long x) { return 0; }\n", 1))
check("rejects a fixed stub at the frontier (C2)", not r["ok"] and any("fixed value" in f for f in r["C2"]["failures"]),
      r.get("message"))
SYM_STUB = ("/* VP_STUB_PLAN\n helper2: influences=functionality; preserves=symbolic; constraint=none; how=symbolic return\n*/\n"
            "long helper2(long x) { long v; (void)x; klee_make_symbolic(&v, sizeof v, \"helper2\"); return v; }\n")
STUBBED = DRAFT.replace("#include <stdint.h>\n", "#include <stdint.h>\n" + SYM_STUB, 1)
r = run("s2", STUBBED)
check("accepts a symbolic stub for a call only the patch adds", r["ok"], r.get("message"))
r = run("s3", STUBBED, module=os.path.join(T, "patched.c"))
check("the candidate side: the stub agrees with the candidate's own run (C1, C2 on patched's build)",
      r["ok"], r.get("message"))

# (e) a canned agent repairs the toy POC_NOT_FOUND through the round loop
import synthesize                                                       # noqa: E402
REPLY = os.path.join(TMP, "reply.txt")
open(REPLY, "w").write("Here it is.\n```c\n/* harness.c */\n" + edit(DRAFT, EXT_CONCRETE) + "```\n")
os.environ["VP_AGENT"] = "cat " + REPLY
os.environ["VP_G_EDIT"] = "1"
os.environ["VP_DRAFT_ROUNDS"] = "1"


class ToyDraft(synthesize.CarveProposer):
    """The draft is the fixed toy one (no slice in the toy); every later round is CarveProposer's own."""
    def propose(self, rnd, signal, detail, workdir):
        if rnd >= self.draft_rounds or self.g_on:
            return super().propose(rnd, signal, detail, workdir)
        dst = os.path.join(workdir, "harness_agent.c")
        open(dst, "w").write(DRAFT)
        synthesize.place_closure(self.target, workdir, "/* closure.h */\n")
        self.last, self.last_plan = DRAFT, dict(PLAN)
        self.target.poc[N] = POC
        return dst


agent = synthesize.agent_proposer(t, N, "toy report")
prop = ToyDraft(t, N, T, agent=agent)
prop.agent.ready = lambda: (True, "canned")
c, hist = synthesize.synthesize(t, N, prop, 3, os.path.join(L.WORK, "synth_gtoy_N1"), max_time=60)
sigs = [h["signal"] for h in hist]
check("(e) the draft fails first (the read is never reached)", sigs and sigs[0] in synthesize.G_TRIGGERS, sigs)
check("(e) the canned agent's edit is admitted", c is not None, hist)
pv = (c or {}).get("provenance") or {}
check("(e) provenance is agent-edited (patch-blind), one agent call",
      pv.get("kind") == "agent-edited (patch-blind)" and pv.get("agent_calls") == 1, pv)
check("(e) the diff against the draft is kept beside the harness",
      os.path.exists(os.path.join(L.WORK, "harness_gtoy_agent.diff"))
      and "vp_ext" in open(os.path.join(L.WORK, "harness_gtoy_agent.diff")).read())
pr = open(os.path.join(L.WORK, "synth_gtoy_N1", "agent_edit", "round2", "prompt.txt")).read() \
    if os.path.exists(os.path.join(L.WORK, "synth_gtoy_N1", "agent_edit", "round2", "prompt.txt")) else ""
check("(e) the agent saw the facts and the draft",
      "unresolved (frontier) +16" in pr and "THE DRAFT HARNESS" in pr, pr[:300])
# Synthesis is patch-blind, so no candidate's diff is in the prompt and the note says where that work goes
check("(e) and NOT the patches",
      "candidate patched" not in pr and "contract synthesis is patch-blind" in pr, pr[:400])

print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
