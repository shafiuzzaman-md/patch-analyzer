#!/usr/bin/env python3
"""test_own_edit.py -- the candidate side of the agent-written harness (own_edit.py).

The agent, having seen the patches, may edit only the candidate's own part of its own harness:
stubs for the calls its patch adds (over-approximating: the havoc runtime, a narrowing only where
every recorded result of the candidate's own run satisfies it), the past-the-recording return made
symbolic, the extent where its run gave none. Checked here:
  reject  a candidate-side narrowing of a shared input location (klee_assume; a concrete byte for
          an input location), edits to F's call, the target object (M is checked on it) and the domain
          section after the patches were shown, a concrete-value stub, a narrowing a record violates;
  accept  a havoc stub for a call the patch adds whose narrowing holds on the candidate's records;
  loop    a canned agent (MODEL_PROPOSER style) refused once, then accepted: provenance
          "agent-edited (saw patches)", diff saved, the product text carries the stub in the
          candidate's view only;
  judge   (KLEE, the image) the candidate whose added call was CALL_NOT_OBSERVED on the shared
          harness is judged on the edited harness: the added call symbolic, so the violation needs a
          havoc value and stands flagged RESTS_ON_STUB_VALUES (no STUB_DEPENDENT verdict), narrowed by a
          checked assume the crash is removed and nothing violates; noop unchanged.
Ends with ALL TESTS PASSED.
"""
import json, os, re, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
for sub in ("contract_synthesis", "differential_analysis"):
    sys.path.insert(0, os.path.join(SRC, sub))
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
os.environ["VP_SINK_OBJECT"] = "1"
import targetspec, engine, classify as C, materialize   # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


try:
    import own_edit, own_harness
except ImportError as e:
    check("own_edit.py exists (the candidate-side edit)", False, str(e))
    print(f"\nFAILURES: {'; '.join(fails)}")
    sys.exit(1)

# ---- a toy target: F writes buf[n] (n < 8) into a 4-byte object; the fix adds a call limit() ----
VUL = r'''int limit(void);
int put(unsigned char *buf, int n, unsigned char *cfg)
{
	if (n > 7)
		return 0;
	buf[n] = 1;
	return 1;
}
'''
CANDS = {"added.c": VUL.replace("if (n > 7)", "if (n > 7 || (limit() && n > 3))"), "noop.c": VUL}


def region(rid, role, base, raw, name):
    return {"id": rid, "role": role, "base_addr": str(base), "size": len(raw), "alloc_size": len(raw),
            "alloc_kind": "heap", "ownership": True, "shadow_span": len(raw), "truncated": False,
            "global_name": name, "bytes_inline": raw.hex(), "bytes_file": None, "pointers": [],
            "unresolved_pointers": [], "functions": []}


def carve(buf, cfg, records=None):
    return {"format": "carve/v1", "target": "g2h", "function": "put", "pointer_bytes": 8,
            "calls_before_fault": 1, "crash": {"kind": "heap-buffer-overflow", "object_size": 4},
            "regions": [region(0, "target", 0x10000000, buf, "buf"), region(1, "arg", 0x20000000, cfg, "cfg")],
            "args": [{"index": 0, "name": "buf", "kind": "ptr", "to_region": 0, "to_off": 0},
                     {"index": 1, "name": "n", "kind": "int", "value": 4},
                     {"index": 2, "name": "cfg", "kind": "ptr", "to_region": 1, "to_off": 0}],
            "target_region": 0, "faulting": {"fault_addr": str(0x10000004), "in_region": 0, "in_region_off": 4},
            "calls": {"ids": {"limit": 0} if records else {}, "records": records or {}}}


tmp = tempfile.mkdtemp(prefix="vp_g2_")                # the work stays (nothing is deleted)
d = os.path.join(tmp, "g2h")
os.makedirs(d)
for name, text in dict(CANDS, **{"vul.c": VUL}).items():
    with open(os.path.join(d, name), "w") as fh:
        fh.write(text)
with open(os.path.join(d, "carve.json"), "w") as fh:
    json.dump(carve(bytes(4), bytes([8, 0, 0, 0])), fh)
# the fix's own PoC run: the same pre-state; limit() is not recorded (the capture missed the call)
os.makedirs(os.path.join(d, "own_added"))
with open(os.path.join(d, "own_added", "carve.json"), "w") as fh:
    json.dump(carve(bytes(4), bytes([8, 0, 0, 0])), fh)
with open(os.path.join(tmp, "g2h.json"), "w") as fh:
    json.dump({"name": "g2h", "function": "put", "ret": "int",
               "params": [["unsigned char *", "a_buf"], ["int", "a_n"], ["unsigned char *", "a_cfg"]],
               "sink_arg": 0, "dir": "g2h", "environment": {"sink": {"size": 4}}}, fh)
target = targetspec.load_targets(tmp)["g2h"]
vc = materialize.Carve.load(d)
plan = {"n": 1, "parts": [{"kind": "arg", "index": 1, "byte": 0}], "reason": "leaves: n", "rz": 8}
H = os.path.join(d, "harness.c")
with open(H, "w") as fh:
    fh.write(materialize.emit_harness(vc, plan, "", {"ret": "int", "params": [list(p) for p in target.params],
                                                    "tags": []}))
htext = open(H).read()
OWN = own_harness.build(target, "added", H, 1, "C_vul", os.path.join(tmp, "own_added_w"))

print("[the draft: the candidate's own harness with the tool text]")
check("the patch adds limit()", own_edit.added_callees(VUL, CANDS["added.c"], "put") == ["limit"])
d_alone, d_product = own_edit.drafts(htext, OWN, vc, 4, ["limit"], {})
check("the draft carries one havoc key per call the patch adds", "VP_G2_K_limit = 3800" in d_alone)
check("the product draft enters the candidate's view (vp_own_enter)", "void vp_own_enter(void)" in d_product)
check("H itself is not changed", open(H).read() == htext)

STUB = """int limit(void)
{
    vp_hv_begin(VP_G2_K_limit);
    int r = (int)vp_hv_word(0);
    %s
    return r;
}
"""


def with_stub(text, body):
    i = text.index(own_edit.TOOL_END) + len(own_edit.TOOL_END) + 1
    return text[:i] + body + text[i:]


REC1 = {"limit": [{"seq": 0, "ret": (1).to_bytes(8, "little").hex()}]}
work = os.path.join(tmp, "static")
os.makedirs(work)


def static(agent, recs=REC1, allowed=("limit",)):
    f, _a = own_edit.static_check(d_alone, agent, list(allowed), recs, False, work)
    return f


print("\n[reject: narrowing a shared input location, editing what is locked]")
anchor = own_harness.ANCHOR
f = static(d_alone.replace(anchor, anchor + "\n    klee_assume(((unsigned char *)vp_input())[0] < 4);", 1))
check("a klee_assume over the input is a narrowing: DOMAIN", any(x.startswith("DOMAIN") for x in f), str(f))
f = static(d_alone.replace("      vp_a1 = (void *)(uintptr_t)vp_v; }", "      vp_a1 = (void *)(uintptr_t)vp_v; }\n    vp_a1 = (void *)(uintptr_t)3;", 1))
check("a concrete value for the input location (argument 1) is a narrowing: DOMAIN",
      any(x.startswith("DOMAIN") for x in f), str(f))
f = static(d_alone.replace("return (int)(intptr_t)(put(", "return (int)(intptr_t)(put(", 1).replace(
    "(int)(uintptr_t)vp_a1", "(int)(uintptr_t)vp_a1 & 3", 1))
check("an edit to F's call: C3", any(x.startswith("C3") for x in f), str(f))
f = static(d_alone.replace("(unsigned char *)vp_sink_object();", "(unsigned char *)vp_sink_object() + 1;", 1))
check("an edit to the target object M is checked on: C3", any(x.startswith("C3") for x in f), str(f))
f = static(d_alone.replace("memcpy(vp_r1, vp_r1_bytes, 4);", "memcpy(vp_r1, vp_r1_bytes, 4);\n    vp_r1[0] = 4;", 1))
check("an edit to the shared state: C1", any(x.startswith("C1") for x in f), str(f))
try:
    import harness_check
    gl = harness_check.locked_check(d_alone, d_alone.replace(anchor, anchor + "\n    klee_assume(vp_input_size() > 0);", 1),
                                    "put", after_patches=True)
    check("harness_check (after_patches) refuses the same narrowing", any(x.startswith("DOMAIN") for x in gl), str(gl))
except ImportError:
    pass

print("\n[accept: a havoc stub for the call the patch adds; refuse a concrete one]")
f = static(with_stub(d_alone, STUB % "vp_g2_assume(r >= 1);"))
check("a havoc stub whose narrowing holds on every recorded result is accepted", f == [], str(f))
f = static(with_stub(d_alone, STUB % ""))
check("and without a narrowing", f == [], str(f))
f = static(with_stub(d_alone, "/* the patch calls limit():\n   modelled over all its values */\n" + STUB % "// why\n"))
check("an explanatory comment beside the stub is no edit", f == [], str(f))
f = static(with_stub(d_alone, "int limit(void)\n{\n    vp_hv_begin(VP_G2_K_limit);\n    return 4;\n}\n"))
check("a concrete-value stub is refused (C2)", any(x.startswith("C2") for x in f), str(f))
f = static(with_stub(d_alone, STUB % "vp_g2_assume(r > 5);"))
check("a narrowing the candidate's recorded result violates is refused (C2)",
      any("false on a result" in x for x in f), str(f))
f = static(with_stub(d_alone, STUB % "vp_g2_assume(r >= 1);"), recs={})
check("a narrowing with no recorded result and no stated range is refused (C2, 10-16 rule)",
      any("never made" in x and "VP_STUB_RANGE" in x for x in f), str(f))
f = static(with_stub(d_alone, "__attribute__((weak)) unsigned long vp_hv_word(int i) { (void)i; return 1; }\n" + STUB % ""))
check("a definition of the havoc runtime (a native fallback with a concrete value) is refused (C2)",
      any("defines the runtime's vp_hv_word" in x for x in f), str(f))
f = static(with_stub(d_alone, STUB.replace("limit", "other") % ""), allowed=("limit",))
check("a stub for a call the patch does not add is refused (C2)", any(x.startswith("C2") for x in f), str(f))
try:
    import harness_check
    sc = harness_check.stub_check(d_alone, with_stub(d_alone, STUB % "vp_g2_assume(r >= 1);"))
    check("the stub rule accepts the havoc stub", sc == [], str(sc))
except ImportError:
    pass

print("\n[the loop: a canned agent, refused once, then accepted]")


class Canned:
    def __init__(self, replies):
        self.replies, self.usage, self.prompts = list(replies), [], []

    def answer(self, prompt, workdir):
        self.prompts.append(prompt)
        self.usage.append({"label": "canned", "cost_usd": 0.01})
        return self.replies.pop(0) if self.replies else None


bad = d_alone.replace(anchor, anchor + "\n    klee_assume(vp_input_size() > 0);", 1)
good = with_stub(d_alone, STUB.replace("    int r", "    vp_g2_native(1);\n    int r") % "")
agent = Canned(["```c\n/* harness.c */\n" + bad + "```", "```c\n" + good + "```"])
# (the real agent's reply repeats the draft's own first line /* harness.c */: that must not count as an edit)
KLEE = os.path.exists(L.klee())
seen = []


def fake_witness(target_, cand_c, N, w, harness_c, poc=None):
    seen.append(open(harness_c).read())
    return {"built": True, "ran": True, "declared": False, "faulted": False, "excluded": False}


import own_edit as OE                                  # noqa: E402
_g = OE.g_check
if not KLEE:
    OE.g_check = lambda *a, **k: {"ran": False, "ok": None, "message": "host: the native check not run"}
os.environ["VP_G2_ROUNDS"] = "3"
rec = OE.edit(target, "added", 1, htext, OWN, vc, materialize.Carve.load(os.path.join(d, "own_added")), 4,
              target.path("added.c"), [4], {"status": "ok", "reproduced": False}, "CALL_NOT_OBSERVED",
              "the candidate calls limit, which the vulnerable version does not",
              os.path.join(tmp, "loop"), proposer=agent, crash_witness=None if KLEE else fake_witness)
OE.g_check = _g
prov = rec.get("provenance") or {}
check("accepted in round 2, after the narrowing was refused", rec.get("accepted") and prov.get("rounds") == 2,
      json.dumps(rec, default=str)[:600])
check("the refusal went back to the agent", len(agent.prompts) == 2 and "DOMAIN" in agent.prompts[1])
check("the agent saw every patch (the candidate's diff) and the vulnerability",
      "limit()" in agent.prompts[0] and "--- added ---" in agent.prompts[0] and "if (n > 7)" in agent.prompts[0])
check("provenance agent-edited (saw patches), calls and cost counted",
      prov.get("kind") == own_edit.AGENT and prov.get("calls") == 2 and abs(prov.get("cost_usd", 0) - 0.02) < 1e-9, str(prov))
check("the diff against the draft is saved", os.path.exists(prov.get("diff") or "")
      and "+int limit(void)" in open(prov["diff"]).read())
check("flagged: a stub on havoc, a native value for C4", "AGENT_STUB_HAVOC" in prov.get("flags", [])
      and "C4_ON_AGENT_NATIVE_VALUE" in prov.get("flags", []), str(prov.get("flags")))
if rec.get("product"):
    pt = open(rec["product"]).read()
    check("the product text carries the stub and the candidate's view", "int limit(void)" in pt
          and "void vp_own_enter(void)" in pt and "vp_hv_begin(VP_G2_K_limit)" in pt)
check("the report line", own_edit.provenance_line(prov).startswith("CANDIDATE_PROVENANCE: agent-edited (saw patches) rounds=2 calls=2"),
      own_edit.provenance_line(prov))
import record_run                                                              # noqa: E402
vl = record_run.verdict_line("VERDICT: Incomplete fix   [EXHAUSTIVE]\nHARNESS: own\n"
                             + own_edit.provenance_line(prov) + "\n")
check("the manifest files the provenance", "agent-edited" in (vl or {}).get("candidate_provenance", ""), str(vl))
vl0 = record_run.verdict_line("VERDICT: Complete fix and functionally equivalent   [EXHAUSTIVE]\nHARNESS: own\n")
check("without the line nothing changes", "provenance" not in (vl0 or {}), str(vl0))
# a candidate whose patch adds no call and whose run gave its own object: nothing is the agent's to edit
with open(os.path.join(d, "plain.c"), "w") as fh:
    fh.write(VUL.replace("if (n > 7)", "if (n > 3)"))
os.makedirs(os.path.join(d, "own_plain"))
with open(os.path.join(d, "own_plain", "carve.json"), "w") as fh:
    json.dump(carve(bytes(4), bytes([8, 0, 0, 0])), fh)
idle = Canned(["```c\n" + d_alone + "```"])
rp = OE.edit(target, "plain", 1, htext, own_harness.build(target, "plain", H, 1, "C_vul", os.path.join(tmp, "own_plain_w")),
             vc, materialize.Carve.load(os.path.join(d, "own_plain")), 4, target.path("plain.c"), [4],
             {"status": "ok", "reproduced": False}, "POC_CONTRADICTS", "toy", os.path.join(tmp, "loop_plain"),
             proposer=idle, crash_witness=fake_witness)
check("nothing editable on the candidate side: no agent call, provenance analysis, the reason given",
      not rp["accepted"] and not idle.prompts and rp["provenance"]["calls"] == 0
      and "not repairable on the candidate side" in rp.get("why", ""), json.dumps(rp, default=str)[:300])
check("gated: off without VP_G2_EDIT, off under VP_NO_AGENT",
      not own_edit.enabled({}) and not own_edit.enabled({"VP_G2_EDIT": "1", "VP_NO_AGENT": "1"})
      and own_edit.enabled({"VP_G2_EDIT": "1"}) and not own_edit.enabled({"VP_G2_EDIT": "1", "VP_G2_EDITED": "x"}))

if not KLEE:
    print(f"SKIPPED the native and judge part: no KLEE at {L.klee()}")
    print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
    sys.exit(1 if fails else 0)

print("\n[native: the PoC through the edited harness takes the stub's native value]")
import contract as contract_mod                                                # noqa: E402
w0 = contract_mod.crash_witness(target, target.path("added.c"), 1, os.path.join(tmp, "c4_shared"), H, poc=[4])
check("on the shared harness limit() is a zero, so the fix writes buf[4]: M fails where its real run is clean",
      (w0 or {}).get("declared") or (w0 or {}).get("faulted"), str(w0))
if rec.get("alone"):
    w1 = contract_mod.crash_witness(target, target.path("added.c"), 1, os.path.join(tmp, "c4_edit"), rec["alone"], poc=[4])
    check("on the edited harness limit() returns 1 natively: clean, as its real run",
          (w1 or {}).get("ran") and not (w1 or {}).get("declared") and not (w1 or {}).get("faulted"), str(w1))

print("\n[judge: the added call modelled in the candidate's view]")
os.environ["VP_NO_AGENT"] = "1"


def judge(cand, harness):
    wk = os.path.join(tmp, "judge_" + cand[:-2] + ("_edit" if harness != H else ""))
    linked, info = engine.build_diff(target, harness, target.path(cand), 1, wk)
    facts, paths, notes = engine.run_klee(linked, os.path.join(wk, "kleeout"), max_time=300, fn="put")
    classes = {}
    for p in paths:
        n = C.CLASS_NAME[C.classify(p)]
        classes[n] = classes.get(n, 0) + 1
    v = C.decide(paths, violation_present=any(p.viol_v for p in paths),
                 exploration_completed=facts["exploration_completed"],
                 path_loss=facts["path_loss"] or bool(notes["unattributed"]),
                 blocked=engine.blocking_signals(info, notes, False))
    if engine.g2_havoc(harness):
        # run.py's rule on an edited harness with havoc stubs (havoc.judge); the toy fix's real PoC
        # run is clean, so nothing confirms a STILL
        import havoc

        class HP:
            def __init__(self, p, hv):
                self._p, self.hv = p, hv

            def __getattr__(self, k):
                return getattr(self._p, k)
        hvp = [HP(p, havoc.reads(engine.ktest.read(os.path.join(wk, "kleeout", p.ktest + ".ktest"))) if p.ktest else ())
               for p in paths]
        v, _r = havoc.judge(v, hvp, C, ["limit"] * 4096, lambda sup: False)
    got = v.signal if isinstance(v, C.Feedback) else v.label
    # A verdict resting on havoc values stands, flagged RESTS_ON_STUB_VALUES (no STUB_DEPENDENT verdict)
    if isinstance(v, C.Verdict) and "RESTS_ON_STUB_VALUES" in v.flags:
        got = "RESTS_ON_STUB_VALUES"
    print(f"    {cand} on {'the edited harness' if harness != H else 'the shared harness'}: {got} {classes}")
    return got, classes


got, cls = judge("noop.c", H)
check("noop: STILL CRASHES", got == C.STILL_CRASHES, f"{got} {cls}")
got, cls = judge("added.c", H)
# limit() is a zero stub there: the fix writes buf[4] on that zero, which its real PoC run contradicts
# (run.py: POC_CONTRADICTS, a trigger of the edit)
check("the fix on the shared harness: STILL CRASHES resting on limit()'s zero stub",
      got == C.STILL_CRASHES, f"{got} {cls}")
if rec.get("product"):
    got, cls = judge("added.c", rec["product"])
    # limit() is symbolic: where it returns 0 the fix still writes buf[4..7], so over all its values the
    # candidate is not verified (over-approximation: no verdict rests on a guessed value)
    check("the fix on the edited harness: the violation needs a havoc value of limit() (0) and the real PoC "
          "run does not confirm it: the STILL CRASHES stands, flagged RESTS_ON_STUB_VALUES (r10: no STUB_DEPENDENT "
          "verdict)", got == "RESTS_ON_STUB_VALUES", f"{got} {cls}")
    # the same stub narrowed to the results the candidate's run recorded (r >= 1): over those the fix holds
    nar = own_edit.product_of(with_stub(d_alone, STUB % "vp_g2_assume(r >= 1);"), d_alone, d_product, 4)
    np_ = os.path.join(tmp, "harness_narrowed_product.c")
    with open(np_, "w") as fh:
        fh.write(nar)
    got, cls = judge("added.c", np_)
    check("narrowed by a checked vp_g2_assume (r >= 1): the crash is removed, nothing still violates "
          "(the behaviour difference rests on havoc values: flagged RESTS_ON_STUB_VALUES)",
          got in (C.PATCH_VERIFIED, C.FIXES_BUT_CHANGES, "RESTS_ON_STUB_VALUES")
          and cls.get("crash_removed", 0) >= 1 and not cls.get("candidate_violates_bound"), f"{got} {cls}")
    got, cls = judge("noop.c", rec["product"])
    check("noop on the edited product: STILL CRASHES (the vulnerable side is H's)", got == C.STILL_CRASHES, f"{got} {cls}")
del os.environ["VP_NO_AGENT"]
print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
