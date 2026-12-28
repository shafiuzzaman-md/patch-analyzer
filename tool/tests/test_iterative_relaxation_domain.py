#!/usr/bin/env python3
"""test_iterative_relaxation_domain.py -- the input domain by iterative relaxation from the PoC: the concrete reproduction first, then the
dependency analysis's locations held by klee_assume, then the agent relaxing one constraint a step.

1. outcome_of (a reverted step told apart from a run out of time), assumes_for, apply_step, next_default, parse_step.
2. relax: the concrete run must fail M (else the environment, no relaxation); the held symbolic run must fail M; a
   step whose run loses the violation is reverted and the state stands; the domain is the relaxed bytes in the
   violating paths' constraints.
3. the agent: it sees the tool's proposal and the steps so far, may override it, add locations or stop; a step it
   cannot take does not end the relaxation.
4. wiring: synthesis derives the domain by relaxation, validates it, and runs it again where the agent adds locations.
Stand-in runs; the symbolic runs themselves run in the reruns. Ends with ALL TESTS PASSED.
"""
import os, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
sys.path.insert(0, os.path.dirname(HERE))
import widen as WD, materialize, synthesize, domain_gate as DG                # noqa: E402
os.environ["VP_RELAX_STEPWISE"] = "1"   # this file tests the tool's own stepping loop, which is kept
                                       # as the fallback and the baseline; the one round is tested in
                                       # test_agent_instrument_round.py
fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:300]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

print("[1. pieces]")
check("a violating run", WD.outcome_of({"violating": 2, "paths": 5, "completed": True}) == WD.VIOLATING)
check("no violation, explored fully", WD.outcome_of({"violating": 0, "paths": 5, "completed": True}) == WD.NO_VIOLATION)
check("no violation, out of time", WD.outcome_of({"violating": 0, "paths": 5, "completed": False}) == WD.OUT_OF_TIME)
check("the PoC outside the domain", WD.outcome_of({"violating": 3, "refusal": "POC_OUTSIDE_DOMAIN"}) == WD.POC_OUTSIDE)
check("a run that did not happen", WD.outcome_of({"error": "boom"}).startswith("the run did not happen"))
poc = bytes([0x41, 0x05, 0x07])
a = WD.assumes_for([(0, 0), (0, 1), ("arg", 2, 0)], poc, {0, 2}, [((1,), 0, 300)])
check("an equality a held byte, a range a bounded variable, nothing a freed one",
      a == ["vp_in[0] == 0x41", "vp_in[2] == 0x07", WD.range_expr([1], 0, 300)], a)
groups = [{"kind": "argument", "line": 9, "idx": [0, 1]}, {"kind": "captured", "line": 7, "idx": [2]}]
locs = [("arg", 2, 0), ("arg", 2, 1), (0, 4)]
check("the first variable freed whole first", WD.next_default(groups, {0, 1, 2}, [], set()) == {"free_group": 0})
check("then bounded by a window at its first width",
      WD.next_default(groups, {0, 1, 2}, [], {("free_group", 0)}) == {"range_group": 0, "step": 1})
check("then its lowest held byte, once the window has been offered at every width",
      WD.next_default(groups, {0, 1, 2}, [],
                      {("free_group", 0)} | {("range_group", 0, i, i) for i in range(WD.RANGE_STEPS)})
      == {"free_byte": 0})
check("the next variable once the first is relaxed", WD.next_default(groups, {2}, [], set()) == {"free_group": 1})
check("nothing held: no step", WD.next_default(groups, set(), [], set()) is None)
h, r, k = WD.apply_step(groups, locs, poc, {0, 1, 2}, [], {"range_group": 0, "range": [0, 64]})
check("a range relaxes its bytes and records itself with its window",
      h == {2} and r == [((0, 1), 0, 64)] and k == ("range_group", 0, 0, 64), (h, r, k))
h2, r2, _k = WD.apply_step(groups, locs, poc, h, r, {"hold_group": 0})
check("holding a variable again drops its range", h2 == {0, 1, 2} and r2 == [], (h2, r2))
try:
    WD.apply_step(groups, locs, poc, {2}, [], {"free_byte": 0})
    check("a byte already free is not a step", False)
except ValueError as e:
    check("a byte already free is not a step", "not held" in str(e))
check("the agent's step parsed", WD.parse_step('x\n```json\n{"free_byte": 2}\n```') == {"free_byte": 2})
check("the agent accepts the proposal", WD.parse_step('```json\n{"accept": true}\n```') == {"accept": True})
check("no step in the reply", WD.parse_step("just prose") is None)
check("the step named for the record", "free argument whole" in WD.step_text(groups, locs, {"free_group": 0}))

print("[2. relax]")
cv = materialize.Carve({"format": "carve/v1", "target": "t", "function": "f", "target_region": 0, "pointer_bytes": 8,
                        "crash": {"line": 1}, "args": [{"index": 2, "kind": "int", "value": 26}],
                        "regions": [{"id": 0, "size": 16, "role": "target", "base_addr": 4096,
                                     "bytes_inline": "00" * 16}]}, "/nonexistent")
class T:
    function, report, ret, params = "f", {"frame": [0, "f", "v.c", 9], "kind": "heap-buffer-overflow"}, "int", []
    poc = {}
    def path(self, n): return os.path.join(tempfile.gettempdir(), "vp_test_iterative_relaxation_domain_" + n)
base_h = "void s(void) {\n    unsigned char *vp_in = (unsigned char *)vp_input();\n}\n"
saved = (WD.run, WD.contributing, materialize.emit_harness, materialize.write_region_blobs, DG.plan_for,
         DG.signature_of, DG.probe)
texts, probes = [], []
def restore():
    (WD.run, WD.contributing, materialize.emit_harness, materialize.write_region_blobs, DG.plan_for,
     DG.signature_of, DG.probe) = saved
try:
    materialize.emit_harness = lambda *a, **k: base_h
    materialize.write_region_blobs = lambda *a, **k: None
    DG.plan_for = lambda carve, ls, n, *a: {"poc": bytes([0x41, 0x05, 0x07])[:n]}
    DG.signature_of = lambda t: None
    WD.contributing = lambda *a, **k: [{"kind": "argument", "line": 9, "bytes": [("arg", 2, 0), ("arg", 2, 1)]},
                                       {"kind": "captured", "line": 7, "bytes": [(0, 4)]}]
    DG.probe = lambda *a, **k: (probes.append(1) or
                                {"poc": {"declared": True, "excluded": False, "faulted": False}, "poc_bytes": "41",
                                 "locs": {}})
    # the concrete run does not fail M: the environment, and no relaxation is attempted
    DG.probe = lambda *a, **k: {"poc": {"declared": False, "excluded": False, "faulted": True}, "poc_bytes": "41",
                                "locs": {}}
    WD.run = lambda *a, **k: {"violating": 1, "paths": 2, "completed": True, "safe": True, "used": [0]}
    w = WD.relax(T(), cv, "", tempfile.mkdtemp(), 5, 600)
    check("the concrete run does not fail M: the environment, no step run",
          not w["ok"] and "do not fail M natively" in w["stop"] and not w["steps"], w.get("stop"))
    check("the concrete run is recorded", w["concrete"]["ok"] is False and "faulted" in w["concrete"]["detail"], w.get("concrete"))
    DG.probe = lambda *a, **k: {"poc": {"declared": True, "excluded": False, "faulted": False}, "poc_bytes": "41",
                                "locs": {}}
    # the held symbolic run does not fail M either: the environment
    WD.run = lambda *a, **k: {"violating": 0, "paths": 1, "completed": False, "safe": True, "used": []}
    w = WD.relax(T(), cv, "", tempfile.mkdtemp(), 5, 600)
    check("the held path does not fail M: the environment, one step only",
          not w["ok"] and "does not fail M symbolically" in w["stop"] and len(w["steps"]) == 1, w.get("stop"))
    check("its outcome names the time limit", WD.OUT_OF_TIME in w["steps"][0]["outcome"], w["steps"][0])
    # freeing the captured variable loses the violation: reverted, the arguments' domain stands
    def run3(target, text, n, poc_b, work, seconds):
        texts.append(text)
        free = [k for k in range(n) if f"vp_in[{k}] ==" not in text]
        if 2 in free:                               # the captured byte free: no violation, explored fully
            return {"violating": 0, "paths": 6, "completed": True, "safe": True, "used": []}
        return {"violating": 2, "paths": 5, "completed": True, "safe": True, "used": free}
    WD.run, texts[:] = run3, []
    w = WD.relax(T(), cv, "", tempfile.mkdtemp(), 5, 600)
    check("the first run holds every location at its PoC value",
          all(f"vp_in[{k}] == 0x" in texts[0] for k in range(3)), texts[0])
    check("a step that loses the violation is reverted",
          any(s["outcome"] == WD.NO_VIOLATION and not s["kept"] for s in w["steps"]), w["steps"])
    check("the domain is the relaxed bytes in the violating paths' constraints",
          w["ok"] and w["locs"] == [["arg", 2, 0], ["arg", 2, 1]] and w["held"] == [[0, 4]], w)
    check("the rule says the relaxation", w["rule"] == WD.RULE52, w.get("rule"))
    check("the steps are recorded in order, each with its outcome",
          [s["outcome"] for s in w["steps"]][0] == WD.VIOLATING and len(w["steps"]) >= 2, w["steps"])

    print("[3. the agent]")
    prompts, replies = [], ['```json\n{"free_byte": 0}\n```', '```json\n{"free_byte": 0}\n```',
                            '```json\n{"done": true}\n```']
    class Agent:
        unavailable = refused = rate_limited = None
        def ready(self): return True, ""
        def answer(self, prompt, workdir):
            prompts.append(prompt)
            return replies.pop(0) if replies else None
    WD.run = lambda *a, **k: {"violating": 2, "paths": 5, "completed": True, "safe": True,
                              "used": [k for k in range(3)]}
    w = WD.relax(T(), cv, "", tempfile.mkdtemp(), 5, 600, agent=Agent(), facts_md="# facts")
    p0 = prompts[0]
    check("the prompt gives the assertion, the marked variables and the tool's proposal",
          "M, the assertion" in p0 and "The marked variables:" in p0 and "The step the tool proposes next" in p0, p0[:200])
    check("the prompt says the PoC already fails M natively", "already fail M natively" in p0)
    check("the prompt does not ask the agent to reproduce or trigger the bug",
          "Reproduce" not in p0 and "run_program" not in p0, p0[:400])
    check("the agent's own step is taken over the proposal",
          any("free region 0 offset 4" in s["label"] or "free argument 2 byte 0" in s["label"] for s in w["steps"]),
          [s["label"] for s in w["steps"]])
    check("a step the state cannot take does not end the relaxation",
          any("not a step this state can take" in s["outcome"] for s in w["steps"]) and w["ok"], w["steps"])
    check("the agent's rounds are recorded with the proposal beside the step",
          w["agent_rounds"] and "proposal" in w["agent_rounds"][0], w.get("agent_rounds"))
    replies[:] = ['```json\n{"add": [{"region": 0, "off": 9}]}\n```']
    w = WD.relax(T(), cv, "", tempfile.mkdtemp(), 5, 600, agent=Agent(), facts_md="# facts")
    check("a step that adds locations ends this pass and names them",
          not w["ok"] and w.get("add") == [{"region": 0, "off": 9}] and "adds 1 location" in w["stop"], w.get("stop"))
finally:
    restore()

print("[4. wiring]")
src = open(os.path.join(L.CONTRACT_SYNTHESIS, "synthesize.py")).read()
check("synthesis derives the domain by relaxation", "w = self.domain_relax(carve, closure_text, workdir)" in src)
check("the mechanical widening is no longer the step",
      "w = WD.widen(self.target, carve, closure_text" not in src)
check("the relaxation's domain is validated", "v = WD.validate(self.target, carve, w.get(\"closure\")" in src)
check("a pass that adds locations runs the relaxation again",
      'if w.get("ok") or not w.get("add"):' in src and 'os.environ.get("VP_RELAX_PASSES")' in src)
check("the plan carries the relaxation's constraints and stubs",
      'got["domain_assumes"] = list(self.domain_rec.get("assumes") or [])' in src)
d = tempfile.mkdtemp(prefix="vp_test_iterative_relaxation_domain_")
class T2(T):
    def path(self, n): return os.path.join(d, n)
cp = synthesize.CarveProposer.__new__(synthesize.CarveProposer)
cp.target, cp.agent, cp.edit, cp.loop, cp.last_plan = T2(), None, False, None, None
cp.domain_rec, cp.domain_reruns = None, 0
realr, realv = WD.relax, WD.validate
try:
    WD.relax = lambda *a, **k: {"ok": True, "locs": [["arg", 2, 0]], "relaxed": [["arg", 2, 0]], "assumes": [],
                                "groups": [{"kind": "argument", "bytes": [["arg", 2, 0]]}], "rule": WD.RULE52,
                                "steps": [1], "held": []}
    WD.validate = lambda *a, **k: {"ok": True, "locs": [["arg", 2, 0]], "assumes": [], "checks": {},
                                   "held_deciders": [], "narrowing": [], "message": "reproduces and separates"}
    got = cp.domain_relax(cv, "", os.path.join(d, "w"))
    check("a validated relaxation is the domain", got["ok"] and got["locs"] == [["arg", 2, 0]], got)
    WD.validate = lambda *a, **k: {"ok": False, "checks": {}, "message": "no path keeps M"}
    got = cp.domain_relax(cv, "", os.path.join(d, "w2"))
    check("a relaxation that does not validate is no domain",
          not got["ok"] and "does not validate" in got["stop"], got)
finally:
    WD.relax, WD.validate = realr, realv
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
