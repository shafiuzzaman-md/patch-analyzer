#!/usr/bin/env python3
"""test_agent_instrument_round.py -- the agent explores with an instrument inside one round and submits the domain once.

1. write_state / read_state / state_text: the harness is held on disk for the instrument, the locations the agent
   frees are symbolic and the rest held at the PoC's values, and the agent's constraints are assumed.
2. parse_submit takes the free locations and the constraints and drops a location outside the marked list;
   discharge_assume negates any constraint with !(...) and keeps the other constraints in force.
3. relax in one round: a submitted domain is validated and every constraint discharged, a refused constraint sends
   the answer back with the reason, one named an invariant is applied and recorded as an assumption, a domain that
   does not separate is sent back, and a submission that never holds up falls back to the tool's stepping loop.
4. the prompt puts the stable material before the volatile tail; relax_run is offered in synthesis.
Stand-in runs. Ends with ALL TESTS PASSED.
"""
import os, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
sys.path.insert(0, os.path.dirname(HERE))
import widen as WD, materialize, domain_gate as DG                            # noqa: E402
fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:300]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

BASE = "void s(void) {\n    unsigned char *vp_in = (unsigned char *)vp_input();\n}\n"
LOCS = [("arg", 2, 0), ("arg", 2, 1), (0, 4)]
POC = bytes([0x64, 0x00, 0x07])
d = tempfile.mkdtemp(prefix="vp_test_agent_instrument_round_")

print("[1. the state on disk]")
p = WD.write_state(os.path.join(d, "st"), LOCS, POC, BASE, "/* cl */")
st = WD.read_state(p)
check("the state round trips", st and st["n"] == 3 and st["poc"] == POC and st["locs"] == LOCS, st)
t1 = WD.state_text(st, [0, 1], [])
check("the freed locations are symbolic and the rest held",
      "vp_in[2] == 0x07" in t1 and "vp_in[0] ==" not in t1 and "vp_in[1] ==" not in t1, t1)
t2 = WD.state_text(st, [0, 1], ["vp_in[0] < 9"])
check("the agent's constraints are assumed", "klee_assume(vp_in[0] < 9)" in t2, t2)
t3 = WD.state_text(st, [0, 1, 2], [])
check("freeing everything holds nothing", "== 0x" not in t3, t3)
check("no state, no instrument", WD.read_state(os.path.join(d, "nope.json")) is None)

print("[2. the answer and the discharge]")
g = WD.parse_submit('x\n```json\n{"free": [0, 1, 7], "assumes": ["vp_in[0] < 9"], "invariant": ["vp_in[1] == 0"]}\n```', 3)
check("the free locations are taken and one outside the list dropped", g["free"] == [0, 1], g)
check("the constraints and the invariants are taken",
      g["assumes"] == ["vp_in[0] < 9"] and g["invariant"] == ["vp_in[1] == 0"], g)
check("no block, no answer", WD.parse_submit("prose only", 3) is None)
calls = []
def runner(res):
    def go(label, free, asm):
        calls.append({"label": label, "free": list(free), "asm": list(asm)})
        return dict(res)
    return go
dis = WD.discharge_assume(runner({"violating": 1, "paths": 4, "completed": True, "witness": "ab"}),
                          [0, 1], ["vp_in[0] < 9", "vp_in[1] > 2"], 0)
check("a violating input outside the constraint refutes it", dis["verdict"] == WD.REFUTED and dis["witness"] == "ab", dis)
check("the negation is !(...) and the other constraints stay in force",
      calls[-1]["asm"] == ["vp_in[1] > 2", "!(vp_in[0] < 9)"], calls[-1])
dis = WD.discharge_assume(runner({"violating": 0, "paths": 4, "completed": True}), [0], ["vp_in[0] < 9"], 0)
check("none with the exploration completed proves it", dis["verdict"] == WD.PROVED, dis)
dis = WD.discharge_assume(runner({"violating": 0, "paths": 4, "completed": False}), [0], ["vp_in[0] < 9"], 0)
check("none with the exploration stopped is not found", dis["verdict"] == WD.NOT_FOUND, dis)

print("[3. one round]")
cv = materialize.Carve({"format": "carve/v1", "target": "t", "function": "f", "target_region": 0, "pointer_bytes": 8,
                        "crash": {"line": 1}, "args": [{"index": 2, "kind": "int", "value": 100}],
                        "regions": [{"id": 0, "size": 16, "role": "target", "base_addr": 4096,
                                     "bytes_inline": "00" * 16}]}, "/nonexistent")
class T:
    function, ret, params = "f", "int", []
    report = {"frame": [0, "f", "v.c", 9], "kind": "heap-buffer-overflow", "access": "READ of size 4"}
    poc, name, vulnerable, directory = {}, "t", "vul.c", d
    def path(self, n): return os.path.join(d, n)
saved = (WD.run, WD.contributing, DG.plan_for, DG.signature_of, DG.probe, WD.relax_facts, WD.encode)
asked = []
class Agent:
    unavailable = refused = rate_limited = None
    def __init__(self, seq): self.seq = list(seq)
    def ready(self): return True, ""
    def answer(self, prompt, workdir):
        asked.append(prompt)
        return self.seq.pop(0) if self.seq else None
try:
    DG.plan_for = lambda carve, ls, n, *a: {"poc": POC[:n]}
    DG.signature_of = lambda t: None
    WD.relax_facts = lambda *a, **k: "# the report, the PoC run and the code"
    WD.encode = lambda *a, **k: {"ok": False}
    WD.contributing = lambda *a, **k: [{"kind": "argument", "line": 9, "bytes": [("arg", 2, 0), ("arg", 2, 1)]},
                                       {"kind": "captured", "line": 7, "bytes": [(0, 4)]}]
    DG.probe = lambda *a, **k: {"poc": {"declared": True, "excluded": False, "faulted": False}, "poc_bytes": "64",
                                "locs": {}}
    def run_ok(target, text, n, poc_b, work, seconds):
        free = [k for k in range(n) if f"vp_in[{k}] ==" not in text]
        if "!(" in text:                             # the discharge: nothing violates outside the constraint
            return {"violating": 0, "paths": 4, "completed": True, "safe": True, "used": []}
        return {"violating": 2, "paths": 6, "completed": True, "safe": True, "used": free}
    WD.run = run_ok
    asked[:] = []
    w = WD.relax(T(), cv, "", os.path.join(d, "r1"), 5, 600,
                 agent=Agent(['```json\n{"free": [0, 1, 2], "assumes": ["vp_in[0] < 200"]}\n```']), base_text=BASE)
    check("a submitted domain is the domain", w["ok"] and len(w["locs"]) == 3, w)
    check("the constraint was discharged and kept", len(w.get("discharges") or []) == 1
          and w["discharges"][0]["verdict"] == WD.PROVED and w.get("assumes") == ["vp_in[0] < 200"], w.get("assumes"))
    check("one agent round only, not one per step", len(asked) == 1 and len(w.get("agent_rounds") or []) == 1,
          (len(asked), w.get("agent_rounds")))
    check("the state was written for the instrument", w.get("state") and os.path.exists(w["state"]), w.get("state"))
    # a constraint the discharge refutes: the answer goes back with the reason, then the agent drops it
    def run_refute(target, text, n, poc_b, work, seconds):
        free = [k for k in range(n) if f"vp_in[{k}] ==" not in text]
        if "!(" in text:
            return {"violating": 1, "paths": 4, "completed": True, "safe": True, "used": [], "witness": "cd"}
        return {"violating": 2, "paths": 6, "completed": True, "safe": True, "used": free}
    WD.run = run_refute
    asked[:] = []
    w = WD.relax(T(), cv, "", os.path.join(d, "r2"), 5, 600, agent=Agent([
        '```json\n{"free": [0, 1, 2], "assumes": ["vp_in[0] < 200"]}\n```',
        '```json\n{"free": [0, 1, 2], "assumes": []}\n```']), base_text=BASE)
    check("a refused constraint sends the answer back with the reason",
          len(asked) == 2 and "refused" in asked[1] and "cd" in asked[1], asked[1][-400:] if len(asked) > 1 else asked)
    check("and the domain without it stands", w["ok"] and w.get("assumes") == [], w.get("assumes"))
    # the same constraint named an invariant: applied, and recorded as an assumption with the witness
    asked[:] = []
    w = WD.relax(T(), cv, "", os.path.join(d, "r3"), 5, 600, agent=Agent([
        '```json\n{"free": [0, 1, 2], "assumes": ["vp_in[0] < 200"], "invariant": ["vp_in[0] < 200"]}\n```']),
        base_text=BASE)
    a = w.get("assumptions") or []
    check("an invariant constraint is applied and recorded with its witness",
          w["ok"] and a and "excludes violating inputs" in a[0] and "cd" in a[0], (a, w.get("assumes")))
    # a domain that does not separate goes back, and a submission that never holds up falls back to stepping
    def run_nosep(target, text, n, poc_b, work, seconds):
        free = [k for k in range(n) if f"vp_in[{k}] ==" not in text]
        return {"violating": 3, "paths": 3, "completed": True, "safe": False, "used": free}
    WD.run = run_nosep
    asked[:] = []
    w = WD.relax(T(), cv, "", os.path.join(d, "r4"), 5, 600, agent=Agent([
        '```json\n{"free": [0, 1, 2], "assumes": []}\n```',
        '```json\n{"free": [0, 1, 2], "assumes": []}\n```']), base_text=BASE, steps=3)
    # the fallback stepping loop asks again after the submissions fail, so only the second prompt is pinned here
    check("a domain that does not separate is sent back with that reason",
          len(asked) >= 2 and "does not separate" in asked[1],
          (len(asked), [p[:60] for p in asked[1:2]]))
    check("a submission that never holds up falls back to the tool's stepping loop",
          w.get("submit_failed") and len(w["steps"]) > 2, (w.get("submit_failed"), len(w.get("steps") or [])))
finally:
    (WD.run, WD.contributing, DG.plan_for, DG.signature_of, DG.probe, WD.relax_facts, WD.encode) = saved

print("[4. the prompt order and the instrument]")
rec = {"groups": [{"kind": "argument", "line": 9, "bytes": [[0, 0]]}], "concrete": {"ok": True},
       "steps": [{"label": "the PoC path alone", "outcome": WD.VIOLATING}]}
p = WD.submit_prompt(T(), "# Facts: t\n## The objects\n- 0: 8 bytes\n",
                     [{"kind": "argument", "line": 9, "idx": [0, 1]}, {"kind": "captured", "line": 7, "idx": [2]}],
                     LOCS, rec, [{"round": 1, "plan": "free [0]", "validation": "the domain does not separate"}])
i_code, i_hist = p.find("# The facts (patch-blind)"), p.find("# Your answer in round 1")
check("the stable facts come before the volatile history", 0 < i_code < i_hist, (i_code, i_hist))
check("the marked locations are numbered for the instrument", "[0] argument 2 byte 0" in p, p[:600])
check("the prompt tells the agent to explore with relax_run and answer once",
      "Explore with relax_run" in p and "then answer once" in p)
check("the prompt states the discharge and that freeing never needs one",
      "is discharged" in p and "prefer freeing to constraining" in p)
from agent import phase1_tools                                                # noqa: E402
os.environ["VP_L_LOOP"], os.environ["VP_L_PHASE"] = "1", "synthesis"
check("relax_run is offered in synthesis", "relax_run" in {x["name"] for x in phase1_tools.tools_list()})
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
