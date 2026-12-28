#!/usr/bin/env python3
"""test_agentic_path_widening.py -- agentic path widening from the PoC: the tool widens, the agent updates the widening where it stops
(its variables and their order, a variable's range, the stubs), and the tool reruns and validates.

1. range_expr, variables_of, parse_update.
2. widen on the agent's variables: a location D1 refuses is not admitted; a range is assumed while its variable is
   released whole; a release whose run leaves the PoC outside is not kept; the ranges carried onto the released
   locations' indices.
3. domain_agent_widen: the prompt asks for an update of the widening (no reproduction); an update whose widening
   passes validation is the domain; a stopped widening goes back to the agent with its trace.
4. wiring: run_widening offered in synthesis, symbolic_run not. (The order of the widening and the agent is
   tested in test_iterative_relaxation_domain.)
Stand-in runs. Ends with ALL TESTS PASSED.
"""
import os, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
sys.path.insert(0, os.path.dirname(HERE))
import widen as WD, materialize, synthesize, domain_gate as DG                # noqa: E402
fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:300]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

print("[1. pieces]")
e = WD.range_expr([3, 4], 0, 300)
check("a range over the variable's bytes, the low byte first",
      e == "(((unsigned long long)vp_in[3] << 0) | ((unsigned long long)vp_in[4] << 8)) >= 0ULL && "
           "(((unsigned long long)vp_in[3] << 0) | ((unsigned long long)vp_in[4] << 8)) <= 300ULL", e)
vs = WD.variables_of([{"locations": [{"arg": 2, "byte": 0}, {"arg": 2, "byte": 1}], "range": ["0x0", 300]},
                      {"locations": [{"region": 0, "off": 4}]}, {"locations": []}, "x"])
check("the variables parsed, a range in hex taken", vs == [{"bytes": [("arg", 2, 0), ("arg", 2, 1)], "range": [0, 300]},
                                                         {"bytes": [(0, 4)], "range": None}], vs)
check("no variables: the widening's kept", WD.parse_update('```json\n{"why": "the stubs"}\n```') is None)
check("an update parsed", WD.parse_update('r\n```json\n{"variables": [{"locations": [{"region": 0, "off": 4}]}]}\n```')
      == [{"bytes": [(0, 4)], "range": None}])

print("[2. widen on the agent's variables]")
cv = materialize.Carve({"format": "carve/v1", "target": "t", "function": "f", "target_region": 0, "pointer_bytes": 8,
                        "crash": {"line": 1}, "args": [{"index": 2, "kind": "int", "value": 26}],
                        "regions": [{"id": 0, "size": 16, "role": "target", "base_addr": 4096, "bytes_inline": "00" * 16}]},
                       "/nonexistent")
class T:
    function, report, ret, params = "f", {"frame": [0, "f", "v.c", 9], "kind": "heap-buffer-overflow"}, "int", []
    poc = {}
    def path(self, n): return os.path.join(tempfile.gettempdir(), "vp_test_agentic_path_widening_" + n)
base = "void s(void) {\n    unsigned char *vp_in = (unsigned char *)vp_input();\n}\n"
saved = (WD.run, materialize.emit_harness, materialize.write_region_blobs, DG.plan_for, DG.signature_of, DG.d1)
texts = []
try:
    materialize.emit_harness = lambda *a, **k: base
    materialize.write_region_blobs = lambda *a, **k: None
    DG.plan_for = lambda carve, locs, n, *a: {"poc": bytes(n)}
    DG.signature_of = lambda t: None
    DG.d1 = lambda carve, ls: ["D1: a pointer word"] if tuple(ls[0]) == (0, 8) else []
    def fake(target, text, n, poc, work, seconds):
        texts.append(text)
        if "<= 99ULL" in text:                  # the second variable's range leaves the PoC outside
            return {"violating": 2, "paths": 4, "safe": True, "used": [0], "refusal": "POC_OUTSIDE_DOMAIN"}
        free = [k for k in range(n) if f"vp_in[{k}] == 0x" not in text]
        return {"violating": 2, "paths": 5, "completed": True, "safe": True, "used": free}
    WD.run = fake
    w = WD.widen(T(), cv, "", tempfile.mkdtemp(), 10, 600,
                 variables=[{"bytes": [("arg", 2, 0), ("arg", 2, 1)], "range": [0, 300]},
                            {"bytes": [(0, 4), (0, 8)], "range": [5, 99]}])
    check("a pointer word is not admitted", w["rejected"] and "region 0 offset 8" in w["rejected"][0], w.get("rejected"))
    check("the first run holds every location at the PoC", all(f"vp_in[{k}] == 0x" in texts[0] for k in range(3)))
    check("the range assumed while its variable is released whole", "<= 300ULL" in texts[1], texts[1])
    check("the PoC outside: the ranged release not kept, then released byte by byte without the range",
          "<= 99ULL" in texts[2] and "<= 99ULL" not in texts[3], texts[3:])
    check("the domain over all released locations", w["ok"] and w["released"] == [["arg", 2, 0], ["arg", 2, 1], [0, 4]]
          and w["locs"] == [["arg", 2, 0], ["arg", 2, 1], [0, 4]], w)
    check("the kept range carried onto the released indices",
          w["assumes_released"] == [WD.range_expr([0, 1], 0, 300)], w.get("assumes_released"))
finally:
    WD.run, materialize.emit_harness, materialize.write_region_blobs, DG.plan_for, DG.signature_of, DG.d1 = saved

print("[3. the agent updates the widening]")
prompts = []
class Agent:
    unavailable = refused = rate_limited = None
    def __init__(self, replies): self.replies = list(replies)
    def ready(self): return True, ""
    def answer(self, prompt, workdir):
        prompts.append(prompt)
        return self.replies.pop(0) if self.replies else None
d = tempfile.mkdtemp(prefix="vp_test_agentic_path_widening_")
class T2(T):
    def path(self, n): return os.path.join(d, n)
cp = synthesize.CarveProposer.__new__(synthesize.CarveProposer)
cp.target, cp.loop, cp.edit, cp.last_plan = T2(), None, True, None
cp.domain_rec, cp.domain_reruns = None, 0
draft = {"ok": False, "stop": "the PoC path does not fail M through this harness: the environment, not the domain",
         "groups": [{"kind": "argument", "line": 9, "bytes": [["arg", 2, 0]]}], "steps": []}
realw, realv = WD.widen, WD.validate
calls = []
try:
    def fw(target, carve, ctext, work, seconds=120, budget=1800, variables=None):
        calls.append((variables, ctext, os.path.exists(target.path("closure.h"))))
        if len(calls) == 1:
            return {"ok": False, "stop": "no released byte decides M", "groups": [], "steps": []}
        return {"ok": True, "locs": [["arg", 2, 0]], "released": [["arg", 2, 0]], "assumes_released": [], "steps": []}
    WD.widen = fw
    WD.validate = lambda *a, **k: {"ok": True, "locs": [["arg", 2, 0]], "assumes": [], "checks": {}, "held_deciders": [],
                                   "narrowing": [], "message": "reproduces and separates; domain 1 location(s)"}
    cp.agent = Agent(['the stub\n```c\n/* closure.h */\nint g(void);\n```\n',
                      'and a range\n```json\n{"variables": [{"locations": [{"arg": 2, "byte": 0}], "range": [0, 64]}]}\n```\n'])
    cp.domain_agent_widen(cv, "/* old */", os.path.join(d, "agent"), draft)
    p0 = prompts[0]
    check("the prompt asks for an update of the widening", "Update the widening" in p0 and "run_widening" in p0, p0[:300])
    check("the prompt does not ask to reproduce the bug or to run the program",
          "Reproduce" not in p0 and "run_program" not in p0 and "symbolic_run" not in p0)
    check("the prompt carries the widening's stop", "the environment, not the domain" in p0)
    check("round 1: the agent's stubs, the slice's variables, closure.h written during the run",
          calls[0][0] is None and "int g(void);" in calls[0][1] and calls[0][2], calls[0])
    check("round 2 sees round 1's update and the widening's stop",
          "closure changed" in prompts[1] and "no released byte decides M" in prompts[1], prompts[1][-2500:])
    check("round 2: the range and the stubs kept", calls[1][0] == [{"bytes": [("arg", 2, 0)], "range": [0, 64]}]
          and "int g(void);" in calls[1][1], calls[1])
    check("a validated update is the domain", cp.domain_rec["ok"] and cp.domain_rec["locs"] == [["arg", 2, 0]]
          and "int g(void);" in (cp.domain_rec.get("closure") or ""), cp.domain_rec)
    check("closure.h restored after the runs", not os.path.exists(T2().path("closure.h")))
    cp.domain_rec, prompts[:] = None, []
    cp.agent = Agent(["no block here"])
    os.environ["VP_DOMAIN_ROUNDS"] = "2"
    cp.domain_agent_widen(cv, "", os.path.join(d, "agent2"), draft)
    check("no update in any round: no domain", cp.domain_rec["ok"] is False and len(prompts) == 2
          and "(no update)" in prompts[1], cp.domain_rec)
finally:
    WD.widen, WD.validate = realw, realv
    os.environ.pop("VP_DOMAIN_ROUNDS", None)

print("[4. wiring]")
from agent import phase1_tools                                                # noqa: E402
os.environ["VP_L_LOOP"], os.environ["VP_L_PHASE"] = "1", "synthesis"
names = {t["name"] for t in phase1_tools.tools_list()}
check("run_widening offered in synthesis, symbolic_run not", "run_widening" in names and "symbolic_run" not in names, names)
# the order (the widening, then the agent where it stopped) is tested in test_iterative_relaxation_domain
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
