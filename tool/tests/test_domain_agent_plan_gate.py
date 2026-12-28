#!/usr/bin/env python3
"""test_domain_agent_plan_gate.py -- the domain agent's plan and the gate (domain_gate.py), and where synthesis asks for it.

1. parse reads the plan from the reply's last ```json block.
2. D1 refuses a location past a region, in a pointer word, in read-only data, twice, or a count other than N.
3. D2, D3, D5 read the probe: a dead location, a PoC that does not fail M, a domain with no clean input.
4. The prompt is patch-blind (facts.md's patches section is cut) and carries the analysis's choice as a fact.
5. The plan carries the analysis's placement keys and the PoC's values; CarveProposer asks the domain agent before
   the analysis's plan stands, and the instruments offer check_domain and sensitivity in synthesis only.

The native probe itself is not run here. Ends with ALL TESTS PASSED.
"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
sys.path.insert(0, os.path.dirname(HERE))
import domain_gate as DG, materialize, synthesize                            # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:400]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

print("[1. the plan in a reply]")
reply = ('First idea:\n```json\n{"input_plan": [{"region": 0, "off": 1}]}\n```\nBetter:\n'
         '```json\n{"input_plan": [{"region": 2, "off": 784, "why": "Valid"}, {"region": "rr:f:0", "off": 3}]}\n```\n')
check("the last plan", DG.parse(reply) == [(2, 784), ("rr:f:0", 3)], DG.parse(reply))
check("a numeric string is a region number", DG.parse('```json\n{"input_plan": [{"region": "5", "off": 1}]}\n```') == [(5, 1)])
check("no plan", DG.parse("nothing here") is None)

print("[2. D1]")
cv = materialize.Carve({"format": "carve/v1", "target": "t", "function": "f", "target_region": 0, "pointer_bytes": 8,
                        "crash": {"line": 1}, "args": [],
                        "regions": [{"id": 0, "size": 16, "role": "target", "bytes_inline": "00" * 8 + "0102030405060708",
                                     "pointers": [{"off": 0, "to_region": 1, "to_off": 0}]},
                                    {"id": 1, "size": 4, "role": "path", "bytes_inline": "41424344", "read_only": True}]},
                       "/nonexistent")
check("two good bytes pass", DG.d1(cv, [(0, 8), (0, 9)], 2) == [])
f = DG.d1(cv, [(0, 3), (0, 20), (1, 0), (7, 0)], 4)
check("a pointer word, past the region, read-only, an unknown region",
      any("pointer or code word" in x for x in f) and any("past the 16" in x for x in f)
      and any("read-only" in x for x in f) and any("region 7 is not in the carve" in x for x in f), f)
check("the width is the plan's own: one location against a default of 2 passes D1", DG.d1(cv, [(0, 8)], 2) == [])
check("named twice", any("twice" in x for x in DG.d1(cv, [(0, 8), (0, 8)], 2)))

print("[3. D2, D3, D5 from the probe]")
def fake(out):
    return lambda *a, **k: out
P0 = {"declared": 1, "faulted": 0, "excluded": 0, "in_obj": 3, "off_obj": 0}
good = {"poc": P0, "poc_bytes": "0809", "harness": "h",
        "locs": {(0, 8): {"violate": [1, 2], "clean": [0], "fault": [], "reach": 1},
                 (0, 9): {"violate": [0x10], "clean": [], "fault": [], "reach": 2}}}
real = DG.probe
try:
    DG.probe = fake(good)
    r = DG.check(None, cv, [(0, 8), (0, 9)], 2, "", "/x")
    check("a sensitive location and one that moves the reach pass", r["ok"], r["message"])
    dead = dict(good, locs={**good["locs"], (0, 9): {"violate": [1], "clean": [], "fault": [], "reach": 0}})
    DG.probe = fake(dead)
    r = DG.check(None, cv, [(0, 8), (0, 9)], 2, "", "/x")
    check("a location that changes nothing fails D2", not r["ok"] and not r["checks"]["D2"]["ok"]
          and "region 0 offset 9" in r["checks"]["D2"]["detail"], r["message"])
    DG.probe = fake(dict(good, poc=dict(P0, declared=0)))
    r = DG.check(None, cv, [(0, 8), (0, 9)], 2, "", "/x")
    check("a PoC that does not fail M fails D3 and D5", not r["checks"]["D3"]["ok"] and not r["checks"]["D5"]["ok"])
    allc = dict(good, locs={l: dict(s, clean=[]) for l, s in good["locs"].items()})
    DG.probe = fake(allc)
    r = DG.check(None, cv, [(0, 8), (0, 9)], 2, "", "/x")
    check("no clean input fails D5", not r["checks"]["D5"]["ok"], r["message"])
    r = DG.check(None, cv, [(0, 3), (0, 9)], 2, "", "/x")
    check("D1 failing stops before the probe", not r["ok"] and set(r["checks"]) == {"D1"})
    check("render names each location", "region 0 offset 8: M fails on 2, returns cleanly on 1" in
          DG.render(dict(DG.check(None, cv, [(0, 8), (0, 9)], 2, "", "/x"), probe=good), [(0, 8), (0, 9)]))
finally:
    DG.probe = real

print("[4. the prompt]")
md = ("# Facts: t\n## The crash\nheap-buffer-overflow\n## The patches (every candidate, the developer's included)\n"
      "### patched\n```diff\n-  if (x)\n+  if (x && y)\n```\n## The objects\n- 0: 16 bytes\n")
class T:
    function, report = "f", {"kind": "heap-buffer-overflow", "access": "READ of size 1",
                             "frame": [0, "f", "vul.c", 12]}
p = DG.prompt(T(), 2, md, "region 0 offset 0\nFAIL: D2", [{"round": 1, "locs": [(0, 3)], "gate": "FAIL: D1: x"}])
check("no patch in the prompt", "+  if (x && y)" not in p and "The patches" not in p)
check("the facts around it stay", "## The crash" in p and "## The objects" in p)
check("the analysis's choice is a fact", "region 0 offset 0" in p and "a fact, not a rule" in p)
check("the earlier round's gate reading", "FAIL: D1: x" in p)
check("the answer's form", '"input_plan"' in p and "one entry per deciding byte" in p)

print("[5. the plan and where synthesis asks]")
pl = DG.plan_for(cv, [(0, 8), (0, 9)], 2, {"layout": "PREFIX", "sink_local": "x", "index": {"region": 0}})
check("the PoC's values and the carried keys", pl["poc"] == [1, 2] and pl["layout"] == "PREFIX"
      and pl["sink_local"] == "x" and "index" not in pl and pl["domain_rule"] == DG.RULE, pl)
src = open(os.path.join(L.CONTRACT_SYNTHESIS, "synthesize.py")).read()
check("the domain agent before the analysis's plan stands", "plan = self.domain_step(carve, plan, n_job" in src
      and "plan = self.domain_step(carve, None, n_job" in src)
check("a derivation that finds the domain wrong goes back once", "self.domain_redraft(carve, n_job" in src)
check("the contract's provenance carries the domain", 'out["domain"] = ' in src)
from agent import phase1_tools                                                # noqa: E402
os.environ["VP_L_LOOP"], os.environ["VP_L_PHASE"] = "1", "synthesis"
names = {t["name"] for t in phase1_tools.tools_list()}
check("synthesis offers check_domain and sensitivity", {"check_domain", "sensitivity"} <= names)
os.environ["VP_L_PHASE"] = "own"
check("the candidate side does not", not ({"check_domain", "sensitivity"} & {t["name"] for t in phase1_tools.tools_list()}))
check("off by default", not DG.enabled({}) and DG.enabled({"VP_DOMAIN_AGENT": "1"}))

print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
