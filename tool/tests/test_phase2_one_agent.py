#!/usr/bin/env python3
"""test_phase2_one_agent.py -- phase 2 has one agent, and the impact marking is static.

Extending the environment for a candidate is own_edit's remit, and the static impact marking stands on its own. No
second agent translates it into byte locations and a constraint.

1. extend has no second agent (mark_impact, impact_records, impact_prompt, parse_impact, check_impact) and builds
   no proposer.
2. hold_unbounded is the whole marking: a bounded value or argument stays symbolic, a free one is held with its
   rule, and the record own_edit.held_text reads is the one it produces.
3. the contract carries no impact_agent key, and the held rule's version is the same in both files that hold it, so
   a contract is reused only under the current rule.
Ends with ALL TESTS PASSED.
"""
import inspect, os, re, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "differential_analysis"))
import extend, own_edit                                                       # noqa: E402
fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:300]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

ESRC = inspect.getsource(extend)

print("[1. the second agent is gone]")
for name in ("mark_impact", "impact_agent_on", "impact_records", "impact_prompt", "parse_impact", "check_impact",
             "_impact_locs", "vul_harness_text", "IMPACT_ENV", "IMPACT_ASSUMPTION"):
    check("extend has no %s" % name, not hasattr(extend, name) and name not in ESRC)
check("and this module builds no proposer, so it asks no agent",
      "agent_proposer" not in ESRC, [l.strip() for l in ESRC.splitlines() if "agent_proposer" in l][:4])
check("phase 2's one agent is the candidate side's, which does have a working view",
      "blind.candidate_view" in inspect.getsource(own_edit))

print("[2. the static marking is the whole marking]")
src = inspect.getsource(extend.ImpactProposer.extend) if hasattr(extend, "ImpactProposer") else ESRC
check("the call site uses hold_unbounded", "hold_unbounded(values, args)" in src, src[:400])
# the real record shape: hold_unbounded keys on kind == "free"
vals = [{"region": 1, "off": 8, "width": 8, "captured": 4, "by": "a", "kind": "free", "rule": extend.RULE_VALUE},
        {"region": 1, "off": 16, "width": 4, "captured": 3, "by": "a", "kind": "bounded", "bound": 4,
         "bound_why": "measured extent", "rule": extend.RULE_VALUE}]
args = [{"index": 2, "width": 8, "captured": 7, "by": "b", "kind": "free", "rule": extend.RULE_VALUE},
        {"index": 3, "width": 8, "captured": 5, "by": "b", "kind": "bounded", "bound": 9, "bound_why": "length",
         "rule": extend.RULE_VALUE}]
v2, a2, held = extend.hold_unbounded(vals, args)
check("a bounded value stays symbolic", [x["off"] for x in v2] == [16], v2)
check("a bounded argument stays symbolic", [x["index"] for x in a2] == [3], a2)
check("a free value and argument are held at their PoC values",
      sorted((h.get("off", h.get("index")), h["captured"], h["kind"]) for h in held)
      == [(2, 7, "held"), (8, 4, "held")], held)
check("and each is recorded with the rule own_edit reads back",
      all(h.get("why") == extend.HELD_RULE for h in held), held)
ht = own_edit.held_text({"impact_extension": {"impact": {"determined": held}}})
check("own_edit.held_text offers those records to the one agent that remains",
      "region 1 offset 8 width 8" in ht and "argument 2" in ht and "PoC value 4" in ht, ht)

print("[3. the contract's shape and the rule's version]")
check("no impact_agent key is written", '"impact_agent"' not in ESRC, ESRC[ESRC.find('"impact_agent"') - 200:][:400])
check("the rule's version advanced past the second agent's contracts", extend.HELD_RULE_VERSION >= 2,
      extend.HELD_RULE_VERSION)
vsrc = open(os.path.join(os.path.dirname(L.CONTRACT_SYNTHESIS), "verify.py")).read()
vv = re.search(r"^HELD_RULE_VERSION = (\d+)", vsrc, re.M)
check("and verify.py's copy matches it, so reuse is judged by the same rule",
      vv and int(vv.group(1)) == extend.HELD_RULE_VERSION, vv.group(1) if vv else None)
check("verify reuses C only under the current rule", 'rec.get("held_rule") == HELD_RULE_VERSION' in vsrc)
check("extend records the rule in C", '"held_rule": HELD_RULE_VERSION' in ESRC)
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
