#!/usr/bin/env python3
"""test_widened_extension_counting.py -- the counting rule for a widened extension, and C reported with each verdict, read off the source.

1. run.py hands the counter no recorded domain where the candidate's own harness widens a location (REACH_WIDENED),
   so the counter measures that candidate's space (C_vul's inputs times the widened values), and says so.
2. verify.contract_record carries the domain: its rule, the domain agent's locations and gate, the held rule.

Ends with ALL TESTS PASSED.
"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
fails = []
def check(name, cond):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}")
    if not cond:
        fails.append(name)

run = open(os.path.join(SRC, "differential_analysis", "run.py")).read()
print("[1. a widened extension's domain]")
check("both handoffs give the counted domain", run.count('"domain": domain_counted(), "space": SPACE') == 2
      and '"domain": INPUTS,' not in run)
check("REACH_WIDENED makes it the counter's measure", 'return None if widened() else INPUTS' in run
      and '"REACH_WIDENED" in ((OWN.get("provenance") or {}).get("flags") or [])' in run)
check("the run says so beside the verdict", "DOMAIN_WIDENED:" in run)
count = open(os.path.join(SRC, "patch_impact_analysis", "count.py")).read()
check("the counter takes no domain as nothing to compare", "if domain is None:\n        return per, None" in count)
print("[2. C with the verdict]")
v = open(os.path.join(SRC, "verify.py")).read()
check("the contract record carries the domain", 'rec["domain"] = {"input_bytes"' in v and '"held_rule": ext.get("held_rule")' in v
      and '"agent": ({"ok": dprov.get("ok"), "locations": dprov.get("locs"), "gate": dprov.get("checks")}' in v)
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
