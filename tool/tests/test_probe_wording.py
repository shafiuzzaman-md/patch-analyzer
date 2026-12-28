#!/usr/bin/env python3
"""The relaxation names an excluded PoC as excluded, not as a clean return (the text widen.py prints).
The probe record is stood in; the wording is read off the source, as test_poc_violation_reproduction reads loop.py."""
import os, re, sys
SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
src = open(os.path.join(SRC, "contract_synthesis", "widen.py")).read()
i = src.find('native = bool(p0 and p0["declared"] and not p0["excluded"])')
seg = src[i:i + 900]
fails = []
def check(name, ok):
    print(("ok:   " if ok else "FAIL: ") + name)
    if not ok:
        fails.append(name)
check("the probe's reading of the PoC record is where the probe check expects it", i >= 0)
check("an excluded PoC is named as excluded before a clean return is claimed",
      seg.find('p0.get("excluded")') >= 0 and seg.find('p0.get("excluded")') < seg.find('"(it returned cleanly)"'))
check("an unvalued object's assume (code 2) is named as such", "no value for" in seg and 'p0.get("excluded") == 2' in seg)
check("the clean return stays the last reading", seg.rfind('"(it returned cleanly)"') > seg.rfind('p0.get("faulted")'))
print("FAILURES: " + "; ".join(fails) if fails else "ALL TESTS PASSED")
sys.exit(1 if fails else 0)
