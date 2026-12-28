#!/usr/bin/env python3
"""test_agent_defect_record.py -- the agent records a defect it suspects in the tool; the record is kept, nothing acts on it.
Ends with ALL TESTS PASSED."""
import io, json, os, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
sys.path.insert(0, os.path.dirname(HERE))
from agent import phase1_tools                                                 # noqa: E402
fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)
for ph in ("synthesis", "own"):
    os.environ["VP_L_PHASE"], os.environ["VP_L_LOOP"] = ph, "1"
    check(f"offered in {ph}", "report_tool_defect" in {t["name"] for t in phase1_tools.tools_list()})
inst = phase1_tools.Instruments.__new__(phase1_tools.Instruments)
inst.root = tempfile.mkdtemp(prefix="vp_test_agent_defect_record_")
class T: name = "t"
inst.target = T()
out = inst._call("report_tool_defect", {"what": "C2 and DOMAIN contradict", "evidence": "check.json round 3"})
check("the agent is told nothing acts on it", "nothing in this run acts on it" in out, out)
rec = [json.loads(x) for x in open(os.path.join(inst.root, "tool_defects.jsonl"))]
check("one record with what and evidence", len(rec) == 1 and rec[0]["what"] == "C2 and DOMAIN contradict"
      and rec[0]["evidence"] == "check.json round 3" and rec[0]["target"] == "t", rec)
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
