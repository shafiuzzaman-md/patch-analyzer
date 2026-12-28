#!/usr/bin/env python3
"""test_candidate_side_triggers.py -- the candidate side's triggers, and the instrument view phase 2's one agent runs under.

Phase 2 has one agent (test_phase2_one_agent.py). Confirming that a candidate's change is covered belongs to it,
so its instruments must see the candidate.

1. phase 2's agent runs with the candidate's own view, so its reach can see the candidate.
2. the instruments offered on the candidate side include reach, and the synthesis-only tools are not offered there.
3. the environment the candidate side sets while the agent answers is the own phase.
4. HARNESS_UNSOUND is a candidate-side trigger.
Ends with ALL TESTS PASSED.
"""
import inspect, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "differential_analysis"))
import own_edit                                                               # noqa: E402
from agent import phase1_tools                                                # noqa: E402
fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:300]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

print("[1. the candidate's own view]")
osrc = inspect.getsource(own_edit)
check("the proposer is given the candidate's view, not the blind build view",
      "blind.candidate_view" in osrc, [l.strip() for l in osrc.splitlines() if "candidate_view" in l][:3])
check("which is what lets reach find the candidate",
      "instrument_view" in osrc, [l.strip() for l in osrc.splitlines() if "instrument_view" in l][:3])

print("[2. the instruments on the candidate side]")
def tools(phase):
    """The offered tools by name: tools_list returns descriptors, not strings."""
    old = os.environ.get("VP_L_PHASE"), os.environ.get("VP_L_LOOP")
    os.environ["VP_L_PHASE"], os.environ["VP_L_LOOP"] = phase, "1"
    try:
        return {(x.get("name") if isinstance(x, dict) else str(x)) for x in phase1_tools.tools_list()}
    finally:
        for k, v in zip(("VP_L_PHASE", "VP_L_LOOP"), old):
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
own = tools("own")
check("reach is offered on the candidate side", "reach" in own, sorted(own))
check("the synthesis-only domain tools are not", not ({"check_domain", "sensitivity"} & own), sorted(own))
check("and the defect report is offered in both phases",
      "report_tool_defect" in own and "report_tool_defect" in tools("synthesis"), sorted(own))

print("[3. the phase the candidate side sets]")
check("own_edit sets the own phase while the agent answers",
      'VP_L_PHASE' in osrc and '"own"' in osrc,
      [l.strip() for l in osrc.splitlines() if "VP_L_PHASE" in l][:3])

print("[4. the candidate side's triggers]")
check("HARNESS_UNSOUND is a trigger there", "HARNESS_UNSOUND" in own_edit.TRIGGERS, own_edit.TRIGGERS)
check("the triggers it already had are kept",
      {"POC_CONTRADICTS", "CALL_NOT_OBSERVED", "ENVIRONMENT_INCOMPLETE",
       "CANDIDATE_DELTA_NOT_REACHED"} <= set(own_edit.TRIGGERS), own_edit.TRIGGERS)
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
