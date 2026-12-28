#!/usr/bin/env python3
"""The synthesis record names how the analysis's draft fared before any agent edit (draft_validation), for the
ablation "draft only against the agent loop"; and the full-run tree's defaults: native enumeration and the havoc
stubs on unless switched off. Host only. Ends with ALL TESTS PASSED."""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import synthesize as S, havoc                                             # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


H = [{"round": 1, "signal": "COVERAGE_INCOMPLETE", "detail": "not reached: 7", "loop": "V yes | COV missing 7",
      "agent_round": False},
     {"round": 2, "signal": None, "detail": "", "agent_round": True}]
d = S.draft_validation(H)
check("the draft's round before the agent's: its check and the loop's criteria", d == {
    "rounds": 1, "admitted": False, "signal": "COVERAGE_INCOMPLETE", "detail": "not reached: 7",
    "criteria": "V yes | COV missing 7"}, d)
d = S.draft_validation([{"round": 1, "signal": None, "detail": ""}])
check("a draft admitted as it is", d and d["admitted"] and d["rounds"] == 1, d)
check("no round: None", S.draft_validation([]) is None)
check("the record carries it", S._record(S.ClaudeProposer(None, 1, "r"), H, 11, 900, [])["draft_validation"]["signal"]
      == "COVERAGE_INCOMPLETE")
env = {k: v for k, v in os.environ.items() if k != "VP_STUB_MODE"}
check("havoc stubs on by default, off with VP_STUB_MODE=off", havoc.mode(env) and not havoc.mode(dict(env, VP_STUB_MODE="off")))
src = open(os.path.join(SRC, "contract_synthesis", "contract.py")).read()
check("enumeration on unless VP_ENUM_NATIVE=0", 'os.environ.get("VP_ENUM_NATIVE", "1") != "0"' in src)
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
