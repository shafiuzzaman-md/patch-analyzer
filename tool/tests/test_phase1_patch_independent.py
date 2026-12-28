"""test_phase1_patch_independent.py -- phase 1 blocks on nothing a patch decides, its feedback names no patch, and no
report rests on a domain width the tool chose in silence.

Each check states what would go wrong without it.
"""
import inspect
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
for d in (SRC, os.path.join(SRC, "contract_synthesis"), os.path.join(SRC, "common")):
    if d not in sys.path:
        sys.path.insert(0, d)

fails = []


def check(name, ok, detail=""):
    print(("PASS  " if ok else "FAIL  ") + name + ("" if ok else "\n        " + str(detail)[:400]))
    if not ok:
        fails.append(name)


import loop as LOOP                                                      # noqa: E402
import synthesize as SYN                                                 # noqa: E402

LOOP_SRC = open(os.path.join(SRC, "contract_synthesis", "loop.py")).read()


def cr(missing=None, branch=None):
    """A criteria dict as criteria() returns one, with everything else satisfied."""
    missing = {k: v for k, v in (missing or {}).items() if v}
    return {"V": True, "VAL": True, "val": {}, "RED": True, "ENV": True, "env": 0,
            "COV": not any(missing.values()), "missing": missing,
            "covered": 10, "label": "exhaustive", "branch": branch or {},
            "BR": not any(x.get("missing") for x in (branch or {}).values())}


print("\n[1.] a candidate's missing branch outcome is recorded, never blocking")

br = cr(branch={"gpt_5_4_codex__stage4_passed":
                {"conditions": [{"line": 473, "true": True, "false": False}],
                 "missing": [{"line": 473, "true": True, "false": False}]}})
check("BR is still measured and recorded as failed", br["BR"] is False, br["BR"])
sig, det = LOOP.signal_of(br)
check("but signal_of raises nothing, so the loop does not go round again", sig is None, (sig, det))
body = re.sub(r"#.*", "", inspect.getsource(LOOP.signal_of))
check("signal_of has no SIG_BR return left in it, comments aside", "SIG_BR" not in body, body[-300:])
own = open(os.path.join(SRC, "differential_analysis", "own_harness.py")).read()
check("the candidate's own phase still raises it over its own harness",
      "outcome is never taken" in own, "own_harness.py no longer produces the branch sentence")
check("and the loop record still carries branch_partial for that candidate's result",
      "branch_partial" in LOOP_SRC, "loop.py no longer records branch_partial")

print("\n[2.] COV keeps its criterion: the slice AND every candidate's impacted lines")

sl = cr(missing={"slice": [12, 13]})
check("a missing slice line still blocks", sl["COV"] is False and LOOP.signal_of(sl)[0] == LOOP.SIG_COV, sl)
im = cr(missing={"gpt_5_4_codex__stage4_passed": [473, 474]})
check("a candidate's missing impacted line still blocks, so phase 2 can judge it",
      im["COV"] is False and LOOP.signal_of(im)[0] == LOOP.SIG_COV, im)
check("nothing missing still admits", LOOP.signal_of(cr())[0] is None, cr())

print("\n[3.] the COV feedback names lines, never whose patch they belong to")

det = LOOP.signal_of(im)[1]
check("the lines are named", "473" in det and "474" in det, det)
check("the candidate is not", "gpt" not in det and "codex" not in det, det)
both = cr(missing={"slice": [12], "a_cand": [473], "b_cand": [12, 99]})
det2 = LOOP.signal_of(both)[1]
check("several candidates' lines are one set, deduplicated and in order",
      det2 == "not reached: lines 12 99 473", det2)
check("the record still carries them per candidate, for that candidate's own result",
      both["missing"] == {"slice": [12], "a_cand": [473], "b_cand": [12, 99]}, both["missing"])

print("\n[4.] the phase 1 prompt asks for no patch's branch outcomes")

m = re.search(r'The contract is admitted when \(V\).{0,1600}?COVERAGE_REDUCED', LOOP_SRC, re.S)
check("the admission prompt was found", bool(m))
if m:
    p = m.group(0)
    check("it does not ask the blind agent for a patch's branch outcomes",
          "BRANCH_OUTCOME_NOT_REACHED" not in p, p[-400:])
    check("it still asks for the slice and the impacted lines", "slice line" in p and "impacted line" in p, p[:300])

print("\n[5.] a domain the tool stepped to is named, on the contract and on the verdict")

none = SYN.domain_provenance(None)
check("no widening record gives nothing to report", none == {}, none)
agent = SYN.domain_provenance({"assumes_kept": ["vp_in[0] < 8"], "held": [[1, 2]], "released": [[3, 4]],
                               "separates": True, "steps": [1, 2]})
check("the agent's submitted domain is named as the agent's",
      agent["by"].startswith("the agent's") and not agent.get("flags"), agent)
tool = SYN.domain_provenance({"submit_failed": ["M fails on EVERY path, so the domain does not separate"],
                              "held": [[1, 2]] * 592, "released": [[3, 4]], "steps": [1]})
check("the tool's stepping is flagged DOMAIN_NARROWED_BY_TOOL",
      tool.get("flags") == ["DOMAIN_NARROWED_BY_TOOL"], tool)
check("with the agent's reason carried, not left in widen.json",
      "does not separate" in " ".join(tool["agent_domain_failed"]), tool)
check("and the width beside it", tool["held"] == 592 and tool["released"] == 1, tool)

syn_src = open(os.path.join(SRC, "contract_synthesis", "synthesize.py")).read()
check("the contract carries it, so a reader of the contract has it",
      'c["provenance"]["domain"] = dp' in syn_src, "synthesize.py does not attach it")
con = open(os.path.join(SRC, "contract_synthesis", "contract.py")).read()
check("the synthesis report prints who decided the domain",
      "{dp.get('by')}" in syn_src and "DOMAIN_NARROWED_BY_TOOL" in syn_src,
      "synthesize.py does not print it at the attachment")
check("and contract.py no longer prints it from a value it does not have yet",
      "the domain is {dp.get('by')}" not in con,
      "contract.py still prints it, where it runs before provenance['domain'] is attached")
run = open(os.path.join(SRC, "differential_analysis", "run.py")).read()
check("the verdict carries the flag, beside RESTS_ON_CITED_SOURCE",
      'v.flags = list(v.flags) + ["DOMAIN_NARROWED_BY_TOOL"]' in run, "run.py does not flag it")

print("\n%s" % ("ALL CHECKS PASSED" if not fails else "%d FAILED: %s" % (len(fails), fails)))
sys.exit(1 if fails else 0)
