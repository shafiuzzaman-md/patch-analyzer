"""RQ3, agent rounds: what the rounds before admission fail, per reported contract (experiments/ablation_agent_rounds:
the derive logs of each contract's synthesis, and the check record of each round)."""
import collections, glob, json, os, re, sys
import common as C

R = os.path.join(C.ROOT, "experiments", "ablation_agent_rounds", "results")
CHECKS = (("C1", "C1"), ("C2", "C2"), ("C3", "C3"), ("domain", "DOMAIN"))
seen, chk = collections.Counter(), collections.Counter()
clean = refused = 0
tasks = sorted(os.listdir(R))
for t in tasks:
    # a task may have several derive logs; their lines are read in file order
    ls = [l for f in sorted(glob.glob(os.path.join(R, t, "derive*.log"))) for l in open(f, errors="replace").read().splitlines()
          if not l.startswith(("  PROVENANCE:", "  budget:", "  encoding", "  stopping"))]
    sg = {m.group(1) for l in ls for m in [re.match(r"^  round \d+: (\w+)", l)] if m and m.group(1) not in ("contract", "DOMAIN_WIDTH")}
    # the pre-exploration checks that refuse a submission: every check that fails in a round's record, not only the first one named
    ck = set()
    for f in glob.glob(os.path.join(R, t, "synth_*", "agent_edit", "round*", "check.json")):
        d = json.load(open(f))
        ck |= {name for key, name in CHECKS if isinstance(d.get(key), dict) and d[key].get("ok") is False}
    seen.update(sg); chk.update(ck); clean += not sg; refused += bool(ck)
M = {"evRoundContracts": len(tasks), "evRoundClean": clean}
for mac, key in (("evRoundCov", "COVERAGE_INCOMPLETE"), ("evRoundOther", "VIOLATION_AT_OTHER_ACCESS"),
                 ("evRoundPast", "CALL_PAST_RECORDING"), ("evRoundPoc", "POC_NOT_REPRODUCED"), ("evRoundEnv", "ENVIRONMENT_INCOMPLETE")):
    M[mac] = seen[key]
M.update(evRoundCheck=refused, evRoundChkCtwo=chk["C2"], evRoundChkDomain=chk["DOMAIN"], evRoundChkCone=chk["C1"], evRoundChkCthree=chk["C3"])
if __name__ == "__main__":
    json.dump(M, sys.stdout, indent=0)
