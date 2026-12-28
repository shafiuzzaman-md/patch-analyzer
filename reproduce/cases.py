"""Qualitative Study and the examples of RQ1: counts read from the run records of the named patches, the native
enumeration of arvo:3408, the transcript of the developer patch of arvo:33251, and its ten-minute fuzzing check."""
import json, os, re, sys
import common as C

T = C.table()
cnt = lambda t, s: T[(t, s)]["counts"]


def sci(n):
    e = len(str(n)) - 1
    return f"${n / 10 ** e:.1f} \\times 10^{{{e}}}$"


M = {}
g = cnt("arvo56156", "developer")
M.update(csGsRemoved=g["removed"], csGsIntroduced=g["introduced"], csGsTotal=g["total"])
yl = sorted(cnt("arvo3862", s)["divergent"] for s in C.LLM)
M.update(csYaraDevDiv=sci(cnt("arvo3862", "developer")["divergent"]), csYaraLlmDiv=sci(yl[1]),
         csYaraEvidence="partial" if all(T[("arvo3862", s)]["coverage"] == "partial" for s in C.PATCHES) else "exhaustive")
M.update(csBloscIntroduced=cnt("arvo33071", "claude")["introduced"], csTskIntroduced=cnt("arvo38872", "gemini")["introduced"])
# arvo:3408: every input of the two-byte domain run natively through both versions
en = open(os.path.join(C.ROOT, "experiments", "native_enumeration", "results", "effects_arvo3408", "cells", "arvo3408_patched.out")).read()
g = cnt("arvo3408", "developer")
M.update(csEqInputs=int(re.search(r"EN_REPLAY inputs=(\d+)", en).group(1)), csEqViolating=g["removed"], csEqSafe=g["equivalent"])
# arvo:33251, developer patch: the concrete-execution verdict and the inputs it ran
tx = C.read_text(os.path.join(C.runs("arvo33251")["developer"], "transcript.txt"))
M.update(csMissPaths=int(re.search(r"symbolic run: (\d+) classified paths", tx).group(1)),
         csMissInputs=int(re.search(r"replayed: (\d+) input\(s\)", tx).group(1)),
         csMissNotReach=int(re.search(r"(\d+) never reach the change", tx).group(1)))
fz = [r for r in json.load(open(os.path.join(C.ROOT, "baselines", "fuzzing", "results", "apb_check.json")))
      if r["task"] == "arvo33251" and r["cand"] == "dev"]
M["csMissFuzzSeconds"] = f"{fz[0]['first_t']:.0f}"
# threats: the contracts that bound a length or offset argument by the extent of the object it describes
pb = 0
for t in C.tasks():
    if C.runs(t):
        c = json.loads(C.read_text(os.path.join(next(iter(C.runs(t).values())), "contract_synthesis", "contract.json")))
        pb += "vp_pair_bound" in json.dumps(c.get("harness_checks_by_fn") or {})
M.update(tvContracts=sum(1 for t in C.tasks() if C.runs(t)), tvPairBound=pb)
if __name__ == "__main__":
    json.dump(M, sys.stdout, indent=0)
