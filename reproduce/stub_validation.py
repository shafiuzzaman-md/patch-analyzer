"""Stub validation: the audit of the contracts admitted before the check existed (experiments/stub_validation, the
check in report mode on the vulnerable version under H and on every patch run with a violating witness), and the paths
the check excludes in the reported runs (stub_inconsistent_paths of each run's handoff record)."""
import collections, csv, json, os, sys
import common as C

ORDER = ["no stub to validate", "no witness", "consistent", "unchecked", "inconsistent"]
rows = list(csv.DictReader(open(os.path.join(C.ROOT, "experiments", "stub_validation", "results", "stub_validation.csv"))))
worst = {}
for r in rows:
    worst[r["vulnerability"]] = max(worst.get(r["vulnerability"], ORDER[0]), r["outcome"], key=ORDER.index)
per = collections.Counter(worst.values())
patch = [r for r in rows if r["slot"] in C.PATCHES]          # the Incomplete fix verdicts at the time of the audit
pc = collections.Counter(r["outcome"] for r in patch)
audited = [r for r in rows if r["slot"] != "f"]
bad = {(r["vulnerability"], r["slot"]) for r in audited if r["outcome"] == "inconsistent"}
excl = {}
for t in C.tasks():
    for s, run in C.runs(t).items():
        h = C.read_text(os.path.join(run, "differential_analysis", "handoff.json"))
        n = len(json.loads(h).get("stub_inconsistent_paths") or []) if h else 0
        if n:
            excl[(t, s)] = n
M = {"svContracts": len(worst), "svInconsistent": per["inconsistent"], "svConsistent": per["consistent"],
     "svUnchecked": per["unchecked"], "svNoStub": per["no stub to validate"], "svNoWitness": per["no witness"],
     "svAuditRuns": len(audited), "svIncAudited": len(patch), "svIncInconsistent": pc["inconsistent"],
     "svIncConsistent": pc["consistent"], "svIncNoStub": pc["no stub to validate"],
     "svExcludedPatches": len(excl), "svExcludedPathsEach": max(excl.values(), default=0), "svExcludedPaths": sum(excl.values()),
     "svExcludedElsewhere": len({k for k in bad if k[0] not in {t for t, _ in excl}}),
     "svIncClean": sum(pc[k] for k in ("consistent", "no stub to validate"))}
if __name__ == "__main__":
    json.dump(M, sys.stdout, indent=0)
