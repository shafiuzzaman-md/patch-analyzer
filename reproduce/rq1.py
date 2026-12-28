"""RQ1 findings: verdicts, coverage, inconclusive outcomes, concrete-execution verdicts, Incomplete fix table, domain sizes."""
import collections, json, os, re, statistics, sys
import common as C

T = C.table()
tasks = C.tasks()
M = {}
pat = {k: o for k, o in T.items() if k[1] != "noop"}
M["evTasks"] = len(tasks)
M["evPatches"] = len(pat)
M["evContract"] = sum(1 for t in tasks if C.runs(t))
proj = {l.split(",")[0]: l.split(",")[2] for l in open(os.path.join(C.ROOT, "dataset", "tasks.csv")).read().splitlines()[1:]}
M["evProjects"] = len(set(proj.values()))
# verdicts per patch set
name = {"developer": "Dev", "claude": "Claude", "gemini": "Gemini", "gpt": "Gpt", "noop": "Noop"}
short = {C.EQ: "Eq", C.DIFF: "Diff", C.INC: "Inc"}
for s in C.SLOTS:
    os_ = [o for (t, x), o in T.items() if x == s]
    for v, k in short.items():
        M[f"ev{name[s]}{k}"] = sum(o["verdict"] == v for o in os_)
    M[f"ev{name[s]}Bounded"] = sum(o["verdict"] is not None and o["concrete"] is not None for o in os_)
    M[f"ev{name[s]}Budget"] = sum(o["verdict"] is None for o in os_)   # every inconclusive outcome exhausts a budget
for v, k in short.items():
    M[f"evCells{k}"] = sum(o["verdict"] == v for o in pat.values())
M["evCellsVerdict"] = sum(o["verdict"] is not None for o in pat.values())
M["evCellsBudget"] = sum(o["verdict"] is None for o in pat.values())
M["evCellsBounded"] = sum(o["concrete"] is not None and o["verdict"] is not None for o in pat.values())
M["evLlmInc"] = sum(o["verdict"] == C.INC for (t, s), o in pat.items() if s in C.LLM)
M["evLlmDiff"] = sum(o["verdict"] == C.DIFF for (t, s), o in pat.items() if s in C.LLM)
M["evLlmEq"] = sum(o["verdict"] == C.EQ for (t, s), o in pat.items() if s in C.LLM)
M["evNoopDecided"] = sum(o["verdict"] is not None for (t, s), o in T.items() if s == "noop")
# coverage
ver = [o for o in T.values() if o["verdict"]]
M["evAssessments"] = len(ver)
M["evExhaustive"] = sum(o["coverage"] == "exhaustive" for o in ver)
M["evPartial"] = sum(o["coverage"] == "partial" for o in ver)
M["evPatchExhaustive"] = sum(o["coverage"] == "exhaustive" for o in pat.values() if o["verdict"])
M["evPatchPartial"] = sum(o["coverage"] == "partial" for o in pat.values() if o["verdict"])
M["evEqExhaustive"] = sum(o["coverage"] == "exhaustive" for o in pat.values() if o["verdict"] == C.EQ)
M["evEqPartial"] = sum(o["coverage"] == "partial" for o in pat.values() if o["verdict"] == C.EQ)
M["evRelabelledCells"] = sum(o["relabelled"] for o in pat.values())
M["evIntroRelabelled"] = sum(o["verdict"] != o["label"] for o in pat.values() if o["label"])
# verdicts from concrete execution alone
bn = {k: o["concrete"] for k, o in T.items() if o["verdict"] and o["concrete"] is not None}
M["evBoundedTasks"] = len({t for t, _ in bn})
M["evBoundedMin"] = min(bn.values()); M["evBoundedMax"] = max(bn.values())
M["evBoundedEq"] = sum(T[k]["verdict"] == C.EQ for k in bn)
M["evBoundedFullTasks"] = sum(all((t, s) in bn for s in C.PATCHES) for t in tasks)
# agreement where all four patches have a verdict
full = [t for t in tasks if all(T[(t, s)]["verdict"] for s in C.PATCHES)]
v = {t: {s: T[(t, s)]["verdict"] for s in C.PATCHES} for t in full}
M["evFullTasks"] = len(full)
M["evAllFourEq"] = sum(all(x == C.EQ for x in v[t].values()) for t in full)
M["evLlmAllEq"] = sum(all(v[t][s] == C.EQ for s in C.LLM) for t in full)
M["evLlmAnyInc"] = sum(any(v[t][s] == C.INC for s in C.LLM) for t in full)
M["evLlmAnyDiff"] = sum(any(v[t][s] == C.DIFF for s in C.LLM) for t in full)
M["evDevIncTasks"] = sum(v[t]["developer"] == C.INC for t in full)
M["evDevDiffTasks"] = sum(v[t]["developer"] == C.DIFF for t in full)
M["evDisagree"] = sum(len(set(v[t].values())) > 1 for t in full)
# inconclusive outcomes: no admitted contract, or differential symbolic execution without a verdict
syn = [(t, s) for (t, s), o in pat.items() if o["signal"] == "NO_CONTRACT"]
dse = [(t, s) for (t, s), o in pat.items() if o["verdict"] is None and o["signal"] != "NO_CONTRACT"]
M["evBgSynTasks"], M["evBgSynPatches"] = len({t for t, _ in syn}), len(syn)
M["evBgDseTasks"], M["evBgDsePatches"] = len({t for t, _ in dse}), len(dse)
M["evBudgetTasks"] = len({t for (t, s), o in T.items() if o["verdict"] is None})
M["evBudgetCellsAll"] = sum(o["verdict"] is None for o in T.values())
# Incomplete fix verdicts: the set that holds their violating inputs, from the counts; a verdict whose violating path is
# uncounted takes the set from the native replay of its witnesses (f does not violate on any: introduced)
inc = [(t, s) for (t, s), o in pat.items() if o["verdict"] == C.INC]
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import validity as V
vside = V.inc_vulnerable_side()
kinds = collections.Counter()
for k in inc:
    c = T[k]["counts"]; rem, itr = c.get("remaining", 0), c.get("introduced", 0)
    if rem and itr:
        kinds["both"] += 1
    elif itr or (not rem and vside.get(k) == 0):
        kinds["introduced"] += 1
    else:
        kinds["remaining"] += 1
M["evIncRows"] = M["evIncListed"] = len(inc); M["evIncTasks"] = len({t for t, _ in inc})
M["evIncIntroduced"], M["evIncRemaining"], M["evIncBothSets"] = kinds["introduced"], kinds["remaining"], kinds["both"]
# domain size of each admitted contract: the number of domain bytes N in the name of its run records
Ns = [int(re.search(r"_N(\d+)$", next(iter(C.runs(t).values()))).group(1)) for t in tasks if C.runs(t)]
M["evNMedian"] = round(statistics.median(Ns)); M["evNMin"] = min(Ns); M["evNMax"] = max(Ns)
M["evNTasks"] = len(Ns); M["evNSmall"] = sum(n <= 2 for n in Ns)
# uncounted paths: verdicts whose exact counting left a path uncounted


def count_status(run):
    j = C.read_text(os.path.join(run, "patch_impact_analysis", "count.json"))
    return json.loads(j).get("status") if j else None


cl = [(t, s) for t in tasks for s, r in C.runs(t).items() if T[(t, s)]["verdict"] and T[(t, s)]["counts"].get("uncounted")]
M["evCountLimitCells"] = len(cl); M["evCountLimitTasks"] = len({t for t, _ in cl})
M["evCountLimitNoop"] = sum(s == "noop" for _, s in cl)
M["evCountLimitPatches"] = sum(s != "noop" for _, s in cl); M["evCountLimitPatchTasks"] = len({t for t, s in cl if s != "noop"})
# share of the safe inputs on which a "functionality differs" verdict diverges, where the counts are exact
dv = []
for (t, s), o in pat.items():
    c = o["counts"]
    if o["verdict"] == C.DIFF and c.get("status") == "exact" and not c.get("uncounted"):
        sf = c.get("introduced", 0) + c.get("divergent", 0) + c.get("equivalent", 0)
        if sf:
            dv.append(c["divergent"] / sf)
M["evDiffShareMedian"] = f"{100 * statistics.median(dv):.1f}"; M["evDiffShareCells"] = len(dv)
M["evDiffShareFull"] = sum(x == 1.0 for x in dv)
if __name__ == "__main__":
    json.dump(M, sys.stdout, indent=0)
