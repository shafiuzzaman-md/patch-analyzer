"""RQ2, SymRadar: its decisions (the `default` line of its result table) on the vulnerabilities with a result, against the
verdicts of the paper, and the outcome of every vulnerability. The srHeur values are the same counts for the `remove-crash`
line, the decision with SymRadar's heuristic for crashes. Reads ../baselines/symradar/results/symradar.csv and vulnerabilities.csv."""
import collections, csv, json, os, re, sys
import common as C

D = os.path.join(C.ROOT, "baselines", "symradar", "results")
T = C.table()
KIND = {C.INC: "inc", C.DIFF: "diff", C.EQ: "eq", None: "none"}
key = lambda v: next(t for t in (v, v + "m", v + "w") if (t, "developer") in T)
outcome = collections.Counter(r["outcome"] for r in csv.DictReader(open(os.path.join(D, "vulnerabilities.csv"))))
rows = list(csv.DictReader(open(os.path.join(D, "symradar.csv"))))
vul = sorted({r["vulnerability"] for r in rows})
dec, inc_v = collections.Counter(), set()
same = sep = copy_acc = choose = choose_inc = inc_same = 0
halted = {r["vulnerability"] for r in rows if r["run"] == "12-hour limit"}


def at_path_limit(v):
    """Whether the run of the patches reaches SymRadar's limit of 256 paths of the vulnerable function (its table counts two
    base states more) or of 64 paths of a patched function on one input (--max-forks-per-phases=256,256,64)."""
    d = os.path.join(D, "runs", v, "patches")
    lines = open(os.path.join(d, next(f for f in os.listdir(d) if f.endswith("_table_v3.sbsv"))), errors="replace").read().split("\n")
    per = collections.Counter(m.groups() for m in (re.match(r"\[sym-in\] \[\w+\] \[id (\d+)\].*?\[patch (\d+)\]", l) for l in lines) if m)
    return int(re.search(r"\[original (\d+)\]", lines[0])[1]) >= 258 or max(per.values(), default=0) >= 64


paths = {v for v in vul if at_path_limit(v)} - halted
for v in vul:
    rs = {r["patch"]: r["decision"] for r in rows if r["vulnerability"] == v}
    cp = rs["unchanged copy"]
    ps = {p: d for p, d in rs.items() if p != "unchanged copy" and d != "not covered"}
    copy_acc += cp == "accepted"; same += all(d == cp for d in ps.values()); sep += len(set(ps.values())) > 1
    kinds = {p: KIND[T[(key(v), p)]["verdict"]] for p in ps}
    if "inc" in kinds.values() and {"eq", "diff"} & set(kinds.values()):   # a decision on an Incomplete fix and on a complete fix
        first = {p for p, d in ps.items() if d == "accepted"} or set(ps)   # accepted above rejected, as for crash replay
        choose += 1; choose_inc += any(kinds[p] == "inc" for p in first)
    inc_same += "inc" in kinds.values() and all(d == cp for d in ps.values())   # an Incomplete fix, decided as the unchanged copy
    for p, d in ps.items():
        k = KIND[T[(key(v), p)]["verdict"]]
        dec[k, d] += 1
        if k == "inc":
            inc_v.add(v)
n = lambda k: dec[k, "accepted"] + dec[k, "rejected"]


def line(v, run, part, rule):
    """The patch ids that `rule` keeps, from the [meta-data] lines of the run's log."""
    cur = None
    for l in open(os.path.join(D, "runs", v, run, "log.txt"), errors="replace"):
        m = re.match(r"^== (vul|joint|noop)", l)
        cur = m[1] if m else cur
        m = re.search(r"meta-data\] \[" + rule + r"\] .*\[patches \[([^\]]*)\]\]", l)
        if m and cur == part:
            return {int(x) for x in m[1].split(",") if x.strip()}


heur, heur_copy, heur_sep = collections.Counter(), 0, 0
for v in vul:
    kept, ids = line(v, "patches", "joint", "remove-crash"), json.load(open(os.path.join(D, "runs", v, "patches", "ids.json")))["ids"]
    for i, p in ids.items():
        heur[KIND[T[(key(v), "developer" if p == "dev" else p)]["verdict"]], int(i) in kept] += 1
    heur_copy += bool(line(v, "unchanged_copy", "noop", "remove-crash")); heur_sep += 0 < len(kept) < len(ids)
heur_com = heur["eq", True] + heur["diff", True]
M = {"srVul": len(vul), "srPatches": sum(dec.values()), "srNotCovered": sum(r["decision"] == "not covered" for r in rows),
     "srInc": n("inc"), "srIncRej": dec["inc", "rejected"], "srIncRejPct": f"{100 * dec['inc', 'rejected'] / n('inc'):.0f}",
     "srIncVul": len(inc_v), "srIncSameCopy": inc_same,
     "srCom": n("eq") + n("diff"), "srComAcc": dec["eq", "accepted"] + dec["diff", "accepted"],
     "srComAccPct": f"{100 * (dec['eq', 'accepted'] + dec['diff', 'accepted']) / (n('eq') + n('diff')):.0f}",
     "srEq": n("eq"), "srEqAcc": dec["eq", "accepted"], "srDiff": n("diff"), "srDiffAcc": dec["diff", "accepted"],
     "srNoVerdict": n("none"), "srCopyAcc": copy_acc, "srSameCopy": same, "srSep": sep,
     "srTimeLimit": outcome["time limit"], "srEngineLimit": outcome["engine limit"], "srOtherTree": outcome["other source tree"],
     "srNotDetected": outcome["not detected"], "srNoCoveredPatch": outcome["no covered patch"],
     "srEngineCrash": outcome["engine crash"], "srRunLimit": len(halted), "srPathLimit": len(paths), "srChoose": choose, "srChooseInc": choose_inc,
     "srHeurIncRej": heur["inc", False], "srHeurComAcc": heur_com, "srHeurComAccPct": f"{100 * heur_com / (n('eq') + n('diff')):.0f}",
     "srHeurCopyAcc": heur_copy, "srHeurSep": heur_sep}
if __name__ == "__main__":
    json.dump(M, sys.stdout, indent=0)
