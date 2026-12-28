"""RQ4: the repeated analysis. Two further end-to-end attempts on an unchanged tool for a random sample of the
vulnerabilities with an admitted contract (experiments/repeated_analysis); each patch outcome of an attempt, read by
the same rules as the reported runs, is compared with the reported outcome of that patch."""
import json, os, re, sys
import common as C

R = os.path.join(C.ROOT, "experiments", "repeated_analysis", "results", "attempts")
T = C.table()
RANK = {C.EQ: 0, C.DIFF: 1, C.INC: 2}                      # the order of the verdicts, best first
rows, admitted, allfour = [], [], []
tasks = sorted(os.listdir(R))
for t in tasks:
    for a in sorted(os.listdir(os.path.join(R, t))):
        d = os.path.join(R, t, a)
        runs = {C.slot(re.match(rf"{re.escape(t)}_(.+)_N\d+$", x).group(1)): os.path.join(d, x)
                for x in os.listdir(d) if re.match(rf"{re.escape(t)}_.+_N\d+$", x)}
        if runs:
            admitted.append((t, a))
        same = 0
        for s in C.PATCHES:
            got = C.outcome(runs[s])["verdict"] if s in runs else None
            rep = T[(t, s)]["verdict"]
            rows.append((t, a, s, rep, got)); same += got == rep
        if same == 4:
            allfour.append((t, a))
nov = [r for r in rows if r[4] is None]
dif = [r for r in rows if r[4] is not None and r[4] != r[3]]
M = {"rxTasks": len(tasks), "rxAttempts": len({(r[0], r[1]) for r in rows}), "rxAdmitted": len(admitted), "rxAllFour": len(allfour),
     "rxOutcomes": len(rows), "rxSame": sum(r[4] == r[3] for r in rows), "rxDiffer": len(dif), "rxNoVerdict": len(nov),
     "rxVerdicts": len(rows) - len(nov), "rxNarrower": sum(RANK[r[4]] < RANK[r[3]] for r in dif),
     "rxWider": sum(RANK[r[4]] > RANK[r[3]] for r in dif)}
if __name__ == "__main__":
    json.dump(M, sys.stdout, indent=0)
