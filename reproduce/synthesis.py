"""RQ4, contract synthesis on the reported attempt: rounds, agent calls, wall time and agent cost per vulnerability.
A vulnerability with an admitted contract takes them from the synthesis record in its run manifests; one without a
contract from the synthesis record of its reported attempt (experiments/all_attempts/reported.txt names it), which
../artifacts/<task>/contract_synthesis/ holds. The cost is the one of the reported attempt in
experiments/all_attempts/attempts.csv, which counts each agent session once."""
import csv, json, os, statistics, sys
import common as C


def pct(xs, q):
    xs = sorted(xs); i = (len(xs) - 1) * q; lo, hi = int(i), min(int(i) + 1, len(xs) - 1)
    return xs[lo] + (xs[hi] - xs[lo]) * (i - lo)


rep = os.path.join(C.ROOT, "experiments", "all_attempts", "reported.txt")
reported = dict(l.split() for l in open(rep) if l.strip() and not l.startswith("#")) if os.path.exists(rep) else {}
att = os.path.join(C.ROOT, "experiments", "all_attempts", "attempts.csv")
usd_of = {r["task"]: float(r["agent_cost_usd"]) for r in csv.DictReader(open(att)) if r["reported"] == "yes" and r["agent_cost_usd"]}
rounds, calls, cost, mins = [], [], [], []
for t in C.tasks():
    rs = C.runs(t)
    if rs:
        sy = json.loads(C.read_text(os.path.join(next(iter(rs.values())), "manifest.json")))["synthesis"]
        pv = sy.get("provenance") or {}
        r, k, sec = pv.get("agent_rounds"), pv.get("agent_calls"), sy.get("seconds")
    else:
        sj = json.loads(C.read_text(os.path.join(C.ART, t, "contract_synthesis", "synthesis_1.json")))
        u = sj.get("usage") or {}
        # the last history entry of such a record is the marker that the rounds are spent, not a round
        r = sum(h.get("signal") != "SYNTHESIS_BUDGET_EXHAUSTED" for h in sj.get("history") or []) or sj.get("rounds")
        k, sec = u.get("calls"), sj.get("seconds")
    for lst, x in ((rounds, r), (calls, k), (cost, usd_of.get(t))):
        if x is not None:
            lst.append(x)
    if sec is not None:
        mins.append(sec / 60)
M = {"evSynthTasks": len(C.tasks()), "evSynthRoundsMedian": f"{statistics.median(rounds):.0f}", "evSynthRoundsPninety": f"{pct(rounds, .9):.0f}",
     "evSynthCallsMedian": f"{statistics.median(calls):.0f}", "evSynthCallsPninety": f"{pct(calls, .9):.0f}",
     "evSynthCostMedian": f"{statistics.median(cost):.2f}", "evSynthCostPninety": f"{pct(cost, .9):.2f}",
     "evSynthCostTotal": f"{sum(cost):,.0f}", "evSynthCostTasks": len(cost),
     "evSynthMinMedian": f"{statistics.median(mins):.0f}", "evSynthMinPninety": f"{pct(mins, .9):.0f}"}
if reported and sorted(reported) != C.tasks():
    sys.exit("synthesis: reported.txt does not name one attempt per vulnerability")
if __name__ == "__main__":
    json.dump(M, sys.stdout, indent=0)
