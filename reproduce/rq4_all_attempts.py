"""RQ4, every attempt of the experiment: attempts per vulnerability and the agent cost and calls of contract synthesis
summed over them, and the calls and cost of the patch-side agent in the reported run of every patch (the calls
from the manifests of these runs in ../artifacts, the cost from agent_calls.csv, each session counted once). Reads experiments/all_attempts/attempts.csv, which experiments/all_attempts/scripts/list_attempts.py
writes from the attempt records. Prints {"skipped": reason} if that folder is absent."""
import collections, csv, json, os, re, statistics, sys
import common as C

F = os.path.join(C.ROOT, "experiments", "all_attempts", "attempts.csv")


def pct(xs, q):
    xs = sorted(xs); i = (len(xs) - 1) * q; lo, hi = int(i), min(int(i) + 1, len(xs) - 1)
    return xs[lo] + (xs[hi] - xs[lo]) * (i - lo)


def patch_side():
    """(calls, cost) of the patch-side agent in the reported run of every patch whose run record holds a record of it
    (result.candidate_provenance in the run's manifest.json)."""
    out, d = [], os.path.dirname(F)
    usd = collections.Counter()
    for r in csv.DictReader(open(os.path.join(d, "agent_calls.csv"))):
        usd[r["task"], "attempt" + r["attempt"], r["stage"]] += float(r["session_total_after_usd"]) - float(r["session_total_before_usd"])
    for line in open(os.path.join(d, "reported.txt")):
        if not line.strip() or line.startswith("#"):
            continue
        t, a = line.split()[:2]
        for slot, run in sorted(C.runs(t).items()):
            cp = (json.loads(C.read_text(os.path.join(run, "manifest.json"))).get("result") or {}).get("candidate_provenance")
            if slot == "noop" or not cp:
                continue
            m = re.search(r"calls=(\d+)", cp)
            stage = re.match(rf"{re.escape(t)}_(.+)_N\d+$", os.path.basename(run)).group(1)
            out.append((int(m.group(1)) if m else 0, usd[t, a, stage]))
    return out


def main():
    if not os.path.isfile(F):
        return {"skipped": "experiments/all_attempts is not in this repository"}
    n, cost, calls = collections.Counter(), collections.Counter(), collections.Counter()
    for r in csv.DictReader(open(F)):
        n[r["task"]] += 1
        cost[r["task"]] += float(r["agent_cost_usd"] or 0)
        calls[r["task"]] += int(r["agent_calls"] or 0)
    t = sorted(n)
    a, c, k = [n[x] for x in t], [cost[x] for x in t], [calls[x] for x in t]
    p = patch_side()
    return {"evSideCells": len(p), "evSideCalled": sum(x[0] > 0 for x in p), "evSideCostMedian": f"{statistics.median(x[1] for x in p):.2f}",
            "evSideCostTotal": f"{sum(x[1] for x in p):.0f}",
            "evTotTasks": len(t), "evAttemptsOne": sum(x == 1 for x in a), "evAttemptsMedian": f"{statistics.median(a):.0f}",
            "evAttemptsMax": max(a), "evTotCostMedian": f"{statistics.median(c):.2f}", "evTotCostPninety": f"{pct(c, .9):.2f}",
            "evTotCostTotal": f"{sum(c):,.0f}", "evTotCallsMedian": f"{statistics.median(k):.0f}", "evTotCallsPninety": f"{pct(k, .9):.0f}"}


if __name__ == "__main__":
    json.dump(main(), sys.stdout, indent=0)
