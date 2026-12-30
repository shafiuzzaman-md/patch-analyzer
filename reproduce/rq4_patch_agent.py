"""RQ4, the patch-side agent: its calls and cost in the reported run of every patch (the calls from the manifests of
these runs in ../artifacts, the cost from experiments/reported_attempts/agent_calls.csv, each session counted once)."""
import collections, csv, json, os, re, statistics, sys
import common as C

D = os.path.join(C.ROOT, "experiments", "reported_attempts")


def patch_side():
    """(calls, cost) of the patch-side agent in the reported run of every patch whose run record holds a record of it
    (result.candidate_provenance in the run's manifest.json)."""
    out = []
    usd = collections.Counter()
    for r in csv.DictReader(open(os.path.join(D, "agent_calls.csv"))):
        usd[r["task"], r["attempt"], r["stage"]] += float(r["session_total_after_usd"]) - float(r["session_total_before_usd"])
    for r in csv.DictReader(open(os.path.join(D, "attempts.csv"))):
        t, a = r["task"], r["attempt"]
        for slot, run in sorted(C.runs(t).items()):
            cp = (json.loads(C.read_text(os.path.join(run, "manifest.json"))).get("result") or {}).get("candidate_provenance")
            if slot == "noop" or not cp:
                continue
            m = re.search(r"calls=(\d+)", cp)
            stage = re.match(rf"{re.escape(t)}_(.+)_N\d+$", os.path.basename(run)).group(1)
            out.append((int(m.group(1)) if m else 0, usd[t, a, stage]))
    return out


def main():
    p = patch_side()
    return {"evSideCells": len(p), "evSideCalled": sum(x[0] > 0 for x in p), "evSideCostMedian": f"{statistics.median(x[1] for x in p):.2f}",
            "evSideCostTotal": f"{sum(x[1] for x in p):.0f}"}


if __name__ == "__main__":
    json.dump(main(), sys.stdout, indent=0)
