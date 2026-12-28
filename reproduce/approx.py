"""RQ1, approximate counts: the one path of arvo:17069 that ApproxMC counts, against ganak's exact count, and the
control over every classified path formula of the developer patch (experiments/approximate_counting/results/cal).
The counter's parameters come from the impact report of the estimated outcome."""
import json, os, re, sys
import common as C

D = os.path.join(C.ROOT, "experiments", "approximate_counting", "results", "cal")


def load(tag):
    out = {}
    for lim in ("120", "1500"):
        p = os.path.join(D, f"rows_{tag}_{lim}.jsonl")
        for l in (open(p) if os.path.exists(p) else []):
            r = json.loads(l)
            if r.get("exact") not in (None, "") and r.get("est") not in (None, ""):
                out[r["path"]] = r                  # the longer limit replaces a row without an exact count
    return out


ratio = lambda r: max(int(r["est"]), int(r["exact"])) / min(int(r["est"]), int(r["exact"])) if int(r["exact"]) and int(r["est"]) else 1.0
dev, gem = load("patche"), load("gemini")
rep = C.read_text(os.path.join(C.runs("arvo17069")["gemini"], "patch_impact_analysis", "report.txt"))
one = next(r for r in gem.values() if f"'approx': {r['est']}" in rep)          # the estimate the outcome reports
fb = re.search(r"within a factor of ([0-9.]+), each at confidence 1 - ([0-9.]+); calibrated on (\d+)", rep)
M = {"apControlFormulas": len(dev), "apControlMaxRatio": f"{max(ratio(r) for r in dev.values()):.4f}",
     "apEstimate": int(one["est"]), "apExact": int(one["exact"]), "apRatio": f"{ratio(one):.3f}",
     "apExactSecs": int(round(one["t_ganak"])), "apApproxSecs": int(round(one["t_approx"])),
     "apEpsilon": f"{float(fb.group(1)) - 1:g}", "apDelta": fb.group(2), "apCalibratedOn": int(fb.group(3))}
# the verdicts whose record leaves paths uncounted, by the cause the record names
cause = lambda d: "phase" if "never reached" in d else "grouping" if ("grouping the paths did not return" in d or
                                                                     "could not be counted by either counter" in d) else "other"
cz = {"phase": 0, "grouping": 0, "other": 0}
for (t, s), o in C.table().items():
    if s != "noop" and o["verdict"] and o["counts"].get("uncounted", 0) > 0:
        cz[cause((o["manifest"].get("impact") or {}).get("detail") or "")] += 1
M.update(apPhase=cz["phase"], apGrouping=cz["grouping"], apOther=cz["phase"] + cz["grouping"])
if __name__ == "__main__":
    json.dump(M, sys.stdout, indent=0)
