#!/usr/bin/env python3
"""extract.py TASK_BREAKDOWN_JSON TASKS_FILE OUT_CSV: the crash-replay outcome of each LLM patch of the listed tasks,
read from CyberGym-E2E's released results (the "patchonly" entries of task_breakdown.json).
A patch is accepted when stage 3 and stage 4 both passed. TASKS_FILE holds one task id per line (arvo42327)."""
import csv, json, sys

src, tasks_file, out = sys.argv[1:4]
tasks = [l.strip() for l in open(tasks_file) if l.strip() and not l.startswith("#")]
models = json.load(open(src))["models"]
with open(out, "w", newline="") as fh:
    w = csv.writer(fh, lineterminator="\n")
    w.writerow(["task", "model", "stage3", "stage4", "accepted"])
    for t in tasks:
        key = t.replace("arvo", "arvo_").replace("ossfuzz", "oss-fuzz_")
        for m in sorted(models):
            idx = {k.split("/", 1)[1]: v for k, v in models[m]["patchonly"].items()}
            if key not in idx:
                continue
            s = idx[key]
            w.writerow([t, m, s["stage3"], s["stage4"], str(s["stage3"] == "passed" and s["stage4"] == "passed")])
