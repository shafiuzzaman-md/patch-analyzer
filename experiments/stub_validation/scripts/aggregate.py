#!/usr/bin/env python3
"""aggregate.py RESULTS_DIR OUT_CSV: records (cells/*.json, derive/*.json, results.tsv, derive_results.tsv) as one
CSV row per vulnerability, version and outcome group."""
import csv, glob, json, os, re, sys, collections
D = sys.argv[1]
HERE = os.path.dirname(os.path.abspath(__file__))
cells = {(r[1], r[2]): r for r in csv.reader(open(os.path.join(HERE, "cells.tsv")), delimiter="\t")}
rows = []


def add(task, version, slot, verdict, source, rec):
    if rec is None:
        rows.append([task, version, slot, verdict, source, "no record", "", "", "", "", "", ""]); return
    if rec.get("error"):
        rows.append([task, version, slot, verdict, source, "not checked", "", "", "", "", "", rec["error"][:200]]); return
    cal = ";".join(f"{c['callee']}[{c['stub']}{'' if c.get('built') else ', not built'}]" for c in rec.get("callees", []))
    base = [task, version, slot, verdict, source]
    w, r, k = rec.get("witnesses", 0), rec.get("reproduced", 0), rec.get("checked", 0)
    if not rec.get("callees"):
        rows.append(base + ["no stub to validate", w, r, k, "", "", rec.get("note", "")]); return
    o = rec.get("outcomes") or {}
    if not k:
        rows.append(base + ["no witness reproduced natively" if w else "no violating witness", w, r, k, "", cal, ""]); return
    inc = collections.Counter((x["callee"], ",".join(map(str, x["returns"][:3]))) for x in rec.get("inconsistent", []))
    for (c, ret), n in sorted(inc.items()):
        rows.append(base + ["inconsistent", w, r, k, n, c, f"its own code returned {ret or 'nothing recorded'}"])
    if o.get("consistent"):
        rows.append(base + ["consistent", w, r, k, o["consistent"], cal, ""])
    un = collections.Counter(re.sub(r"\s+", " ", x["why"])[:240] for x in rec.get("unchecked", []))
    for why, n in un.most_common(3):
        rows.append(base + ["unchecked", w, r, k, n, cal, why])


status = {(r[1], r[2]): r for r in csv.reader(open(os.path.join(D, "results.tsv")), delimiter="\t") if len(r) > 5}
dstatus = {r[1]: r for r in csv.reader(open(os.path.join(D, "derive_results.tsv")), delimiter="\t") if len(r) > 3}
for (task, cand), r in sorted(cells.items()):
    p = os.path.join(D, "cells", f"{task}_{cand}.json")
    version = "no-change patch" if r[4] == "noop" else r[4] + " patch"
    src = "reported run's witnesses, harness of the run"
    rec = json.load(open(p)).get("p") if os.path.exists(p) else None
    if rec is None:
        st = status.get((task, cand))
        why = "not run" if st is None else ("no violating witness with a test on record" if "rc=0" in st[5] else
                                            "the run ended before the check: " + st[5][:160])
        rows.append([task, version, r[4], r[5], src, "no witness", 0, 0, 0, "", "", why])
        continue
    add(task, version, r[4], r[5], src, rec)
for task, st in sorted(dstatus.items()):
    p = os.path.join(D, "derive", task + ".json")
    src = "exploration of f under H again, 300 s"
    if os.path.exists(p):
        add(task, "vulnerable version", "f", "", src, json.load(open(p)))
    else:
        rows.append([task, "vulnerable version", "f", "", src, "no witness", 0, 0, 0, "", "", "the derivation gave no record: " + st[3][:160]])
out = sys.argv[2]
with open(out, "w", newline="") as fh:
    w = csv.writer(fh)
    w.writerow(["vulnerability", "version", "slot", "reported_verdict", "witness_source", "outcome", "violating_witnesses",
                "reproduced_natively", "checked", "witnesses_with_outcome", "callees", "reason"])
    w.writerows(rows)
by = collections.defaultdict(set)
for r in rows:
    by[(r[2] == "f", r[5])].add((r[0], r[2]))
print("rows", len(rows), "->", out)
for k, v in sorted(by.items(), key=str):
    print(("vulnerable version" if k[0] else "patch runs"), k[1], len(v), sorted(v)[:8])
