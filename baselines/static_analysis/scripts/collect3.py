#!/usr/bin/env python3
"""collect3.py OUT: classify2.py over the units, then drop the with-harness rows of the module-only units
(a version without an admitted harness has no with-harness setting to run)."""
import csv, glob, json, os, subprocess, sys
HERE = os.path.dirname(os.path.abspath(__file__))
W = os.environ.get("STATIC_ROOT") or os.path.dirname(HERE)
tmp = os.path.join(W, "classified_all.csv")
subprocess.run([sys.executable, os.path.join(HERE, "classify2.py"), tmp], check=True, stdout=subprocess.DEVNULL)
mo = set()
for mp in glob.glob(os.path.join(W, "units", "*", "*", "meta.json")):
    m = json.load(open(mp))
    if m.get("module_only"):
        mo.add((m["target"], m["version"]))
rows = list(csv.DictReader(open(tmp)))
keep = [r for r in rows if not ((r["target"], r["version"]) in mo and r["setting"] != "module_alone")]
assert all(r["status"] == "not_run" for r in rows if r not in keep)
with open(sys.argv[1], "w", newline="") as fh:
    w = csv.DictWriter(fh, fieldnames=list(rows[0].keys())); w.writeheader(); w.writerows(keep)
print(len(keep), "rows,", len(rows) - len(keep), "with-harness rows of module-only units dropped,", len(mo), "module-only units")
