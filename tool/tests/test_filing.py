#!/usr/bin/env python3
"""test_filing.py -- a filed run is the record of that run and of no earlier one.

record_run names the run directory by target and candidate, so a rerun lands in
the same place. Whatever an earlier run left there, a count the new run never
made, a harness it never admitted, must not survive into its files or its row.
"""
import json, os, subprocess, sys, tempfile, shutil
# The per-candidate harness, the havoc stubs and native enumeration are the defaults; this test checks
# its mechanism without them (toys have no own PoC run): the shared harness, zero stubs, KLEE
os.environ.setdefault("VP_CANDIDATE_HARNESS", "shared")
os.environ.setdefault("VP_STUB_MODE", "off")
os.environ.setdefault("VP_ENUM_NATIVE", "0")
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")     # the target these checks are written against
os.environ.setdefault("VP_HARNESS", "reference")   # never spend agent rounds in a test

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

tmp = tempfile.mkdtemp(prefix="vp_filing_")
try:
    env = dict(os.environ, VP_RUNS=tmp, VP_TARGET="strntol", VP_HARNESS="reference")
    cmd = [sys.executable, L.script("record_run.py"), "--target", "strntol", "--reference", "--no-count", "--n", "2"]
    print("[a run filed twice into the same place]")
    r = subprocess.run(cmd, env=env, capture_output=True, text=True)
    run = os.path.join(tmp, "strntol_patched_N2")
    check("the first run is filed", r.returncode == 0 and os.path.exists(os.path.join(run, "manifest.json")), r.stdout[-400:] + r.stderr[-400:])
    stale = os.path.join(run, "patch_impact_analysis", "count.json")
    os.makedirs(os.path.dirname(stale), exist_ok=True)
    with open(stale, "w") as fh:
        json.dump({"cells": {"removed": 99, "total": 99, "domain": 99}, "counter": "ganak", "status": "EXACT", "mode": "EXACT"}, fh)
    r = subprocess.run(cmd, env=env, capture_output=True, text=True)
    check("the second run is filed over it", r.returncode == 0, r.stdout[-400:] + r.stderr[-400:])
    check("a count the second run never made is gone from its files", not os.path.exists(stale))
    print("[the same run under the object-gated runtime]")
    r = subprocess.run(cmd, env=dict(env, VP_SINK_OBJECT="1"), capture_output=True, text=True)
    check("it is filed", r.returncode == 0, r.stdout[-400:] + r.stderr[-400:])
    check("with the crashing input and the exclusion list the contract records",
          os.path.exists(os.path.join(run, "contract_synthesis", "poc.hex")) and os.path.exists(os.path.join(run, "contract_synthesis", "excluded.txt")),
          str(os.listdir(os.path.join(run, "contract_synthesis"))))
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print("\n[a run that says it reached no verdict is not filed as having one]")
sys.path.insert(0, os.path.dirname(HERE)); import record_run                       # noqa: E402
_v = record_run.verdict_line("...\nNO VERDICT: VIOLATION_LOST   [PARTIAL]\n")
check("the signal is the status, not the verdict",
      _v.get("status") == "VIOLATION_LOST" and "verdict" not in _v, str(_v))
check("and the completeness is kept", _v.get("completeness") == "PARTIAL", str(_v))
_w = record_run.verdict_line("VERDICT: Complete fix and functionally equivalent   [EXHAUSTIVE]\n")
check("a run that reached one still files it",
      _w.get("verdict") == "Complete fix and functionally equivalent"
      and "status" not in _w, str(_w))
_n = record_run.verdict_line("=== NO RESULT: the two phases disagreed\n")
check("a withdrawn verdict is still NO_RESULT", _n.get("status") == "NO_RESULT", str(_n))

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
