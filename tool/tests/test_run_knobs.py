#!/usr/bin/env python3
"""A run's record carries the knobs it was made under: the redzone as it took effect,
and VP_LOCAL_OBJECT and the time budgets where they were set.
"""
import json, os, shutil, subprocess, sys, tempfile
from types import SimpleNamespace
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")     # the target these checks are written against
os.environ.setdefault("VP_HARNESS", "reference")   # never spend agent rounds in a test
os.environ.pop("VP_SINK_OBJECT", None)
import engine, contract, record_run                                       # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


print("[the knobs, as an environment sets them]")
check("the redzone is recorded where it was left at its default", engine.run_knobs({}) == {"VP_RZ": 8},
      str(engine.run_knobs({})))
k = engine.run_knobs({"VP_RZ": "64", "VP_LOCAL_OBJECT": "1", "VP_JUDGE_TIME": "7200", "VP_REPLAY_TIME": "",
                      "VP_MAX_TIME": "900", "VP_COUNT_TIME": "600", "VP_OTHER": "x"})
check("a widened redzone, and each knob that was set", k == {"VP_RZ": 64, "VP_LOCAL_OBJECT": "1",
      "VP_JUDGE_TIME": "7200", "VP_MAX_TIME": "900", "VP_COUNT_TIME": "600"}, str(k))
check("the process's own environment by default", engine.run_knobs()["VP_RZ"] == engine.RZ)

print("\n[the contract records them]")
tmp = tempfile.mkdtemp(prefix="vp_test_knobs_")
for f in ("vul.c", "harness.c"):
    with open(os.path.join(tmp, f), "w") as fh:
        fh.write("int f(void) { return 0; }\n")
t = SimpleNamespace(function="f", environment={}, vulnerable="vul.c", headers=[], directory=tmp,
                    spec_file="", path=lambda f: os.path.join(tmp, f))
c = contract._contract(t, os.path.join(tmp, "harness.c"), 2, 0,
                       {"queries": 0, "exploration_completed": False, "reasons": []}, [],
                       {"unsound": False, "obs": set(), "cov": b"", "not_called": 0},
                       {"in_domain": False, "faulted": False, "declared": False, "bytes": []},
                       {"missed": 0, "spurious": 0}, [], "")
check("contract.json carries VP_RZ", c.get("knobs", {}).get("VP_RZ") == engine.RZ, str(c.get("knobs")))
check("and it survives being written", json.loads(json.dumps(c, default=list))["knobs"] == c["knobs"])

print("\n[the manifest records them, as the run's own process saw them]")
runs = os.path.join(tmp, "runs")
record_run.OUT_ROOT = runs
seen = {}
_run = subprocess.run
def fake_run(cmd, **kw):
    if cmd and cmd[0] != sys.executable:
        return _run(cmd, **kw)
    seen["env"] = kw.get("env")
    return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
record_run.subprocess.run = fake_run
sys.argv = ["record_run.py", "--target", "strntol", "--synthesis-only", "--reference", "--n", "2",
            "--max-time", "33"]
os.environ.update(VP_RZ="64", VP_LOCAL_OBJECT="1")
try:
    record_run.main()
finally:
    for v in ("VP_RZ", "VP_LOCAL_OBJECT"):
        os.environ.pop(v, None)
    record_run.subprocess.run = _run
with open(os.path.join(runs, "strntol_N2", "manifest.json")) as fh:
    m = json.load(fh)
check("the widened redzone", m.get("knobs", {}).get("VP_RZ") == 64, str(m.get("knobs")))
check("VP_LOCAL_OBJECT", m["knobs"].get("VP_LOCAL_OBJECT") == "1", str(m["knobs"]))
check("the budget the run was actually given, not the caller's environment",
      m["knobs"].get("VP_MAX_TIME") == "33" and seen["env"]["VP_MAX_TIME"] == "33", str(m["knobs"]))
check("nothing unset is recorded", "VP_JUDGE_TIME" not in m["knobs"] or os.environ.get("VP_JUDGE_TIME"))
shutil.rmtree(tmp, ignore_errors=True)

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
