#!/usr/bin/env python3
"""test_relaxation_budget_outcome.py -- a relaxation whose budget runs out says so, instead of raising KeyError('outcome').

run_state's budget-exhausted path returns a step with an "outcome", and no caller indexes ["outcome"] directly.

1. the budget-exhausted step carries an outcome, is recorded, and is not kept;
2. a budget spent on the very first run (the PoC path) stops with the budget named, not with a traceback;
3. a budget spent part way through leaves the steps taken, names the budget in the stop, and raises nothing;
4. no reader indexes ["outcome"].
Ends with ALL TESTS PASSED.
"""
import os, re, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
sys.path.insert(0, os.path.dirname(HERE))
import widen as WD, materialize, domain_gate as DG                            # noqa: E402
fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:300]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

CV = materialize.Carve({"format": "carve/v1", "target": "t", "function": "f", "target_region": 0, "pointer_bytes": 8,
                        "crash": {"line": 1}, "args": [{"index": 2, "kind": "int", "value": 100}],
                        "regions": [{"id": 0, "size": 16, "role": "target", "base_addr": 4096,
                                     "bytes_inline": "00" * 16}]}, "/nonexistent")
D = tempfile.mkdtemp(prefix="vp_test_relaxation_budget_outcome_")
class T:
    function, ret, params = "f", "int", []
    report = {"frame": [0, "f", "v.c", 9], "kind": "heap-buffer-overflow", "access": "READ of size 4"}
    poc, name, vulnerable, directory = {}, "t", "vul.c", D
    def path(self, n): return os.path.join(D, n)
BASE = "void s(void) {\n    unsigned char *vp_in = (unsigned char *)vp_input();\n}\n"
POC = bytes([0x64, 0x00, 0x07])
saved = (WD.run, WD.contributing, DG.plan_for, DG.signature_of, DG.probe, WD.relax_facts, WD.encode)
try:
    DG.plan_for = lambda carve, ls, n, *a: {"poc": POC[:n]}
    DG.signature_of = lambda t: None
    WD.relax_facts = lambda *a, **k: "# facts"
    WD.encode = lambda *a, **k: {"ok": False}
    WD.contributing = lambda *a, **k: [{"kind": "argument", "line": 9, "bytes": [("arg", 2, 0), ("arg", 2, 1)]},
                                       {"kind": "captured", "line": 7, "bytes": [(0, 4)]}]
    DG.probe = lambda *a, **k: {"poc": {"declared": True, "excluded": False, "faulted": False}, "poc_bytes": "64",
                                "locs": {}}

    print("[1. the budget spent on the first run]")
    WD.run = lambda *a, **k: {"violating": 2, "paths": 5, "completed": True, "safe": True, "used": [0]}
    # budget 0 makes every run_state take the budget-exhausted path
    w = WD.relax(T(), CV, "", os.path.join(D, "r1"), 5, 0, base_text=BASE)
    check("no domain, and no traceback", w["ok"] is False and "KeyError" not in str(w.get("stop")), w.get("stop"))
    check("the stop names the budget", "budget" in str(w.get("stop")), w.get("stop"))
    check("the step is recorded with an outcome",
          w["steps"] and "budget" in str(w["steps"][0].get("outcome")), w.get("steps"))
    check("and it is not kept", w["steps"] and w["steps"][0].get("kept") is False, w["steps"][0])

    print("[2. the budget spent inside the agent's one round]")
    # the stepwise loop checks the budget at its head, so the early path is reached only from the one round,
    # through the discharge run and the final state run
    import time as _t
    calls = {"n": 0}
    def slow(target, text, n, poc_b, work, seconds):
        calls["n"] += 1
        if calls["n"] >= 2:
            _t.sleep(1.2)                      # past the budget below
        free = [k for k in range(n) if f"vp_in[{k}] ==" not in text]
        return {"violating": 2, "paths": 5, "completed": True, "safe": True, "used": free}
    class Agent:
        unavailable = refused = rate_limited = None
        def ready(self): return True, ""
        def answer(self, prompt, workdir):
            return '```json\n{"free": [0, 1, 2], "assumes": ["vp_in[0] < 200"]}\n```'
    WD.run = slow
    w = WD.relax(T(), CV, "", os.path.join(D, "r2"), 5, 1, agent=Agent(), base_text=BASE, steps=4)
    check("no traceback reaches the record", "KeyError" not in str(w.get("stop")), w.get("stop"))
    check("the budget is named in the stop", "budget" in str(w.get("stop")), w.get("stop"))
    check("a step records the run that did not happen",
          any("budget" in str(s.get("outcome")) for s in w.get("steps") or []),
          [s.get("outcome") for s in w.get("steps") or []])
finally:
    (WD.run, WD.contributing, DG.plan_for, DG.signature_of, DG.probe, WD.relax_facts, WD.encode) = saved

print("[3. no reader indexes the key directly]")
src = open(os.path.join(L.CONTRACT_SYNTHESIS, "widen.py")).read()
bad = [m for m in re.findall(r'^.*\[\s*"outcome"\s*\].*$', src, re.M)
       if "rec[" not in m and '"outcome":' not in m and "out[" not in m]
check("every outcome read goes through .get", not bad, bad[:3])
check("the budget-exhausted path sets an outcome",
      '"outcome": "the run did not happen: the relaxation budget of %ds is spent" % budget' in src)
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
