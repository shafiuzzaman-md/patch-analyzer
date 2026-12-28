#!/usr/bin/env python3
"""test_domain_step_argument_plan.py -- the domain step with an argument plan, end to end with a stand-in agent and gate; a fault in the step leaves the
analysis's plan. Ends with ALL TESTS PASSED."""
import os, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import synthesize, materialize, domain_gate as DG                             # noqa: E402
fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:300]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)
cv = materialize.Carve({"format": "carve/v1", "target": "t", "function": "f", "target_region": 0, "pointer_bytes": 8,
                        "crash": {"line": 1},
                        "args": [{"index": 2, "kind": "int", "value": 26}, {"index": 4, "kind": "int", "value": 20}],
                        "regions": [{"id": 0, "size": 8, "role": "target", "base_addr": 4096, "bytes_inline": "00" * 8}]},
                       "/nonexistent")
class Agent:
    unavailable = refused = rate_limited = None
    def ready(self): return True, ""
    def answer(self, prompt, workdir):
        return ('```json\n{"input_plan": [{"region": "arg", "off": 0, "arg": 2, "byte": 0, "why": "buf_size"}, '
                '{"arg": 4, "byte": 0, "why": "prec"}]}\n```')
class T:
    function, report, ret, params = "f", {"kind": "heap-buffer-overflow", "access": "READ of size 1",
                                          "frame": [0, "f", "v.c", 3]}, "int", []
    poc = {}
cp = synthesize.CarveProposer.__new__(synthesize.CarveProposer)
cp.target, cp.agent, cp.edit, cp.loop, cp.last_plan = T(), Agent(), True, None, None
cp.domain_rec, cp.domain_reruns = None, 0
calls = []
real = DG.check
try:
    def fake(target, carve, locs, n, closure, work, base=None):
        calls.append(list(locs))
        return {"ok": True, "message": "the gate passes", "probe": None,
                "checks": {c: {"ok": True, "detail": "ok"} for c in ("D1", "D2", "D3", "D5")}}
    DG.check = fake
    os.environ["VP_DOMAIN_AGENT"] = "1"
    w = tempfile.mkdtemp(prefix="vp_test_domain_step_argument_plan_")
    wd = os.path.join(w, "agent"); os.makedirs(wd)
    plan = {"parts": [{"kind": "arg", "index": 2, "byte": 0}], "n": 2}
    got = cp.domain_step(cv, plan, 2, "", wd, None, None)
    check("an argument plan passes through the step", got is not None and got["parts"] ==
          [{"kind": "arg", "index": 2, "byte": 0}, {"kind": "arg", "index": 4, "byte": 0}], got and got.get("parts"))
    check("the analysis's argument choice was shown and checked", calls and calls[0] == [("arg", 2, 0)], calls)
    check("the record holds the locations", cp.domain_rec["ok"] and cp.domain_rec["locs"] == [["arg", 2, 0], ["arg", 4, 0]],
          cp.domain_rec)
    def boom(*a, **k):
        raise KeyError("x")
    cp.domain_rec = None
    DG.check = boom
    cp.agent.answer = lambda p, w: "no plan"
    old = synthesize.CarveProposer.domain_agent
    synthesize.CarveProposer.domain_agent = lambda self, *a, **k: (_ for _ in ()).throw(ValueError("too many values"))
    got = cp.domain_step(cv, plan, 2, "", wd, None, None)
    synthesize.CarveProposer.domain_agent = old
    check("a fault in the step leaves the analysis's plan", got is None and cp.domain_rec["ok"] is False
          and "ValueError" in cp.domain_rec["error"], cp.domain_rec)
finally:
    DG.check = real
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
