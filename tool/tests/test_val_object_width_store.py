#!/usr/bin/env python3
"""test_val_object_width_store.py -- VAL at the object; the domain's width the deciding bytes as needed; a store past the registered
state after M failed in the vulnerable version is not unsound.

1. The enumeration confirms a violation that fails M on the reported object at another statement,
   recording which statement (read off the source).
2. D1 takes a plan of any width up to MAX_BYTES (D7 past it); a gated plan of another width than the run's N is
   recorded and the run ends DOMAIN_WIDTH; the run at that width takes the plan without asking; main re-executes.
3. The runtime does not mark unsound a store outside the registered state after M failed in the vulnerable version.
Ends with ALL TESTS PASSED.
"""
import os, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import synthesize, materialize, domain_gate as DG                             # noqa: E402
fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:300]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

print("[1. VAL at the object]")
en = open(os.path.join(SRC, "differential_analysis", "enumerate_native.py")).read()
check("every violation the gate saw is confirmed; at_reported_access says where",
      'v["confirmed"] = True' in en and '"confirmed": True, "at_reported_access": sfn == fn and sline == line' in en)
check("no confirmation by the line any more", 'v["confirmed"] = bool(v["at_reported_access"])' not in en)

print("[2. the width]")
cv = materialize.Carve({"format": "carve/v1", "target": "t", "function": "f", "target_region": 1, "pointer_bytes": 8,
                        "crash": {"line": 1}, "args": [],
                        "regions": [{"id": 1, "size": 16, "role": "target", "base_addr": 4096,
                                     "bytes_inline": "ff" * 16}]}, "/nonexistent")
check("8 bytes pass D1 against a default of 2", DG.d1(cv, [(1, o) for o in range(8)], 2) == [])
f = DG.d1(cv, [(1, o) for o in range(DG.MAX_BYTES + 1)], 2)
check("past MAX_BYTES is D7", any(x.startswith("D7:") for x in f), f)
d = tempfile.mkdtemp(prefix="vp_test_val_object_width_store_")
class T:
    function, report, ret, params, poc = "f", {"kind": "heap-buffer-overflow", "access": "READ of size 1",
                                               "frame": [0, "f", "v.c", 3]}, "int", [], {}
    def path(self, n): return os.path.join(d, n)
class Agent:
    unavailable = refused = rate_limited = None
    def ready(self): return True, ""
    def answer(self, prompt, workdir):
        return '```json\n{"input_plan": [' + ", ".join('{"region": 1, "off": %d}' % o for o in range(784 % 16, 784 % 16 + 8)
                                                       if o < 16) + ']}\n```'
real = DG.check
try:
    DG.check = lambda *a, **k: {"ok": True, "message": "ok", "probe": None,
                                "checks": {c: {"ok": True, "detail": "ok"} for c in ("D1", "D2", "D3", "D5")}}
    os.environ["VP_DOMAIN_AGENT"] = "1"
    def prop():
        cp = synthesize.CarveProposer.__new__(synthesize.CarveProposer)
        cp.target, cp.agent, cp.edit, cp.loop, cp.last_plan = T(), Agent(), True, None, None
        cp.domain_rec, cp.domain_reruns = None, 0
        return cp
    wd = os.path.join(d, "agent"); os.makedirs(wd)
    cp = prop()
    try:
        cp.domain_step(cv, None, 2, "", wd, None, None)
        check("a plan of another width ends the run DOMAIN_WIDTH", False, "no signal")
    except synthesize.RoundSignal as e:
        check("a plan of another width ends the run DOMAIN_WIDTH", e.signal == "DOMAIN_WIDTH" and "N=8" in e.detail, e.detail)
    check("the width is recorded beside the target", DG.width_of(T()) == 8)
    cp2 = prop()
    cp2.agent = None.__class__                                               # no agent may be asked again
    cp2.agent = Agent(); cp2.agent.answer = lambda p, w: (_ for _ in ()).throw(AssertionError("asked again"))
    got = cp2.domain_step(cv, None, 8, "", wd, None, None)
    check("the run at that width takes the gated plan without asking", got is not None and len(got["parts"]) == 8
          and got["n"] == 8, got and got.get("n"))
    check("a run at a third width does not take it", DG.load_width(T(), 3) is None)
finally:
    DG.check = real
src = open(os.path.join(L.CONTRACT_SYNTHESIS, "synthesize.py")).read()
check("main runs synthesis again at the width, while it widens", "os.execve(sys.executable, [sys.executable] + argv, "
      "dict(os.environ, VP_DOMAIN_REEXEC=str(_reexecs() + 1)))" in src and "and width_may_move(a.N, w):" in src)
p = DG.prompt(T(), 2, "", None, [])
check("the prompt asks for the deciding bytes as needed", "as many bytes as the decision needs" in p and "not a bound" in p)

print("[3. a store past the state after M failed in the vulnerable version]")
rt = open(os.path.join(SRC, "runtime", "vp_undolog.c")).read()
check("both store paths ask vp__after_m_last", rt.count("!vp__after_m_last()") == 2
      and "vp__variant_running() == 0 && vp_probe_viol(0)" in rt)
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
