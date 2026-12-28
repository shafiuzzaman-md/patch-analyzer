#!/usr/bin/env python3
"""test_path_widening_domain.py -- the input domain by path widening from the PoC (widen.py) and where synthesis takes it.

1. held_text holds every not-yet-widened byte at the PoC's value right after vp_in is set.
2. to_bytes: a captured integer's, an argument's, a recorded return's and a scan's bytes; a pointer origin none.
3. widen keeps a release that still fails M, releases a variable byte by byte where releasing it whole does not, stops
   where the PoC path alone does not fail M, and gives the deciding released bytes (stand-in runs).
4. CarveProposer.domain_step takes the derived domain with no agent (VP_DOMAIN_WIDEN=1), and leaves the analysis's
   plan where none is derived (the relaxation from the PoC is that step).
Ends with ALL TESTS PASSED.
"""
import os, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import widen as WD, materialize, synthesize, domain_gate as DG                # noqa: E402
fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:300]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

print("[1. held bytes]")
base = "void vp_harness_setup(void) {\n    unsigned char *vp_in = (unsigned char *)vp_input();\n    x = vp_in[0];\n}\n"
t = WD.held_text(base, bytes([0x41, 0x05]), {1})
check("one assume per held byte, after vp_in", "vp_input();\n    klee_assume(vp_in[1] == 0x05);" in t and "vp_in[0] ==" not in t, t)

print("[2. bytes of an origin]")
cv = materialize.Carve({"format": "carve/v1", "target": "t", "function": "f", "target_region": 0, "pointer_bytes": 8,
                        "crash": {"line": 1}, "args": [{"index": 2, "kind": "int", "value": 26}],
                        "calls": {"records": {"read_len": [{"seq": 0, "ret": "2a00000000000000"}]}},
                        "regions": [{"id": 0, "size": 32, "role": "target", "base_addr": 4096, "bytes_inline": "00" * 32}]},
                       "/nonexistent")
check("a captured integer", WD.to_bytes(cv, {"kind": "captured", "region": 0, "off": 4, "width": 2}) == [(0, 4), (0, 5)])
check("an argument of 4 bytes", WD.to_bytes(cv, {"kind": "argument", "index": 2, "width": 4}) == [("arg", 2, j) for j in range(4)])
check("a recorded return", len(WD.to_bytes(cv, {"kind": "call", "name": "read_len"})) == 8)
check("a scan's first bytes", WD.to_bytes(cv, {"kind": "scan", "region": 0, "from": 20}) == [(0, j) for j in range(20, 32)])
check("a pointer stays concrete", WD.to_bytes(cv, {"kind": "pointer", "arg": 0}) == [])

print("[3. widening, with stand-in runs]")
class T:
    function, report, ret, params = "f", {"frame": [0, "f", "v.c", 9]}, "int", []
    def __init__(self): self.poc = {2: b"\x01\x02"}
    def path(self, n): return os.path.join(tempfile.gettempdir(), n)
real = (WD.contributing, WD.run, materialize.emit_harness, materialize.write_region_blobs)
try:
    WD.contributing = lambda t, c, w: [{"kind": "argument", "line": 9, "bytes": [("arg", 2, 0), ("arg", 2, 1)]},
                                       {"kind": "captured", "line": 7, "bytes": [(0, 4)]}]
    materialize.emit_harness = lambda *a, **k: base
    materialize.write_region_blobs = lambda *a, **k: None
    seen = []
    def fake(target, text, n, poc, work, seconds):
        held = {int(x) for x in __import__("re").findall(r"vp_in\[(\d+)\] ==", text)}
        seen.append(held)
        if 1 not in held and 0 in held:          # releasing byte 1 alone loses the violation
            return {"violating": 0, "paths": 3, "completed": True, "used": [], "safe": True}
        if not held:
            return {"violating": 5, "paths": 9, "completed": True, "used": [0, 1], "safe": True}
        return {"violating": 1, "paths": 1 + (3 - len(held)), "completed": True, "used": [], "safe": len(held) < 3}
    WD.run = fake
    t = T()
    w = WD.widen(t, cv, "", tempfile.mkdtemp(prefix="vp_test_path_widening_domain_"), seconds=5, budget=60)
    check("the first run is the PoC path alone", seen[0] == {0, 1, 2}, seen)
    check("the deciding released bytes are the domain", w["ok"] and w["locs"] == [["arg", 2, 0], ["arg", 2, 1]], w)
    check("target.poc restored", t.poc == {2: b"\x01\x02"})
    WD.run = lambda *a, **k: {"violating": 0, "paths": 1, "completed": True, "used": [], "safe": True}
    w = WD.widen(T(), cv, "", tempfile.mkdtemp(prefix="vp_test_path_widening_domain_"), seconds=5, budget=60)
    check("a PoC path that does not fail M stops widening", not w["ok"] and "the environment" in w["stop"], w)
finally:
    WD.contributing, WD.run, materialize.emit_harness, materialize.write_region_blobs = real

print("[4. synthesis takes it]")
os.environ["VP_DOMAIN_WIDEN"] = "1"
os.environ.pop("VP_DOMAIN_AGENT", None)
cp = synthesize.CarveProposer.__new__(synthesize.CarveProposer)
d = tempfile.mkdtemp(prefix="vp_test_path_widening_domain_")
class T2(T):
    def path(self, n): return os.path.join(d, n)
cp.target, cp.agent, cp.edit, cp.loop, cp.last_plan = T2(), None, False, None, None
cp.domain_rec, cp.domain_reruns = None, 0
realr, realv = WD.relax, WD.validate
RELAXED = [["arg", 2, 0], ["arg", 2, 1]]
try:
    # The step is the relaxation from the PoC, whose domain synthesis takes the same way
    WD.relax = lambda *a, **k: {"ok": True, "locs": list(RELAXED), "relaxed": list(RELAXED), "assumes": [],
                                "groups": [{"kind": "argument", "bytes": list(RELAXED)}], "held": [],
                                "rule": WD.RULE52, "steps": [{}, {}]}
    WD.validate = lambda *a, **k: {"ok": True, "locs": list(RELAXED), "assumes": [], "checks": {},
                                   "held_deciders": [], "narrowing": [], "message": "reproduces and separates"}
    got = cp.domain_step(cv, None, 2, "", os.path.join(d, "agent"), None, None)
    check("no agent needed; the relaxed bytes are the plan", got is not None and got["parts"] ==
          [{"kind": "arg", "index": 2, "byte": 0}, {"kind": "arg", "index": 2, "byte": 1}], got and got.get("parts"))
    cp.domain_rec = None
    WD.relax = lambda *a, **k: {"ok": False, "stop": "the PoC path does not fail M", "steps": []}
    check("no relaxed domain: the analysis's plan stands", cp.domain_step(cv, None, 2, "", os.path.join(d, "agent"), None, None) is None)
finally:
    WD.relax, WD.validate = realr, realv
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
