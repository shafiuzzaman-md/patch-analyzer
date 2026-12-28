#!/usr/bin/env python3
"""test_gate_parameters_returns.py -- the gate names F's integer parameters and recorded returns, and runs the locations together.

1. parse and D1 take {"arg": K, "byte": B} and {"ret": callee, "byte": B} (the decider is F's
   parameters); the PoC's value is the carve's.
2. The plan places them as arg and ret parts.
3. A multi-byte decider passes D2 and D5 on the locations together.
4. A report naming no object ends synthesis OUT_OF_SCOPE.
Ends with ALL TESTS PASSED.
"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import domain_gate as DG, materialize                                        # noqa: E402
fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:300]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

cv = materialize.Carve({"format": "carve/v1", "target": "t", "function": "f", "target_region": 0, "pointer_bytes": 8,
                        "crash": {"line": 1},
                        "args": [{"index": 0, "kind": "ptr", "to_region": 0, "to_off": 0},
                                 {"index": 2, "kind": "int", "value": 758804}, {"index": 3, "kind": "int", "value": -1}],
                        "calls": {"records": {"read_len": [{"seq": 0, "ret": "2a00000000000000"}]}},
                        "regions": [{"id": 0, "size": 8, "role": "target", "base_addr": 4096, "bytes_inline": "0102030405060708"}]},
                       "/nonexistent")
print("[1. arguments and returns]")
p = DG.parse('```json\n{"input_plan": [{"arg": 2, "byte": 0}, {"ret": "read_len", "byte": 0}, {"region": 0, "off": 3}]}\n```')
check("parsed", p == [("arg", 2, 0), ("ret", "read_len", 0), (0, 3)], p)
check("D1 passes them", DG.d1(cv, p, 3) == [], DG.d1(cv, p, 3))
f = DG.d1(cv, [("arg", 0, 0), ("arg", 2, 9), ("ret", "nope", 0), ("ret", "read_len", 8)], 4)
check("a pointer argument, a byte past 8, an unrecorded call, a byte past the return",
      any("not one of F's integer" in x for x in f) and any("past its 8" in x for x in f)
      and any("no recorded call" in x for x in f) and any("not byte 8" in x for x in f), f)
check("the PoC's values", [DG.poc_byte(cv, l) for l in p] == [758804 & 0xFF, 0x2a, 4]
      and DG.poc_byte(cv, ("arg", 3, 7)) == 0xFF)
print("[2. the plan]")
pl = DG.plan_for(cv, p, 3)
check("arg, ret and region parts", pl["parts"] == [{"kind": "arg", "index": 2, "byte": 0},
                                                    {"kind": "ret", "callee": "read_len", "byte": 0},
                                                    {"kind": "region", "region": 0, "off": 3}], pl["parts"])
check("the return's width and record", pl["callee_returns"] == {"read_len": 64} and pl["callee_return_seq"] == {"read_len": 0})
check("decide_region from the region part", pl["decide_region"] == 0 and pl["decide_off"] == 3)
check("an arguments-only plan has no region", DG.plan_for(cv, [("arg", 2, 0), ("arg", 2, 1)], 2)["decide_region"] is None)
print("[3. a multi-byte decider]")
locs = [(0, 0), (0, 1)]
P0 = {"declared": 1, "faulted": 0, "excluded": 0, "in_obj": 3, "off_obj": 0}
pr = {"poc": P0, "poc_bytes": "0102", "harness": "h",
      "locs": {l: {"violate": [1, 2, 3], "clean": [], "fault": [], "reach": 0} for l in locs},
      "together": {"inputs": 65536, "whole": True, "violate": 65535, "clean": 1, "fault": 0, "clean_example": "0000",
                   "flips": locs}}
real = DG.probe
try:
    DG.probe = lambda *a, **k: pr
    r = DG.check(None, cv, locs, 2, "", "/x")
    check("together, both bytes flip M and one input is clean: D2 and D5 pass", r["ok"], r["message"])
    check("render shows the together line", "together (every input of the domain): M fails on 65535, returns cleanly "
          "on 1" in DG.render(r, locs))
    pr2 = dict(pr, together=dict(pr["together"], clean=0, clean_example=None, flips=[]))
    DG.probe = lambda *a, **k: pr2
    r = DG.check(None, cv, locs, 2, "", "/x")
    check("no clean input together either: D5 fails and says so", not r["checks"]["D5"]["ok"]
          and "every input of the domain" in r["checks"]["D5"]["detail"], r["message"])
finally:
    DG.probe = real
print("[4. out of scope in synthesis]")
src = open(os.path.join(L.CONTRACT_SYNTHESIS, "synthesize.py")).read()
check("propose ends a report naming no object", 'raise RoundSignal("OUT_OF_SCOPE"' in src)
import signals as SIG                                                         # noqa: E402
check("the signal has its text", "OUT_OF_SCOPE" in SIG.ALL)
class T:
    function, report = "f", {"kind": "heap-buffer-overflow", "access": "READ of size 1", "frame": [0, "f", "v.c", 3]}
check("the prompt offers arguments and returns", '{"arg": K, "byte": B}' in DG.prompt(T(), 2, "", None, []))
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
