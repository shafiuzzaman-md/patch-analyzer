#!/usr/bin/env python3
"""test_agent_driven_reproduction.py -- the agent drives the reproduction (widen.py's agent loop) and the tool validates its answer.

1. with_assumes, shrink (the vp_in indices renumbered), parse_answer.
2. validate: refuses a run that does not fail M or does not separate or leaves the PoC outside; shrinks the domain to
   the used locations; reports a held contributing location that decides M and a constraint that narrows.
(The agent's update of the widening and run_widening are tested in test_agentic_path_widening.)
Stand-in runs. Ends with ALL TESTS PASSED.
"""
import os, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
sys.path.insert(0, os.path.dirname(HERE))
import widen as WD, materialize, synthesize, domain_gate as DG                # noqa: E402
fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:300]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

print("[1. pieces]")
base = "void s(void) {\n    unsigned char *vp_in = (unsigned char *)vp_input();\n}\n"
check("constraints after vp_in", "vp_input();\n    klee_assume(vp_in[0] < 9); /* widen.py" in WD.with_assumes(base, ["vp_in[0] < 9;"]))
check("no constraint, no change", WD.with_assumes(base, []) == base)
locs = [("arg", 2, 0), ("arg", 2, 1), (0, 4), (0, 5)]
d, a = WD.shrink(locs, ["vp_in[3] != 0"], [1])
check("kept: the used and the constrained, renumbered", d == [["arg", 2, 1], [0, 5]] and a == ["vp_in[1] != 0"], (d, a))
l2, a2 = WD.parse_answer('x\n```json\n{"input_plan": [{"arg": 2, "byte": 0}, {"region": 0, "off": 4}], "assumes": ["vp_in[1] < 8"]}\n```')
check("the answer parsed", l2 == [("arg", 2, 0), (0, 4)] and a2 == ["vp_in[1] < 8"], (l2, a2))

print("[2. validate]")
cv = materialize.Carve({"format": "carve/v1", "target": "t", "function": "f", "target_region": 0, "pointer_bytes": 8,
                        "crash": {"line": 1}, "args": [{"index": 2, "kind": "int", "value": 26}],
                        "regions": [{"id": 0, "size": 16, "role": "target", "base_addr": 4096, "bytes_inline": "00" * 16}]},
                       "/nonexistent")
real = WD.run_plan
try:
    WD.run_plan = lambda *a, **k: {"violating": 0, "paths": 4, "completed": True, "safe": True, "used": []}
    v = WD.validate(None, cv, "", locs, [], [], tempfile.mkdtemp(), 10)
    check("no violation: refused", not v["ok"] and "must fail M" in v["message"])
    WD.run_plan = lambda *a, **k: {"violating": 3, "paths": 3, "completed": True, "safe": False, "used": [0]}
    check("no safe path: refused", not WD.validate(None, cv, "", locs, [], [], tempfile.mkdtemp(), 10)["ok"])
    WD.run_plan = lambda *a, **k: {"violating": 3, "paths": 5, "safe": True, "used": [0], "refusal": "POC_OUTSIDE_DOMAIN"}
    check("the PoC outside the domain: refused", not WD.validate(None, cv, "", locs, [], [], tempfile.mkdtemp(), 10)["ok"])
    calls = []
    def fake(target, carve, ctext, ls, asm, work, seconds, held=()):
        calls.append((list(ls), list(asm)))
        if "dropped" in work:                    # the held contributing (0, 6) decides M
            return {"violating": 4, "paths": 8, "safe": True, "used": [0, len(ls) - 1]}
        if "narrow" in work:                     # without the constraint: more violating paths
            return {"violating": 9, "paths": 12, "safe": True, "used": [0]}
        return {"violating": 3, "paths": 5, "completed": True, "safe": True, "used": [0]}
    WD.run_plan = fake
    v = WD.validate(None, cv, "", locs, ["vp_in[2] < 5"], [("arg", 2, 0), (0, 6)], tempfile.mkdtemp(), 10)
    check("passes; the domain shrunk to the used and constrained", v["ok"] and v["locs"] == [["arg", 2, 0], [0, 4]]
          and v["assumes"] == ["vp_in[1] < 5"], v)
    check("a held contributing location that decides M is reported", v["held_deciders"] == ["region 0 offset 6"], v)
    check("a constraint that narrows is reported", v["narrowing"] and v["narrowing"][0]["violating_without"] == 9, v)
finally:
    WD.run_plan = real

# the agent's update of the widening and run_widening are tested in test_agentic_path_widening
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
