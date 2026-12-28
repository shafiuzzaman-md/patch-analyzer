#!/usr/bin/env python3
"""test_domain_grow_shrink.py -- growing the domain is free, shrinking it is discharged.

1. direction: a window over a held variable grows the domain, one over a free variable shrinks it, holding a free
   byte shrinks it, and freeing grows it.
2. negation_of: the negation of a window (signed and unsigned) and of holding bytes at the PoC's values.
3. discharge: a violating path outside the constraint refutes it and the witness is kept; none with the exploration
   completed proves it; none with the exploration stopped is recorded as not found, never as proved.
4. the relaxation: a refuted shrink is refused and the agent is told, the same step with "invariant" is applied and
   becomes an assumption with its witness, and a not-found shrink is applied as an assumption too; a growth is never
   discharged. The prompt states the rule.
Stand-in runs. Ends with ALL TESTS PASSED.
"""
import os, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
sys.path.insert(0, os.path.dirname(HERE))
import widen as WD, materialize, domain_gate as DG                            # noqa: E402
os.environ["VP_RELAX_STEPWISE"] = "1"   # this file tests the tool's own stepping loop, which is kept
                                       # as the fallback and the baseline; the one round is tested in
                                       # test_agent_instrument_round.py
fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:300]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

GROUPS = [{"kind": "argument", "line": 9, "idx": [0, 1]}, {"kind": "captured", "line": 7, "idx": [2]}]
LOCS = [("arg", 2, 0), ("arg", 2, 1), (0, 4)]
POC = bytes([0x64, 0x00, 0x07])

print("[1. direction]")
check("a window over a held variable grows the domain",
      WD.direction(GROUPS, {"range_group": 0}, {0, 1, 2}, [], {2}, [((0, 1), 99, 101)])[0] == "grow")
check("a window over a free variable shrinks it",
      WD.direction(GROUPS, {"range_group": 0}, {2}, [], {2}, [((0, 1), 99, 101)])[0] == "shrink")
check("a narrower window shrinks it",
      WD.direction(GROUPS, {"range_group": 0}, {2}, [((0, 1), 0, 500)], {2}, [((0, 1), 99, 101)])[0] == "shrink")
check("a wider window grows it",
      WD.direction(GROUPS, {"range_group": 0}, {2}, [((0, 1), 99, 101)], {2}, [((0, 1), 0, 500)])[0] == "grow")
check("freeing a byte grows it", WD.direction(GROUPS, {"free_byte": 2}, {2}, [], set(), [])[0] == "grow")
check("holding a free byte shrinks it", WD.direction(GROUPS, {"hold_byte": 2}, set(), [], {2}, [])[0] == "shrink")
check("holding a free variable shrinks it",
      WD.direction(GROUPS, {"hold_group": 0}, set(), [], {0, 1}, [])[0] == "shrink")

print("[2. negation_of]")
e, idx = WD.negation_of(GROUPS, LOCS, POC, {"range_group": 0}, {2}, [((0, 1), 99, 101)])
check("the negation of a window is outside it on either side", "< 99ULL" in e and "> 101ULL" in e and idx == [0, 1], e)
e2, _i = WD.negation_of(GROUPS, LOCS, POC, {"range_group": 0}, {2}, [((0, 1), -5, 5, True, 2)])
check("a signed window negates signed", "(long long)" in e2 and "< -5LL" in e2 and "> 5LL" in e2, e2)
e3, idx3 = WD.negation_of(GROUPS, LOCS, POC, {"hold_group": 0}, {0, 1}, [])
check("the negation of holding is that some byte differs",
      e3 == "(vp_in[0] != 0x64 || vp_in[1] != 0x00)" and idx3 == [0, 1], e3)
e4, _i = WD.negation_of(GROUPS, LOCS, POC, {"free_group": 0}, set(), [])
check("a step that constrains nothing has no negation", e4 is None, e4)

print("[3. discharge]")
calls = []
def runner(result):
    def go(label, held, ranges, extra=()):
        calls.append({"label": label, "held": set(held), "ranges": list(ranges), "extra": list(extra)})
        return dict(result)
    return go
d = WD.discharge(runner({"violating": 2, "paths": 6, "completed": True, "witness": "ff00"}), GROUPS, LOCS, POC,
                 {"range_group": 0}, {2}, [], {2}, [((0, 1), 99, 101)], "bound argument")
check("a violating input outside the constraint refutes it", d["verdict"] == WD.REFUTED, d)
check("and the witness is kept", d.get("witness") == "ff00", d)
check("the discharge run keeps the other constraints and assumes the negation",
      calls[-1]["extra"] and "< 99ULL" in calls[-1]["extra"][0] and calls[-1]["held"] == {2}, calls[-1])
check("it names the bytes the constraint touches", d["bytes"] == [["arg", 2, 0], ["arg", 2, 1]], d["bytes"])
d = WD.discharge(runner({"violating": 0, "paths": 9, "completed": True}), GROUPS, LOCS, POC,
                 {"range_group": 0}, {2}, [], {2}, [((0, 1), 99, 101)])
check("none, with the exploration completed, proves it", d["verdict"] == WD.PROVED, d)
d = WD.discharge(runner({"violating": 0, "paths": 9, "completed": False}), GROUPS, LOCS, POC,
                 {"range_group": 0}, {2}, [], {2}, [((0, 1), 99, 101)])
check("none, with the exploration stopped, is not found and not proved",
      d["verdict"] == WD.NOT_FOUND and d["verdict"] != WD.PROVED, d)
d = WD.discharge(runner({"error": "the build failed"}), GROUPS, LOCS, POC, {"range_group": 0}, {2}, [], {2},
                 [((0, 1), 99, 101)])
check("a discharge that could not run says so, and is not a pass",
      d["verdict"].startswith(WD.DISCHARGE_FAILED), d)

print("[4. the relaxation]")
cv = materialize.Carve({"format": "carve/v1", "target": "t", "function": "f", "target_region": 0, "pointer_bytes": 8,
                        "crash": {"line": 1}, "args": [{"index": 2, "kind": "int", "value": 100}],
                        "regions": [{"id": 0, "size": 16, "role": "target", "base_addr": 4096,
                                     "bytes_inline": "00" * 16}]}, "/nonexistent")
wd = tempfile.mkdtemp(prefix="vp_test_domain_grow_shrink_")
class T:
    function, ret, params = "f", "int", []
    report = {"frame": [0, "f", "v.c", 9], "kind": "heap-buffer-overflow", "access": "READ of size 4"}
    poc, name, vulnerable, directory = {}, "t", "vul.c", wd
    def path(self, n): return os.path.join(wd, n)
AGENT_H = "void s(void) {\n    unsigned char *vp_in = (unsigned char *)vp_input();\n}\n"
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
    def run_any(target, text, n, poc_b, work, seconds):
        free = [k for k in range(n) if f"vp_in[{k}] ==" not in text]
        # the discharge run carries the negation: a violating input lies outside the window
        if "< 99ULL" in text or "!= 0x" in text:
            return {"violating": 1, "paths": 3, "completed": True, "safe": True, "used": free, "witness": "aabb"}
        return {"violating": 2, "paths": 5, "completed": True, "safe": True, "used": free}
    WD.run = run_any
    asked, replies = [], []
    class Agent:
        unavailable = refused = rate_limited = None
        def __init__(self, seq): self.seq = list(seq)
        def ready(self): return True, ""
        def answer(self, prompt, workdir):
            asked.append(prompt)
            return self.seq.pop(0) if self.seq else '```json\n{"done": true}\n```'
    # the first step frees the argument (a growth), the second bounds it again (a shrink the run refutes)
    seq = ['```json\n{"free_group": 0}\n```', '```json\n{"range_group": 0, "range": [99, 101]}\n```']
    w = WD.relax(T(), cv, "", os.path.join(wd, "r1"), 5, 600, agent=Agent(seq), base_text=AGENT_H, steps=4)
    dis = w.get("discharges") or []
    check("the growth was not discharged, the shrink was", len(dis) == 1, dis)
    check("the refuted shrink was refused, not kept",
          any("refused" in str(s.get("outcome")) for s in w["steps"]), [s.get("outcome") for s in w["steps"]])
    check("and no assumption was recorded for a refused step", not w.get("assumptions"), w.get("assumptions"))
    check("the prompt states the rule",
          "is discharged first" in asked[0] and '"invariant": true' in asked[0], asked[0][:200])
    # the same step, stated as an invariant: applied, and recorded as an assumption with the witness
    seq = ['```json\n{"free_group": 0}\n```',
           '```json\n{"range_group": 0, "range": [99, 101], "invariant": true, "why": "the caller bounds it"}\n```']
    w2 = WD.relax(T(), cv, "", os.path.join(wd, "r2"), 5, 600, agent=Agent(seq), base_text=AGENT_H, steps=4)
    a = w2.get("assumptions") or []
    check("an invariant shrink is applied and recorded as an assumption", a and "excludes violating inputs" in a[0], a)
    check("the assumption carries the witness and the agent's reason",
          a and "aabb" in a[0] and "the caller bounds it" in a[0], a)
    # a shrink the exploration could not settle: applied, recorded as not proved
    def run_incomplete(target, text, n, poc_b, work, seconds):
        free = [k for k in range(n) if f"vp_in[{k}] ==" not in text]
        if "< 99ULL" in text:
            return {"violating": 0, "paths": 3, "completed": False, "safe": True, "used": free}
        return {"violating": 2, "paths": 5, "completed": True, "safe": True, "used": free}
    WD.run = run_incomplete
    seq = ['```json\n{"free_group": 0}\n```', '```json\n{"range_group": 0, "range": [99, 101]}\n```']
    w3 = WD.relax(T(), cv, "", os.path.join(wd, "r3"), 5, 600, agent=Agent(seq), base_text=AGENT_H, steps=4)
    a3 = w3.get("assumptions") or []
    check("a shrink with no counterexample and an unfinished exploration is recorded as not proved",
          a3 and "stopped at its time limit, so this is not proved" in a3[0], a3)
finally:
    (WD.run, WD.contributing, DG.plan_for, DG.signature_of, DG.probe, WD.relax_facts, WD.encode) = saved
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
