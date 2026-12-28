#!/usr/bin/env python3
"""test_domain_step_discharge.py -- the domain step discharges the marked variables the agent leaves held.

1. discharge_holds: a held variable is freed and run with its PoC value excluded, the other holds and the agent's
   constraints in force; a violating path refutes the hold, a completed run with none proves it, a stopped one
   does not; a variable held in part is discharged on its held bytes; nothing held, nothing run; a spent
   allowance leaves the rest not run; a freed offset past the extent is run again within the guard page.
2. relax in one round: a refuted hold sends the answer back with the variable and the witness, and the wider
   domain stands; a proved hold stays held; an unproved one is an assumption of the contract; a far offset alone
   keeps the hold; VP_DISCHARGE=0 runs no hold discharge.
3. the prompt states the rule.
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
fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:300]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

BASE = "void s(void) {\n    unsigned char *vp_in = (unsigned char *)vp_input();\n}\n"
LOCS = [("arg", 2, 0), ("arg", 2, 1), (0, 4)]
POC = bytes([0x64, 0x00, 0x07])
GROUPS = [{"kind": "argument", "line": 9, "idx": [0, 1]}, {"kind": "captured", "line": 7, "idx": [2]}]
d = tempfile.mkdtemp(prefix="vp_test_domain_step_discharge_")

print("[1. discharge_holds]")
calls = []
def runner(*results):
    seq = list(results)
    def go(label, free, asm):
        calls.append({"label": label, "free": list(free), "asm": list(asm)})
        return dict(seq.pop(0) if len(seq) > 1 else seq[0])
    return go
VIOL = {"violating": 1, "paths": 4, "completed": True, "witness": "640009"}
NONE = {"violating": 0, "paths": 4, "completed": True}
calls[:] = []
hd = WD.discharge_holds(runner(VIOL), GROUPS, LOCS, POC, [0, 1], ["vp_in[0] < 200"])
check("one run for the one held variable", len(calls) == 1 and len(hd) == 1, (calls, hd))
check("the run frees it beside the agent's locations", calls[0]["free"] == [0, 1, 2], calls)
check("its PoC value is excluded and the agent's constraint kept",
      calls[0]["asm"] == ["vp_in[0] < 200", "!(vp_in[2] == 0x07)"], calls[0]["asm"])
check("a violating path refutes the hold, with the witness",
      hd[0]["verdict"] == WD.REFUTED and hd[0]["witness"] == "640009" and hd[0]["idx"] == [2], hd)
check("the hold is named by the variable and its numbers", hd[0]["hold"] == "captured (line 7), location(s) [2]", hd)
hd = WD.discharge_holds(runner(NONE), GROUPS, LOCS, POC, [0, 1], [])
check("a completed run with no violating path proves the hold", hd[0]["verdict"] == WD.PROVED, hd)
hd = WD.discharge_holds(runner(dict(NONE, completed=False)), GROUPS, LOCS, POC, [0, 1], [])
check("a stopped run does not", hd[0]["verdict"] == WD.NOT_FOUND, hd)
hd = WD.discharge_holds(runner({"error": "the relaxation budget is spent"}), GROUPS, LOCS, POC, [0, 1], [])
check("a run that did not happen is not a proof", hd[0]["verdict"].startswith(WD.DISCHARGE_FAILED), hd)
calls[:] = []
hd = WD.discharge_holds(runner(VIOL), GROUPS, LOCS, POC, [0, 2], [])
check("a variable held in part is discharged on its held bytes",
      len(hd) == 1 and hd[0]["idx"] == [1] and calls[0]["asm"] == ["!(vp_in[1] == 0x00)"], (hd, calls))
calls[:] = []
hd = WD.discharge_holds(runner(VIOL), GROUPS, LOCS, POC, [2], [])
check("a whole held variable is excluded as one value",
      calls[0]["asm"] == ["!(vp_in[0] == 0x64 && vp_in[1] == 0x00)"], calls)
calls[:] = []
check("nothing held, nothing run", WD.discharge_holds(runner(VIOL), GROUPS, LOCS, POC, [0, 1, 2], []) == [] and not calls)
calls[:] = []
hd = WD.discharge_holds(runner(VIOL), GROUPS, LOCS, POC, [], [], stop=lambda: len(calls) >= 1)
check("a spent allowance leaves the rest not run",
      len(calls) == 1 and [h["verdict"] for h in hd] == [WD.REFUTED, WD.HOLD_NOT_RUN], hd)
# a freed offset past the extent: the second run bounds it within the guard page
calls[:] = []
hd = WD.discharge_holds(runner(dict(VIOL, over_extent={"0,1": 4112}), VIOL), GROUPS, LOCS, POC, [2], [])
check("a far offset is run again within the guard page",
      len(calls) == 2 and calls[1]["asm"][0] == "!(vp_in[0] == 0x64 && vp_in[1] == 0x00)"
      and calls[1]["asm"][1] == WD.range_expr([0, 1], 0, 4112), calls)
check("a violation within the guard page refutes the hold",
      hd[0]["verdict"] == WD.REFUTED and hd[0]["bounds"] == [[[0, 1], 4112]], hd)
hd = WD.discharge_holds(runner(dict(VIOL, over_extent={"0,1": 4112}), NONE), GROUPS, LOCS, POC, [2], [])
check("no violation within the guard page proves it", hd[0]["verdict"] == WD.PROVED, hd)
hd = WD.discharge_holds(runner(dict(VIOL, over_extent={"0,1": 4112})), GROUPS, LOCS, POC, [2], [])
check("a far offset alone keeps the hold", hd[0]["verdict"] == WD.HOLD_FAR, hd)
calls[:] = []
hd = WD.discharge_holds(runner(dict(VIOL, over_extent={"2": 4112})), GROUPS, LOCS, POC, [2], [])
check("an extent report on another variable asks for no second run",
      len(calls) == 1 and hd[0]["verdict"] == WD.REFUTED, (calls, hd))

print("[2. one round]")
cv = materialize.Carve({"format": "carve/v1", "target": "t", "function": "f", "target_region": 0, "pointer_bytes": 8,
                        "crash": {"line": 1}, "args": [{"index": 2, "kind": "int", "value": 100}],
                        "regions": [{"id": 0, "size": 16, "role": "target", "base_addr": 4096,
                                     "bytes_inline": "00" * 16}]}, "/nonexistent")
class T:
    function, ret, params = "f", "int", []
    report = {"frame": [0, "f", "v.c", 9], "kind": "heap-buffer-overflow", "access": "READ of size 4"}
    poc, name, vulnerable, directory = {}, "t", "vul.c", d
    def path(self, n): return os.path.join(d, n)
saved = (WD.run, WD.contributing, DG.plan_for, DG.signature_of, DG.probe, WD.relax_facts, WD.encode)
saved_env = os.environ.get("VP_DISCHARGE")
asked, texts = [], []
class Agent:
    unavailable = refused = rate_limited = None
    def __init__(self, seq): self.seq = list(seq)
    def ready(self): return True, ""
    def answer(self, prompt, workdir):
        asked.append(prompt)
        return self.seq.pop(0) if self.seq else None
def stand_in(outside):
    """A run that fails M on 2 of 6 paths; `outside` is what the run with a hold negated returns."""
    def go(target, text, n, poc_b, work, seconds):
        texts.append(text)
        free = [k for k in range(n) if f"vp_in[{k}] ==" not in text.replace("!(vp_in", "!(VP_IN")]
        if "!(" in text:
            return dict(outside)
        return {"violating": 2, "paths": 6, "completed": True, "safe": True, "used": free}
    return go
A01 = '```json\n{"free": [0, 1], "assumes": []}\n```'
A012 = '```json\n{"free": [0, 1, 2], "assumes": []}\n```'
try:
    os.environ.pop("VP_DISCHARGE", None)
    DG.plan_for = lambda carve, ls, n, *a: {"poc": POC[:n]}
    DG.signature_of = lambda t: None
    WD.relax_facts = lambda *a, **k: "# the report, the PoC run and the code"
    WD.encode = lambda *a, **k: {"ok": False}
    WD.contributing = lambda *a, **k: [{"kind": "argument", "line": 9, "bytes": [("arg", 2, 0), ("arg", 2, 1)]},
                                       {"kind": "captured", "line": 7, "bytes": [(0, 4)]}]
    DG.probe = lambda *a, **k: {"poc": {"declared": True, "excluded": False, "faulted": False}, "poc_bytes": "64",
                                "locs": {}}
    # a refuted hold: the answer goes back, and the wider domain stands
    WD.run = stand_in({"violating": 1, "paths": 4, "completed": True, "safe": True, "used": [], "witness": "640009"})
    asked[:], texts[:] = [], []
    w = WD.relax(T(), cv, "", os.path.join(d, "r1"), 5, 600, agent=Agent([A01, A012]), base_text=BASE)
    check("a refuted hold sends the answer back", len(asked) == 2, len(asked))
    check("with the variable and the witness",
          len(asked) == 2 and "you left held cannot stay held" in asked[1]
          and "captured (line 7), location(s) [2]" in asked[1] and "640009" in asked[1],
          asked[1][-500:] if len(asked) > 1 else asked)
    check("and the wider domain stands", w["ok"] and len(w["locs"]) == 3 and not w.get("held"), (w.get("locs"), w.get("held")))
    check("the refusal is in the round's record",
          (w.get("agent_rounds") or [{}])[0].get("holds_refused") == ["captured (line 7), location(s) [2]"],
          w.get("agent_rounds"))
    check("a refused hold is no assumption of the contract", not w.get("assumptions"), w.get("assumptions"))
    neg = [t for t in texts if "!(vp_in[2] == 0x07)" in t]
    check("the discharge ran with the hold negated and the variable free",
          len(neg) == 1 and "klee_assume(vp_in[2] == 0x07)" not in neg[0], len(neg))
    # a proved hold stays held
    WD.run = stand_in({"violating": 0, "paths": 4, "completed": True, "safe": True, "used": []})
    asked[:], texts[:] = [], []
    w = WD.relax(T(), cv, "", os.path.join(d, "r2"), 5, 600, agent=Agent([A01]), base_text=BASE)
    check("a proved hold stays held, in one round",
          w["ok"] and len(asked) == 1 and len(w["locs"]) == 2 and w.get("held") == [[0, 4]], (w.get("locs"), w.get("held")))
    check("its discharge is recorded and it is no assumption",
          [h["verdict"] for h in w.get("hold_discharges") or []] == [WD.PROVED] and not w.get("assumptions"),
          (w.get("hold_discharges"), w.get("assumptions")))
    # an unproved hold is an assumption of the contract
    WD.run = stand_in({"violating": 0, "paths": 4, "completed": False, "safe": True, "used": []})
    asked[:] = []
    w = WD.relax(T(), cv, "", os.path.join(d, "r3"), 5, 600, agent=Agent([A01]), base_text=BASE)
    a = w.get("assumptions") or []
    check("an unproved hold is an assumption of the contract",
          w["ok"] and len(asked) == 1 and len(a) == 1 and "is held at the PoC's value" in a[0]
          and "not proved" in a[0] and "location(s) [2]" in a[0], a)
    # a far offset alone keeps the hold, recorded as the stepping records it
    WD.run = stand_in({"violating": 1, "paths": 4, "completed": True, "safe": True, "used": [], "witness": "ff",
                       "over_extent": {"2": 4112}})
    asked[:] = []
    w = WD.relax(T(), cv, "", os.path.join(d, "r4"), 5, 600, agent=Agent([A01]), base_text=BASE)
    check("a far offset alone keeps the hold",
          w["ok"] and len(asked) == 1 and w.get("held") == [[0, 4]]
          and (w.get("extent_held") or [{}])[0].get("bytes") == [[0, 4]] and not w.get("assumptions"),
          (w.get("held"), w.get("extent_held"), w.get("assumptions")))
    # the hold discharges are not charged to the relaxation budget
    import time as _time
    def slow(target, text, n, poc_b, work, seconds):
        if "!(" in text:
            _time.sleep(1.2)
            if "4112ULL" not in text:
                return {"violating": 1, "paths": 4, "completed": True, "safe": True, "used": [], "witness": "ff",
                        "over_extent": {"0,1": 4112}}
            return {"violating": 0, "paths": 4, "completed": True, "safe": True, "used": []}
        return {"violating": 2, "paths": 6, "completed": True, "safe": True,
                "used": [k for k in range(n) if f"vp_in[{k}] ==" not in text]}
    WD.run = slow
    asked[:] = []
    A0 = '```json\n{"free": [2], "assumes": []}\n```'
    w = WD.relax(T(), cv, "", os.path.join(d, "r7"), 5, 1, agent=Agent([A0]), base_text=BASE)
    check("a discharge longer than the budget still runs both its runs and proves the hold",
          w["ok"] and [h["verdict"] for h in w.get("hold_discharges") or []] == [WD.PROVED]
          and not w.get("assumptions"), (w.get("ok"), w.get("hold_discharges"), w.get("stop")))
    # nothing held: no hold discharge
    WD.run = stand_in({"violating": 1, "paths": 4, "completed": True, "safe": True, "used": [], "witness": "ab"})
    asked[:], texts[:] = [], []
    w = WD.relax(T(), cv, "", os.path.join(d, "r5"), 5, 600, agent=Agent([A012]), base_text=BASE)
    check("nothing held, no hold discharge",
          w["ok"] and len(asked) == 1 and not w.get("hold_discharges") and not [t for t in texts if "!(" in t],
          w.get("hold_discharges"))
    # the discharge switched off
    os.environ["VP_DISCHARGE"] = "0"
    asked[:], texts[:] = [], []
    w = WD.relax(T(), cv, "", os.path.join(d, "r6"), 5, 600, agent=Agent([A01]), base_text=BASE)
    check("VP_DISCHARGE=0 runs no hold discharge",
          w["ok"] and len(asked) == 1 and not [t for t in texts if "!(" in t], len(asked))
finally:
    (WD.run, WD.contributing, DG.plan_for, DG.signature_of, DG.probe, WD.relax_facts, WD.encode) = saved
    if saved_env is None:
        os.environ.pop("VP_DISCHARGE", None)
    else:
        os.environ["VP_DISCHARGE"] = saved_env

print("[3. the prompt]")
rec = {"groups": [{"kind": "argument", "line": 9, "bytes": [[0, 0]]}], "concrete": {"ok": True},
       "steps": [{"label": "the PoC path alone", "outcome": WD.VIOLATING}]}
p = WD.submit_prompt(T(), "# Facts: t\n", GROUPS, LOCS, rec, [])
check("the prompt states that a held variable is discharged",
      "every marked variable you leave held is discharged the same way" in p and "your answer is refused" in p)
check("and no longer that a held decider is only reported", "still decides M is reported" not in p)
check("the earlier rules stand", "is discharged" in p and "prefer freeing to constraining" in p)
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
