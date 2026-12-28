#!/usr/bin/env python3
"""test_synthesis_relaxation_loop.py -- harness synthesis and the relaxation are one loop.

1. group_range is a window around the PoC's value whose width doubles; next_default offers it at widening widths and,
   where nothing is held and the state does not separate, widens a window already set.
2. relax on a given harness (base_text) emits none of its own; the closure in force is written where the module
   includes it for the length of the run and restored after, and the agent's closure replaces it mid-loop.
3. the loop runs on while the state does not separate, and the prompt says so; locations dropped at the cap are
   counted and named.
4. an environment stop keeps the marked plan and carries the diagnosis to the agent; the relaxation runs again on the
   harness the agent submits, and a domain found there is installed.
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
os.environ["VP_RELAX_STEPWISE"] = "1"   # this file tests the tool's own stepping loop, which is kept
                                       # as the fallback and the baseline; the one round is tested in
                                       # test_agent_instrument_round.py
fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:300]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

print("[1. the window and the proposal]")
poc = bytes([0x64, 0x00])                                  # the variable's value is 100
check("step 0 is the PoC's value alone", WD.group_range(poc, [0, 1], 0) == (100, 100))
check("step 1 is one either side", WD.group_range(poc, [0, 1], 1) == (99, 101))
check("step 3 doubles twice", WD.group_range(poc, [0, 1], 3) == (93, 107))
check("the window is clamped to what the bytes hold", WD.group_range(bytes([2]), [0], 4) == (0, 17))
groups = [{"kind": "argument", "line": 9, "idx": [0, 1]}, {"kind": "captured", "line": 7, "idx": [2]}]
check("freeing the variable whole comes first", WD.next_default(groups, {0, 1, 2}, [], set()) == {"free_group": 0})
p = WD.next_default(groups, {0, 1, 2}, [], {("free_group", 0)})
check("then a window at its first width", p == {"range_group": 0, "step": 1}, p)
p = WD.next_default(groups, {0, 1, 2}, [], {("free_group", 0), ("range_group", 0, 99, 101)})
check("then the window widens", p == {"range_group": 0, "step": 2}, p)
p = WD.next_default(groups, set(), [((0, 1), 99, 101)], {("free_group", 0), ("range_group", 0, 99, 101)})
check("nothing held: a window already set is widened, not nothing",
      p == {"range_group": 0, "step": 2}, p)
check("nothing held and no window: nothing to propose",
      WD.next_default(groups, set(), [], {("free_group", 0), ("free_group", 1)}) is None)

print("[2. the harness and the closure]")
cv = materialize.Carve({"format": "carve/v1", "target": "t", "function": "f", "target_region": 0, "pointer_bytes": 8,
                        "crash": {"line": 1}, "args": [{"index": 2, "kind": "int", "value": 26}],
                        "regions": [{"id": 0, "size": 16, "role": "target", "base_addr": 4096,
                                     "bytes_inline": "00" * 16}]}, "/nonexistent")
d = tempfile.mkdtemp(prefix="vp_test_synthesis_relaxation_loop_")
class T:
    function, ret, params = "f", "int", []
    report = {"frame": [0, "f", "v.c", 9], "kind": "heap-buffer-overflow", "access": "READ of size 4"}
    poc, name, vulnerable, directory = {}, "t", "vul.c", d
    def path(self, n): return os.path.join(d, n)
with open(os.path.join(d, "closure.h"), "w") as fh:
    fh.write("/* the draft's closure */\n")
AGENT_H = "void s(void) {\n    unsigned char *vp_in = (unsigned char *)vp_input();\n}\n"
saved = (WD.run, WD.contributing, materialize.emit_harness, materialize.write_region_blobs, DG.plan_for,
         DG.signature_of, DG.probe, WD.relax_facts)
emitted, on_disk, texts = [], [], []
try:
    materialize.emit_harness = lambda *a, **k: emitted.append(1) or "void tool(void) { }\n"
    materialize.write_region_blobs = lambda *a, **k: None
    DG.plan_for = lambda carve, ls, n, *a: {"poc": bytes([0x64, 0x00, 0x07])[:n]}
    DG.signature_of = lambda t: None
    WD.relax_facts = lambda *a, **k: "# the report, the PoC run and the code"
    WD.contributing = lambda *a, **k: [{"kind": "argument", "line": 9, "bytes": [("arg", 2, 0), ("arg", 2, 1)]},
                                       {"kind": "captured", "line": 7, "bytes": [(0, 4)]}]
    DG.probe = lambda *a, **k: {"poc": {"declared": True, "excluded": False, "faulted": False}, "poc_bytes": "64",
                                "locs": {}}
    def run_rec(target, text, n, poc_b, work, seconds):
        texts.append(text)
        with open(os.path.join(d, "closure.h"), errors="replace") as fh:
            on_disk.append(fh.read())
        free = [k for k in range(n) if f"vp_in[{k}] ==" not in text]
        return {"violating": 2, "paths": 5, "completed": True, "safe": bool(free), "used": free}
    WD.run = run_rec
    w = WD.relax(T(), cv, "/* the draft's closure */", os.path.join(d, "w1"), 5, 600, base_text=AGENT_H)
    check("the given harness is used and none is emitted", not emitted and all("vp_input()" in x for x in texts), emitted)
    check("the record says which harness it ran on", w.get("on") == "the agent's harness", w.get("on"))
    check("the closure in force was on disk for the runs",
          on_disk and all(x == "/* the draft's closure */" for x in on_disk), on_disk[:2])
    with open(os.path.join(d, "closure.h"), errors="replace") as fh:
        check("the closure is restored after", fh.read() == "/* the draft's closure */\n")
    # the agent replaces the closure mid-loop: the file follows, so every later run compiles against it
    on_disk[:], texts[:], emitted[:] = [], [], []
    class Agent:
        unavailable = refused = rate_limited = None
        def __init__(self): self.n = 0
        def ready(self): return True, ""
        def answer(self, prompt, workdir):
            self.n += 1
            if self.n == 1:
                return "fix\n```c\n/* closure.h */\nint g(void);\n```\n```json\n{\"accept\": true}\n```\n"
            return '```json\n{"done": true}\n```'
    w = WD.relax(T(), cv, "/* the draft's closure */", os.path.join(d, "w2"), 5, 600, agent=Agent(),
                 base_text=AGENT_H)
    check("the agent's closure reaches the later runs from disk",
          any("int g(void);" in x for x in on_disk), on_disk)
    check("the agent's closure is recorded", "int g(void);" in (w.get("closure") or ""), w.get("closure"))
    with open(os.path.join(d, "closure.h"), errors="replace") as fh:
        check("and the draft's closure is restored after", fh.read() == "/* the draft's closure */\n")

    print("[3. separation keeps the loop going]")
    texts[:] = []
    def run_never_safe(target, text, n, poc_b, work, seconds):
        texts.append(text)
        free = [k for k in range(n) if f"vp_in[{k}] ==" not in text]
        return {"violating": 3, "paths": 3, "completed": True, "safe": False, "used": free}
    WD.run = run_never_safe
    asked = []
    class Agent2:
        unavailable = refused = rate_limited = None
        def ready(self): return True, ""
        def answer(self, prompt, workdir):
            asked.append(prompt)
            # nothing is held and the state does not separate: a real step, not a bare accept
            return '```json\n{"range_group": 0, "step": 3}\n```'
    w = WD.relax(T(), cv, "", os.path.join(d, "w3"), 5, 600, agent=Agent2(), base_text=AGENT_H, steps=8)
    check("the loop runs on past the last held byte while the state does not separate",
          len(w["steps"]) > 3, len(w["steps"]))
    check("no domain, and the stop names the separation", not w["ok"] and "does not separate" in w["stop"], w.get("stop"))
    check("the agent was told M fails on every path",
          any("M fails on EVERY path" in p for p in asked), [p[:80] for p in asked[:1]])
    # the cap: what it dropped is counted and named
    WD.contributing = lambda *a, **k: [{"kind": "captured", "line": 7, "bytes": [(0, j) for j in range(60)]}]
    WD.run = run_rec
    w = WD.relax(T(), cv, "", os.path.join(d, "w4"), 5, 600, base_text=AGENT_H)
    check("locations past the cap are counted", w.get("dropped") == 60 - WD.MAX_BYTES, w.get("dropped"))
    rec = {"groups": [{"kind": "captured", "line": 7, "bytes": [[0, 0]]}], "dropped": 12,
           "concrete": {"ok": True}, "steps": [{"label": "x", "outcome": WD.VIOLATING}], "separates_now": False}
    p = WD.relax_prompt(T(), "", [{"kind": "captured", "line": 7, "idx": [0]}], [(0, 0)], rec, {"free_group": 0}, [])
    check("the prompt names the dropped locations and the separation",
          "12 further marked location(s) were dropped" in p and "M fails on EVERY path" in p, p[:400])
finally:
    (WD.run, WD.contributing, materialize.emit_harness, materialize.write_region_blobs, DG.plan_for,
     DG.signature_of, DG.probe, WD.relax_facts) = saved

print("[4. one loop with the harness agent]")
os.environ["VP_DOMAIN_WIDEN"] = "1"
os.environ.pop("VP_DOMAIN_AGENT", None)
src = open(os.path.join(L.CONTRACT_SYNTHESIS, "synthesize.py")).read()
check("an environment stop keeps the marked plan", 'elif w.get("environment") and w.get("groups"):' in src
      and "self.domain_marked = [tuple(b) for g in w[\"groups\"] for b in g[\"bytes\"]]" in src)
check("the marked plan is built at the marked width, not the run's N",
      "return DG.plan_for(carve, self.domain_marked, wm, plan or self.last_plan)" in src
      and "wm = len(self.domain_marked)" in src)
check("the diagnosis goes to the agent with the draft", "THE RELAXATION'S OWN FINDING ON THIS DRAFT" in src)
check("the relaxation runs again on the harness the agent submits",
      "base_text=code, tag=f\"r{rnd + 1}\"" in src, "")
check("a domain found there is installed and its width taken",
      '"source": (w.get("rule") or WD.RULE52)' in src and "self.domain_width(n_job)" in src)
check("the relaxation takes the harness to run on", "base_text=base_text" in src)
cp = synthesize.CarveProposer.__new__(synthesize.CarveProposer)
cp.target, cp.agent, cp.edit, cp.loop, cp.last_plan = T(), None, False, None, None
cp.domain_rec, cp.domain_reruns = None, 0
cp.domain_note, cp.domain_marked = None, None
realr, realv = WD.relax, WD.validate
try:
    WD.relax = lambda *a, **k: {"ok": False, "environment": True, "stop": "the PoC's values do not fail M natively "
                                "through this harness (it faulted off the checked object): the environment, not the "
                                "domain", "groups": [{"kind": "argument", "bytes": [["arg", 2, 0]]}], "steps": []}
    got = cp.domain_step(cv, None, 1, "", os.path.join(d, "agent"), None, None)
    check("the marked plan is returned, not None", got is not None and got["parts"] ==
          [{"kind": "arg", "index": 2, "byte": 0}], got and got.get("parts"))
    check("the diagnosis is kept for the agent", "faulted off the checked object" in (cp.domain_note or ""),
          cp.domain_note)
    check("the marked locations are kept", cp.domain_marked == [("arg", 2, 0)], cp.domain_marked)
    check("the plan declares the marked width", got["n"] == 1 and len(got["parts"]) == 1, got.get("n"))
    # A marked list wider than the run's N ends the run DOMAIN_WIDTH instead of drafting dead guards
    WD.relax = lambda *a, **k: {"ok": False, "environment": True, "stop": "the environment, not the domain",
                                "groups": [{"kind": "argument",
                                            "bytes": [["arg", 2, 0], ["arg", 2, 1], ["arg", 2, 2]]}], "steps": []}
    cp3 = synthesize.CarveProposer.__new__(synthesize.CarveProposer)
    cp3.target, cp3.agent, cp3.edit, cp3.loop, cp3.last_plan = T(), None, False, None, None
    cp3.domain_rec, cp3.domain_reruns = None, 0
    cp3.domain_note, cp3.domain_marked = None, None
    try:
        cp3.domain_step(cv, None, 1, "", os.path.join(d, "agent"), None, None)
        check("a marked plan wider than N ends the run DOMAIN_WIDTH", False, "no signal")
    except synthesize.RoundSignal as e:
        check("a marked plan wider than N ends the run DOMAIN_WIDTH",
              e.signal == "DOMAIN_WIDTH" and "N=3" in e.detail, e.detail)
    check("the marked width is recorded beside the target", DG.width_of(T()) == 3)
    check("the marked record is not a gated plan any run may freeze", DG.load_width(T(), 3) is None)
finally:
    WD.relax, WD.validate = realr, realv
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
