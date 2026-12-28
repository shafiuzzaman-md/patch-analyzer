#!/usr/bin/env python3
"""test_relaxation_agent_inputs.py -- the relaxation agent sees the vulnerability report, the PoC run and the vulnerable code.

1. relax_facts carries the report (the sanitizer's own text and the inputs confirmed to crash), the PoC run and the
   vulnerable module, and says where the rest of the module is read; a source it cannot read is named, not raised on.
2. relax_prompt carries all three beside the marked variables, the steps and the proposal, and states what the
   concrete run of the PoC's values found.
3. patch-blind: the facts still go through strip_patches (which also strips a patches heading written with no
   trailing space), and no candidate or patch name reaches the prompt.
Ends with ALL TESTS PASSED.
"""
import os, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
sys.path.insert(0, os.path.dirname(HERE))
import widen as WD, synthesize as SY                                          # noqa: E402
fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:300]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

class T:
    function, ret, params = "f", "int", []
    report = {"frame": [0, "f", "v.c", 653], "kind": "heap-buffer-overflow", "access": "READ of size 4",
              "file": "v.c", "lines": [485, 867]}
    poc = {2: bytes([0x41, 0x05])}
    name, vulnerable, directory = "t", "vul.c", tempfile.mkdtemp(prefix="vp_test_relaxation_agent_inputs_")
    def path(self, n): return os.path.join(self.directory, n)

t = T()
os.makedirs(os.path.join(t.directory, "task"), exist_ok=True)
with open(os.path.join(t.directory, "task", "crash.txt"), "w") as fh:
    fh.write("==14==ERROR: AddressSanitizer: heap-buffer-overflow on address 0xdeadbeef\n"
             "READ of size 4 at 0xdeadbeef thread T0\n    #0 0x1 in f /src/p/v.c:653:50\n"
             "0xdeadbeef is located 2524 bytes to the right of 20048-byte region\n")
with open(t.path("vul.c"), "w") as fh:
    fh.write("/* the vulnerable module */\nint f(int a) {\n    return a;   /* line 653 stands in here */\n}\n")

print("[1. relax_facts]")
f = WD.relax_facts(t, 2)
check("the report's own text", "AddressSanitizer: heap-buffer-overflow" in f and "20048-byte region" in f, f[:200])
check("the inputs confirmed to crash", "INPUTS CONFIRMED TO CRASH" in f and "41 05" in f, f[:600])
check("the PoC run", "# The PoC run" in f and "4105" in f, f[:900])
check("the vulnerable code, in a c block", "# The vulnerable code" in f and "the vulnerable module" in f
      and "```c" in f, f[-400:])
check("it says where the rest of the module is read", "read_source" in f, f[:200])
real = SY.source_text
try:
    def boom(*a, **k):
        raise OSError("no module here")
    SY.source_text = boom
    f2 = WD.relax_facts(t, 2)
    check("a module it cannot read is named, not raised on", "could not be read" in f2 and "OSError" in f2, f2[-200:])
finally:
    SY.source_text = real

print("[2. relax_prompt]")
groups = [{"kind": "argument", "line": 9, "idx": [0, 1]}]
locs = [("arg", 2, 0), ("arg", 2, 1)]
rec = {"groups": [{"kind": "argument", "line": 9, "bytes": [list(l) for l in locs]}],
       "concrete": {"ok": True, "detail": ""},
       "steps": [{"label": "the PoC path alone", "outcome": WD.VIOLATING, "violating": 2, "paths": 5, "kept": True}]}
FACTS = ("# Facts: t\n## The patches (every candidate, the developer's included)\nnever shown\n"
         "## The objects\n- 0: 8 bytes\n")
p = WD.relax_prompt(t, FACTS, groups, locs, rec, {"free_group": 0}, [])
check("the report, the PoC run and the code are all in the prompt",
      "# The vulnerability report" in p and "# The PoC run" in p and "# The vulnerable code" in p, p[:300])
check("the marked variables, the steps and the proposal are still there",
      "The marked variables:" in p and "The steps so far:" in p and "The step the tool proposes next" in p)
check("the concrete run's finding is stated",
      "The concrete run of the PoC's values through this harness: M fails at the reported access" in p)
rec2 = dict(rec, concrete={"ok": False, "detail": "(it faulted off the checked object)"})
p2 = WD.relax_prompt(t, "", groups, locs, rec2, {"free_group": 0}, [])
check("a concrete run that did not fail M says so",
      "M does NOT fail (it faulted off the checked object)" in p2, p2[:1200])

print("[3. patch-blind]")
check("the patches section is stripped", "never shown" not in p and "## The patches" not in p)
import domain_gate as DG2                                                     # noqa: E402
check("a patches heading with no trailing space is stripped too",
      "never shown" not in DG2.strip_patches("# F\n## The patches\nnever shown\n## The objects\n- 0\n"))
check("the objects section survives the strip", "- 0: 8 bytes" in p)
check("no candidate or patch name reaches the prompt",
      not any(x in p for x in ("patched.c", "candidate", "stage4_passed", "patch.diff")), p[:200])
check("the prompt does not ask the agent to reproduce or trigger the bug",
      "Reproduce" not in p and "run_program" not in p)
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
