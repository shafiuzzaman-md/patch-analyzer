#!/usr/bin/env python3
"""A harness that enters the function under test twice cannot be measured: the
second entry would compare a pre-state the first has already disturbed. The composed
callee ends the state at the second entry, the engine reads that back as unsound,
and the contract is refused under HARNESS_UNSOUND, never admitted.
"""
import os, re, shutil, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")     # the target these checks are written against
os.environ.setdefault("VP_HARNESS", "reference")   # never spend agent rounds in a test
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import targetspec, contract as contract_mod, synthesize                          # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

target = targetspec.TARGETS["strntol"]
N = 2
tmp = tempfile.mkdtemp(prefix="vp_reenter_")
try:
    src = open(contract_mod.reference_harness(target)).read()
    m = re.search(r"return git__strntol64\(([^;]*)\);", src)
    assert m, "the reference harness calls the function once, on its return"
    twice = src[:m.start()] + f"(void)git__strntol64({m.group(1)});\n    " + src[m.start():]
    h = os.path.join(tmp, "harness_twice.c")
    with open(h, "w") as fh:
        fh.write(twice)
    print("[the reference harness, calling the function under test twice]")
    c, facts, paths, notes = contract_mod.derive(target, h, N, os.path.join(tmp, "work"), max_time=120)
    check("the second entry ended at least one state", notes.get("reentered", 0) >= 1, str(notes))
    check("the run is unsound", notes["unsound"] is True)
    check("the contract is refused", not c["admitted"])
    sig, _ = synthesize.diagnose_contract(c)
    check("the refusal is HARNESS_UNSOUND", sig == "HARNESS_UNSOUND", sig)
    check("no path of a second entry was read as a path of either version",
          notes["unattributed"] == 0, str(notes))
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
