#!/usr/bin/env python3
"""A harness that returns without calling the function under test on some inputs
leaves those inputs unmeasured. The contract records the paths on which the call
was never made and is refused under CALL_NOT_MADE, so no verdict is EXHAUSTIVE over
inputs the function never saw.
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
tmp = tempfile.mkdtemp(prefix="vp_guard_")
try:
    src = open(contract_mod.reference_harness(target)).read()
    m = re.search(r"return git__strntol64\(([^;]*)\);", src)
    assert m, "the reference harness calls the function once, on its return"
    guarded = src[:m.start()] + "if (h_buf[0] == '#') return 0;\n    " + src[m.start():]
    h = os.path.join(tmp, "harness_guard.c")
    with open(h, "w") as fh:
        fh.write(guarded)
    print("[the reference harness, skipping the call on inputs that start with '#']")
    c, facts, paths, notes = contract_mod.derive(target, h, N, os.path.join(tmp, "work"), max_time=120)
    check("paths on which the call was never made were counted", notes["not_called"] >= 1, str(notes))
    check("the contract records them", c["domain"].get("not_called", 0) >= 1, str(c["domain"]))
    check("the contract is refused", not c["admitted"])
    sig, why = synthesize.diagnose_contract(c)
    check("the refusal is CALL_NOT_MADE", sig == "CALL_NOT_MADE", f"{sig}: {why}")
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
