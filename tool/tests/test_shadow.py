#!/usr/bin/env python3
"""A candidate that defines a symbol the harness defines would replace the environment
it is run in: with the harness's definition weak (cb.h), the link resolves to the
candidate's for the vulnerable variant too. build_diff refuses it in either runtime.
"""
import os, shutil, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "cb")          # the target with a harness callback
os.environ.setdefault("VP_HARNESS", "reference")   # never spend agent rounds in a test
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import targetspec, engine, contract as contract_mod                               # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

target = targetspec.TARGETS["cb"]
tmp = tempfile.mkdtemp(prefix="vp_shadow_")
try:
    patched = open(target.path("patched.c")).read()
    cand = os.path.join(target.directory, "adv_shadow_tmp.c")     # beside its headers, like any candidate
    with open(cand, "w") as fh:
        fh.write(patched.replace('#include "cb.h"', '#include <stddef.h>\nint vp_cb(unsigned char *p, size_t len);')
                 + "\nint vp_cb(unsigned char *p, size_t len) { (void)p; (void)len; return 0; }\n")
    print("[a candidate that defines the harness's callback]")
    try:
        engine.build_diff(target, contract_mod.reference_harness(target), cand, 2, os.path.join(tmp, "diff"))
        check("build_diff refuses it", False, "it built")
    except engine.BuildError as e:
        check("build_diff refuses it, naming the harness", "harness defines" in str(e), str(e)[:200])
finally:
    try:
        os.remove(cand)
    except OSError:
        pass
    shutil.rmtree(tmp, ignore_errors=True)

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
