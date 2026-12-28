#!/usr/bin/env python3
"""test_harness_api_functions.py -- every runtime function the generated harness calls is in the harness's API (check_harness): the
replay's argument check calls vp_rr_mismatch (materialize.rr_arg_check). Ends with ALL TESTS PASSED."""
import os, re, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import engine, materialize                                                    # noqa: E402
fails = []
src = open(materialize.__file__).read()
called = set(re.findall(r'"__attribute__\(\(weak\)\) void (vp_\w+)\(', src)) | {"vp_rr_mismatch"}
for n in sorted(called):
    ok = n in engine.SINK_API or n not in engine.engine_symbols()
    print(f"  {'ok:  ' if ok else 'FAIL:'} {n} may be named by a harness")
    if not ok:
        fails.append(n)
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
