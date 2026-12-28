#!/usr/bin/env python3
"""test_parameter_region_naming.py -- D1 tells an agent who names a parameter as a region how to name it; the prompt shows the form.
Ends with ALL TESTS PASSED."""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import domain_gate as DG, materialize                                        # noqa: E402
fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)
cv = materialize.Carve({"format": "carve/v1", "target": "t", "function": "f", "target_region": 0, "pointer_bytes": 8,
                        "crash": {"line": 1}, "args": [],
                        "regions": [{"id": 0, "size": 8, "role": "target", "base_addr": 4096, "bytes_inline": "00" * 8}]},
                       "/nonexistent")
f = DG.d1(cv, [("arg", 0), ("zz", 1)], 2)
check("region arg is told the arg form", any('{"arg": K, "byte": B}' in x for x in f if "region arg" in x), f)
check("another unknown region is not", not any('{"arg"' in x for x in f if "region zz" in x), f)
class T:
    function, report = "f", {"kind": "heap-buffer-overflow", "access": "READ of size 1", "frame": [0, "f", "v.c", 3]}
p = DG.prompt(T(), 2, "", None, [])
check("the prompt shows an example and says region is never arg", '{"arg": 1, "byte": 0, "why": "..."}' in p
      and '"region" is never "arg"' in p)
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
