#!/usr/bin/env python3
"""After a round in which every input crashed (DOMAIN_ALL_CRASHING), CarveProposer.probed
replaces a next plan whose deciding bytes never change the outcome natively with the carved
bytes whose values do (offset and content_len reach F's locals through a
byte-swapping same-file callee, so the leaves name nothing and the window bytes decide
nothing). The scores come from synthesize.probe_bytes (a native replay per byte and value);
here they are given, and the selection is checked. Ends with ALL TESTS PASSED.
"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import synthesize, materialize  # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name)
    if not ok:
        fails.append(f"{name}: {detail}")


cv = materialize.Carve({"format": "carve/v1", "target": "t", "function": "f", "target_region": 0,
                        "pointer_bytes": 8, "crash": {"line": 1},
                        "args": [{"index": 0, "kind": "ptr", "to_region": 0, "to_off": 0}],
                        "regions": [{"id": 0, "size": 8, "role": "target",
                                     "bytes_inline": "00de000000430000"}]}, "/nonexistent")
cp = synthesize.CarveProposer.__new__(synthesize.CarveProposer)
cp.avoid, cp.last_plan = {(0, 0)}, {"n": 1, "decide_region": 0, "decide_off": 0, "decide_len": 8}
# byte 5 (a length's low byte) fails M on some values and not on others; byte 1 (a marker)
# on one value only; byte 2 never
cp.probe_scores = {(0, 1): 1, (0, 2): 0, (0, 5): 6}
window = {"n": 1, "decide_region": 0, "decide_off": 7, "decide_len": 1}
p = cp.probed(cv, window, 1, "", "/nonexistent")
check("a window whose byte never changes the outcome gives way to the best-scoring byte",
      p is not None and p["parts"] == [{"kind": "region", "region": 0, "off": 5}] and p["poc"] == [0x43], p)
p2 = cp.probed(cv, window, 2, "", "/nonexistent")
check("N bytes: the N best, best first", [x["off"] for x in p2["parts"]] == [5, 1], p2)
check("a plan one of whose bytes decides is kept",
      cp.probed(cv, {"n": 1, "decide_region": 0, "decide_off": 5, "decide_len": 1}, 1, "", "/x") is None)
check("a plan over arguments or callee returns is not judged by the probe",
      cp.probed(cv, {"n": 1, "parts": [{"kind": "arg", "index": 1, "byte": 0}]}, 1, "", "/x") is None)
check("no plan at all (the leaves were unresolved): the probe's bytes",
      (cp.probed(cv, None, 1, "", "/x") or {}).get("parts") == [{"kind": "region", "region": 0, "off": 5}])
cp.avoid |= {(0, 5), (0, 1)}
check("bytes an earlier round found all-crashing are not taken again",
      cp.probed(cv, window, 1, "", "/x") is None)
cp.probe_scores = {}
check("no score (the probe did not run, or the PoC does not fail M natively): the plan stays",
      cp.probed(cv, window, 1, "", "/x") is None)
src = open(os.path.join(L.CONTRACT_SYNTHESIS, "synthesize.py")).read()
check("propose probes only after an all-crashing round",
      'if signal == "DOMAIN_ALL_CRASHING" and not plan.get("probed"):\n                plan = self.probed(' in src)

print("FAILURES" if fails else "ALL TESTS PASSED")
for f in fails:
    print(" -", f)
sys.exit(1 if fails else 0)
