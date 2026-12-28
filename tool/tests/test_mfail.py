#!/usr/bin/env python3
"""A path whose access failed M inside the redzone goes on, and may then die off the object
(a 2-byte read at +122 of a 120-byte frame fails M, the next read at +129 leaves the
allocation and KLEE kills the state). The runtime names that failure in the ktest ("vp_mfail",
variant + 1), so the killed path is the failing version's, not unattributed."""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402,F401
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
import engine, ktest                                                              # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

def error(*frames, address=1129):
    stack = "\n".join(f"\t#{i:09d} in {f}(...) at x.c:{i}" for i, f in enumerate(frames))
    return (f"Error: memory error: out of bound pointer\nFile: x.c\nLine: 1\n"
            f"Info:\n\taddress: {address}\nStack:\n{stack}\n")

sink = (1000, 1128)                     # the object and its redzone; +129 is past both
in_v = error("shim_memcpy", "cdp_decode_vul", "cdp_decode", "vp_harness_call", "main")
in_p = error("shim_memcpy", "cdp_decode_patched", "cdp_decode", "vp_harness_call", "main")

print("[a path killed off the object after M failed in the redzone]")
check("without the marker it stays unattributed",
      engine.attribute_error(in_v, [], "cdp_decode", "t", "ptr", sink)[1] == "unattributed")
p, where = engine.attribute_error(in_v, [("vp_mfail", b"\x01")], "cdp_decode", "t", "ptr", sink)
check("the vulnerable version's marker makes it the vulnerable version's violation",
      where == "vulnerable" and p is not None and p.viol_v, f"{where} {p}")
check("the candidate's marker does not explain a death in the vulnerable version's frame",
      engine.attribute_error(in_v, [("vp_mfail", b"\x02")], "cdp_decode", "t", "ptr", sink)[1]
      == "unattributed")
p, where = engine.attribute_error(in_p, [("vp_mfail", b"\x02")], "cdp_decode", "t", "ptr", sink)
check("the candidate's marker makes a death in its frame the candidate's",
      where == "candidate" and p is not None and p.viol_p, f"{where} {p}")
check("the marker is an engine object, never part of a witness or a count",
      "vp_mfail" in ktest.RECORD_OBJECTS)
check("m_failed reads the variants", ktest.m_failed([("vp_mfail", b"\x01"), ("x", b"\x05")]) == {0})

print("\n[the runtime writes the marker on a violation that lets the path go on]")
src = open(os.path.join(os.path.dirname(HERE), "runtime", "vp_probes.c")).read()
body = src[src.index("static void vp__violation"):]
body = body[:body.index("\n}\n")]
check("vp__violation makes vp_mfail for a violation that does not leave",
      '"vp_mfail"' in body and "!leaves" in body)

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
