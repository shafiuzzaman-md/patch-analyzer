#!/usr/bin/env python3
"""An M failure recorded on a path (vp_mfail) is the violation even where the path later dies in
an engine error, in the contract's derivation as in the differential run: one rule,
engine.died_after_mfail, read by attribute_error in both.

  The contract's spec run (one version, F under its own name) can have a path whose
  ktest holds vp_mfail=01 (an 8-byte read of a 1-byte field failed M) and which
  then dies in vp_restore's deferred free(32) ("invalid pointer: free"). Neither F_vul nor
  F_patched is on the stack there, and the path is still the contract's violation path.
  Host only. Ends with ALL TESTS PASSED.
"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common"))
import engine                                                              # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name)
    if not ok:
        fails.append(f"{name}: {detail}")


FN = "ssh_buffer_unpack_va"
SPEC = """Error: memory error: invalid pointer: free
Stack:
\t#000007593 in vp_restore()
\t#100004181 in ssh_buffer_unpack_va(22153711628288, 21947553198080, 3, 22067812282368) at wrapper_spec.c:158
\t#200004119 in vp_harness_call() at harness_agent.c:283
\t#300010085 in main() at wrapper_spec.c:192
Info:
\taddress: 32
"""
MF = [("vp_input", b"\0" * 18), ("vp_mfail", b"\x01")]
NOMF = [("vp_input", b"\0" * 18)]
SINK = (1000, 1100)

p, where = engine.attribute_error(SPEC, MF, FN, "test000001", "ptr", SINK)
check("spec run: a death after the recorded M failure is the violation (viol_v)",
      p is not None and p.viol_v and where == "vulnerable", (p, where))
p, where = engine.attribute_error(SPEC, NOMF, FN, "test000001", "ptr", SINK)
check("spec run, no M failure recorded: still unattributed", p is None and where == "unattributed", (p, where))
p, where = engine.attribute_error(SPEC.replace("invalid pointer: free", "abort failure"), MF, FN,
                                  "test000001", "abort", SINK)
check("another kind of death after the M failure counts too", p is not None and p.viol_v, (p, where))

# the differential run: the case is unchanged
DIFF_V = """Error: memory error: out of bound pointer
Stack:
\t#000000010 in f_vul(1) at vul.c:5
\t#100000020 in f() at wrapper.c:9
Info:
\taddress: 5000
"""
p, where = engine.attribute_error(DIFF_V, [("vp_mfail", b"\x01")], "f", "t2", "ptr", SINK)
check("differential: the vulnerable version's death after its own M failure is its violation",
      p is not None and p.viol_v and not p.viol_p, (p, where))
p, where = engine.attribute_error(DIFF_V, [], "f", "t2", "ptr", SINK)
check("differential: another object's error with no M failure stays unattributed", p is None, (p, where))
DIFF_P = DIFF_V.replace("f_vul", "f_patched")
p, where = engine.attribute_error(DIFF_P, [("vp_mfail", b"\x02")], "f", "t3", "ptr", SINK)
check("differential: the candidate's death after its own M failure is the candidate's",
      p is not None and p.viol_p and not p.viol_v and where == "candidate", (p, where))
p, where = engine.attribute_error(DIFF_P, [("vp_mfail", b"\x01")], "f", "t4", "ptr", SINK)
check("differential: the candidate dies, only the vulnerable version's M failed: not the candidate's",
      p is None, (p, where))
check("the shared rule: died_after_mfail", hasattr(engine, "died_after_mfail")
      and engine.died_after_mfail(MF, False, False) == 0
      and engine.died_after_mfail([("vp_mfail", b"\x02")], False, False) is None)

print("\nALL TESTS PASSED" if not fails else "\nFAILURES:\n" + "\n".join(fails))
sys.exit(1 if fails else 0)
