"""test_val_guard_page_fault.py -- VAL confirms KLEE's out-of-bound pointer on the target object by the guard-page fault at it.

The case: memcpy(p, fingerprint, 20) with p = newdata + 20 * (key_id - 1). KLEE ends the far
offsets with an out-of-bound pointer based on the object; natively the declared check passes (the write is made
through shim_memcpy's parameter) and the guard-page run faults at the object at the reported line.
"""
import collections
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
for d in (SRC, os.path.join(SRC, "contract_synthesis"), os.path.join(SRC, "common")):
    if d not in sys.path:
        sys.path.insert(0, d)

fails = []


def check(name, ok, detail=""):
    print(("PASS  " if ok else "FAIL  ") + name + ("" if ok else "\n        " + str(detail)[:400]))
    if not ok:
        fails.append(name)


import loop as LP                                                        # noqa: E402
import engine                                                            # noqa: E402

R = collections.namedtuple("R", "declared faulted excluded assumes first_off at_obj frames in_obj off_obj")
LINE = 2786
FAR = R(0, 1, 0, 0, -1, 1, [1], 0, 1)        # declared passes, the guard page faults at the object

print("\n[1.] the case: KLEE's pointer error on the object, the native fault at it, both at the reported access")
g, ok = LP.native_outcome(FAR, LINE, LINE, klee_at=True, klee_ptr=True)
check("confirmed", ok, g)
check("the record keeps what the declared check said", g["M"] is False and g["faulted"] and g["at_object"], g)
check("and says what confirmed it", "KLEE's pointer error" in g.get("site_from", "") and g["at_reported_line"] is True, g)

print("\n[2.] each condition is needed")
g, ok = LP.native_outcome(FAR, LINE, LINE, klee_at=True)
check("no pointer error on the object: not confirmed", not ok, g)
g, ok = LP.native_outcome(FAR, LINE, LINE, klee_at=False, klee_ptr=True)
check("KLEE's error at another access: not confirmed", not ok, g)
g, ok = LP.native_outcome(FAR, LINE, LINE, klee_at=None, klee_ptr=True)
check("KLEE's error not placed: not confirmed", not ok, g)
g, ok = LP.native_outcome(FAR, 2790, LINE, klee_at=True, klee_ptr=True)
check("the native fault at another line: not confirmed", not ok, g)
g, ok = LP.native_outcome(FAR, LINE, None, klee_at=True, klee_ptr=True)
check("no reported line in F: not confirmed", not ok, g)
g, ok = LP.native_outcome(R(0, 1, 0, 0, -1, 0, [1], 0, 1), LINE, LINE, klee_at=True, klee_ptr=True)
check("the native fault off the object (44695m): not confirmed", not ok, g)
g, ok = LP.native_outcome(R(0, 0, 0, 0, -1, 0, [], 0, 1), None, LINE, klee_at=True, klee_ptr=True)
check("no native fault: not confirmed", not ok, g)
g, ok = LP.native_outcome(R(0, 1, 1, 1, -1, 1, [1], 0, 1), LINE, LINE, klee_at=True, klee_ptr=True)
check("an input a klee_assume excludes: not confirmed", not ok, g)

print("\n[3.] where the declared check fires, nothing changes")
a = LP.native_outcome(R(1, 1, 0, 0, 9, 1, [1], 1, 0), LINE, LINE)
b = LP.native_outcome(R(1, 1, 0, 0, 9, 1, [1], 1, 0), LINE, LINE, klee_at=True, klee_ptr=True)
check("M failing natively at the object reads as before", a == b and a[1] and a[0]["site_from"] == "native fault", (a, b))
a = LP.native_outcome(R(1, 0, 0, 0, 12, 0, [], 1, 0), None, LINE, klee_at=True)
b = LP.native_outcome(R(1, 0, 0, 0, 12, 0, [], 1, 0), None, LINE, klee_at=True, klee_ptr=True)
check("M failing natively with no fault reads as before", a == b and a[1] and a[0]["site_from"] == "native M", (a, b))

print("\n[4.] the feedback records whether a pointer error is based on the object")
import klee_feedback as KF                                               # noqa: E402

ERR = """Error: memory error: out of bound pointer
File: targets_ext/t/shim.h
Line: 102
assembly.ll line: 11087
State: 3
Stack: 
	#000011087 in shim_memcpy(symbolic, 21628751732736, 20) at targets_ext/t/shim.h:102
	#100009933 in F_vul(22242932056064, 1795573670, 22157032710144) at src-vul/p/card.c:2786
	#200008040 in F(22242932056064, 1795573670, 22157032710144) at work/synth_t/round3/spec/wrapper_spec.c:153
	#300007993 in vp_harness_call() at work/synth_t/agent/harness_agent.c:435
	#400011618 in main() at work/synth_t/round3/spec/wrapper_spec.c:193
Info: 
	address: (Add w64 %d
          (SExt w64 (Mul w32 20
                             (Add w32 4294967295
                                      (ZExt w32 (Read w8 64 vp_input))))))
	example: 22174212583252
"""
SINK = (22174212579328, 22174212579458)
check("the address of 42537670's error is based on the object", engine.based_on_sink(ERR % 22174212579392, SINK) is True)
check("an address based elsewhere is not", engine.based_on_sink(ERR % 21599223832576, SINK) is False)
check("an error with no address is undecided, which the new rule does not take",
      engine.based_on_sink("Error: memory error: out of bound pointer\n", SINK) is None)
src = open(os.path.join(SRC, "contract_synthesis", "klee_feedback.py")).read()
check("violations() records it only for a decided address",
      '"ptr_on_object": kind == "ptr" and engine.based_on_sink(text, sink) is True' in src)

print()
if fails:
    print("%d FAILURE(S): %s" % (len(fails), ", ".join(fails)))
    sys.exit(1)
print("ALL TESTS PASSED")
