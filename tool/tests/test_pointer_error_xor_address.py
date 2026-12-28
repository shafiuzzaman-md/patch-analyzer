"""test_pointer_error_xor_address.py -- a KLEE pointer error's address is read through an exclusive-or with a constant below 8.

The case is leptonica's GET_DATA_BYTE, which reads *(l_uint8 *)((l_uintptr_t)(line + n) ^ 3), and KLEE
prints the address of its out-of-bound pointer as (Xor w64 3 (Add w64 <base + 8> <offset>)).
"""
import os
import sys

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


import engine                                                            # noqa: E402

SINK = (22477571284992, 22477571301392)
# a pointer error as KLEE prints it
XOR = """Error: memory error: out of bound pointer
File: src-vul/leptonica/src/pix3.c
Line: 3378
Info: 
	address: (Xor w64 3
          (Add w64 22477571285000
                   (Add w64 (Mul w64 4
                                     (SExt w64 (Mul w32 (Concat w32 0 (Read w8 9 vp_input))
                                                        (Concat w32 0 (Read w8 10 vp_input)))))
                            (SExt w64 (Concat w32 0 (Read w8 8 vp_input))))))
	example: 22477571301499
	range: [22477571301392, 22477571399999]
"""
ADD = "Info: \n\taddress: (Add w64 22477571285000\n          (SExt w64 (Read w8 8 vp_input)))\n\texample: 1\n"
CONST = "Info: \n\taddress: 22477571285000\n\texample: 1\n"

print("\n[1.] the case: the address under an Xor with 3")
check("based on the object", engine.based_on_sink(XOR, SINK) is True, engine.based_on_sink(XOR, SINK))
check("off the object where the constant is", engine.based_on_sink(XOR.replace("22477571285000", "4096"), SINK) is False)
check("on one line as well", engine.based_on_sink(
    "\taddress: (Xor w64 3 (Add w64 22477571285000 (SExt w64 (Read w8 8 vp_input))))\n", SINK) is True)

print("\n[2.] only an Xor that keeps the address within the word")
for c in ("8", "255", "22477571285000"):
    t = XOR.replace("(Xor w64 3", "(Xor w64 " + c)
    check("an Xor with %s is not read" % c, engine.based_on_sink(t, SINK) is None, engine.based_on_sink(t, SINK))
check("an Xor with a symbolic operand is not read",
      engine.based_on_sink(XOR.replace("(Xor w64 3", "(Xor w64 (Read w8 0 vp_input)"), SINK) is None)
check("another operator over the Add is not read",
      engine.based_on_sink(XOR.replace("(Xor w64 3", "(And w64 3"), SINK) is None)

print("\n[3.] the shapes read before are read as before")
check("an Add's constant", engine.based_on_sink(ADD, SINK) is True)
check("a constant address", engine.based_on_sink(CONST, SINK) is True)
check("a constant address off the object", engine.based_on_sink(CONST.replace("22477571285000", "12"), SINK) is False)
check("no address", engine.based_on_sink("Error: memory error\n", SINK) is None)
check("no object", engine.based_on_sink(ADD, None) is None)

print()
if fails:
    print("%d FAILURE(S): %s" % (len(fails), ", ".join(fails)))
    sys.exit(1)
print("ALL TESTS PASSED")
