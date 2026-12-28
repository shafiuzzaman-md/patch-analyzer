#!/usr/bin/env python3
"""VAL's detail for an input M's native check does not confirm (KLEE's out of bound pointer in
shim_strncmp at the target object plus input bytes 8-10; natively the read jumps past the guard page, M holds and the
run faults off the object): the detail names KLEE's error, the native fault and the unbounded input bytes, not
only "M holds on it natively". Host only. Ends with ALL TESTS PASSED."""
import os, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import loop as LP                                                              # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:600]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


d = tempfile.mkdtemp(prefix="vp_test_val_klee_", dir=os.environ.get("TMPDIR"))
open(os.path.join(d, "test000001.ptr.err"), "w").write(
    "Error: memory error: out of bound pointer\nFile: targets_ext/arvo44695m/shim.h\nLine: 161\nassembly.ll line: 6387\n"
    "State: 1\nStack: \n\t#000006387 in shim_strncmp(23230465716224, symbolic, symbolic) at targets_ext/arvo44695m/shim.h:161\n"
    "\t#100004477 in parse_primitive_vul(1, 2, 3) at src-vul/libplist/src/jplist.c:456\nInfo: \n\taddress: (Add w64 22437662568456\n"
    "          (SExt w64 (Concat w32 0\n                                (ReadLSB w24 8 vp_input))))\n\texample: 22437670468616\n")
k = LP.klee_error(d, "test000001")
check("KLEE's error, its site and function are read", k and k["error"] == "out of bound pointer" and k["at"] == "shim.h:161"
      and k["function"] == "shim_strncmp", k)
check("the address reads input bytes 8 to 10", k and k["address_reads"] == [("vp_input", 8, 10)], k)
check("a test without an .err has no record", LP.klee_error(d, "test000002") is None)
v = {"replayed": 3, "confirmed": 2, "want": {"function": "parse_primitive", "file": "jplist.c", "line": 470},
     "inputs": [{"ktest": "test000001", "ok": False, "klee": k,
                 "got": {"M": False, "faulted": True, "at_object": False, "line": 456, "excluded": False}},
                {"ktest": "test000005", "ok": True, "got": {"M": True}}]}
t = LP.val_text(v)
check("the detail names the native fault off the object", "faults at line 456 off the target object" in t, t)
check("and KLEE's error with its site", 'KLEE ended it with "out of bound pointer" at shim.h:161 in shim_strncmp' in t, t)
check("and the input bytes, with no instruction to write an assume", "input byte(s) 8-10" in t and "klee_assume" not in t, t)
v["inputs"][0] = {"ktest": "test000001", "ok": False, "got": {"M": False, "faulted": False, "excluded": False}}
check("with neither record, the detail is as before",
      LP.val_text(v) == "test000001: M holds on it natively (the report: parse_primitive jplist.c:470)", LP.val_text(v))
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
