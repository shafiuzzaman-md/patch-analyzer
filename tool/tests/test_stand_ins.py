"""A contract records the callees that decide the faulting access but that the module does
not define, since the analysis runs them as stand-ins and a verdict can rest on them."""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, ".."), os.path.join(HERE, "..", "common"),
                os.path.join(HERE, "..", "contract_synthesis")]
import contract

fails = 0
def check(what, ok):
    global fails
    print(("  ok:   " if ok else "  FAIL: ") + what)
    fails += not ok

class T: pass
t = T(); t.function = "f"; t.stubs = ("bfd_alloc", "bfd_set_error")
t.environment = {"slice": {"calls": ["bfd_alloc", "shim_memcpy", "helper_in_file"]},
                 "checker": {"status": "READY", "base": {"kind": "param", "index": 0}, "size": 8},
                 "domain": {"status": "UNKNOWN"}}
check("a stood-in callee on the slice is named", contract.stand_ins_on_slice(t) == ["bfd_alloc"])
check("the specification carries it", contract.specification(t)["stand_ins_on_slice"] == ["bfd_alloc"])
t.environment["checker"] = {"status": "UNKNOWN", "reason": "x"}
check("also when the checker was not derived", contract.specification(t)["stand_ins_on_slice"] == ["bfd_alloc"])
t.environment = {}
check("no slice names nothing", contract.stand_ins_on_slice(t) == [])

print("\n%s (%d failures)" % ("FAILURES" if fails else "ALL TESTS PASSED", fails))
sys.exit(1 if fails else 0)
