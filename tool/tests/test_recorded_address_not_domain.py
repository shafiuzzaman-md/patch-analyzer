#!/usr/bin/env python3
"""test_recorded_address_not_domain.py -- a recorded return that is an address is not a domain location, and the agent's own
check reports the loop's diagnosis.

The PoC value of a recorded pointer return is the recording run's raw address, so a harness fed it as an
input faults on the first dereference, before the reported access. D1 refuses such a return on the ground
it refuses a region word. The agent's check_harness derives with the loop's PoC, so it prints the
diagnosis the loop gives. Ends with ALL TESTS PASSED."""
import os, sys, types
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
import domain_gate as DG                                                          # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:400]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


class Carve:
    """The parts of a carve D1 reads."""
    def __init__(self, records):
        self.d = {"calls": {"records": records}, "args": []}
        self.regions, self.blocks, self.outs = {}, {}, {}

    def region_bytes(self, r):
        return b""


# Shim_strchr returns a pointer the capture resolved into a 128-byte block,
# g_strv_length returns 7
PTR = {"ret": "166c0100c0600000", "block": {"size": 128, "off": 22}}
BARE_PTR = {"ret": "00b8010020600000"}            # an address, with no block resolved
INT = {"ret": "0700000000000000"}

c = Carve({"shim_strchr": [PTR], "g_strv_length": [INT], "g_match_info_fetch": [BARE_PTR]})

f = DG.d1(c, [("ret", "shim_strchr", 0)])
check("a return the capture resolved into a block is refused", f and "address" in f[0].lower(), f)
check("and the refusal names the block a plan may use instead", f and "128" in f[0], f)

f2 = DG.d1(c, [("ret", "g_match_info_fetch", 0)])
check("a bare user-space address is refused too", f2 and "address" in f2[0].lower(), f2)

check("an integer return is still admitted", DG.d1(c, [("ret", "g_strv_length", 2)]) == [],
      DG.d1(c, [("ret", "g_strv_length", 2)]))
check("a byte past the return is still refused", DG.d1(c, [("ret", "g_strv_length", 9)]) != [])
check("a callee with no record is still refused", DG.d1(c, [("ret", "nowhere", 0)]) != [])

check("the address test is callable on its own", DG._ret_is_address(c, PTR) and not DG._ret_is_address(c, INT))

# the agent's check: the loop's PoC reaches the derivation, and the fallback reads the target's own map
src = open(os.path.join(SRC, "agent", "phase1_tools.py")).read()
i = src.find("_lp = bytes.fromhex(os.environ.get(\"VP_L_POC\")")
blk = src[i:i + 500] if i >= 0 else ""
check("the round's derivation is given the loop's PoC",
      i >= 0 and "_t.poc[self._n()] = _lp" in blk and "C.derive(_t, hp" in blk, blk[:300])
check("and the fallback no longer reads a dict's keys as bytes",
      'bytes(list(getattr(tgt, "poc", None) or []))' not in src)

print()
if fails:
    print(f"{len(fails)} FAILURE(S): {', '.join(fails)}")
    sys.exit(1)
print("ALL TESTS PASSED")
