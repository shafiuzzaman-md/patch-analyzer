"""test_broken_pair_not_locked.py -- a pointer and length pair the PoC run's own values break is never locked into a draft.

arg_pairs pairs an integer parameter with the pointer parameter F indexes by it, and the draft locks vp_pair_bound
for the pair. Where the PoC run's own values break the bound (an index of 8519680 with the pointer at the end of its
130-byte object), the locked bound would exclude the PoC on every input, so the pair is not locked.
Ends with ALL TESTS PASSED."""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import materialize                                                                # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:400]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


class Carve:
    def __init__(self, args, regions, target_region=0, size=130):
        self.d = {"args": args}
        self.regions = regions
        self.target_region = target_region
        self._size = size

    def arg(self, i):
        return next((a for a in self.d["args"] if a.get("index") == i), None)

    def region_bytes(self, rid):
        return bytes(int(self.regions[rid]["size"]))


materialize.object_size = lambda carve: carve._size
ARGS = [{"index": 0, "kind": "ptr", "to_region": 0, "to_off": 130}, {"index": 1, "kind": "ptr", "to_region": 0, "to_off": 130},
        {"index": 2, "kind": "int", "value": 8519680}]
REGIONS = {0: {"size": 130}}
PLAN = {"arg_pairs": [[0, 2]]}


def with_(**ch):
    return [dict(a, **ch[f"a{a['index']}"]) if f"a{a['index']}" in ch else a for a in ARGS]


c = Carve(ARGS, REGIONS)
check("Index, 8519680 in the PoC run, beside str_table_base at its object's end is no length of it",
      not materialize.pair_holds(c, 0, 2))
check("so the plan's arg_pairs lock nothing", materialize.locked_pairs(c, PLAN, [], 3) == [], materialize.locked_pairs(c, PLAN, [], 3))
c = Carve(with_(a0={"to_off": 0}, a2={"value": 130}), REGIONS)
check("a length the PoC run keeps inside its pointer's object stays locked", materialize.locked_pairs(c, PLAN, [], 3) == [(0, 2)])
c = Carve(with_(a0={"to_off": 0}, a2={"value": 131}), REGIONS)
check("one byte past it does not", materialize.locked_pairs(c, PLAN, [], 3) == [])
c = Carve(with_(a0={"to_off": 100}, a2={"value": 30}), REGIONS)
check("what is left counts from where the pointer points", materialize.pair_holds(c, 0, 2))
c = Carve(with_(a0={"to_off": 100}, a2={"value": 31}), REGIONS)
check("and ends at the object's end", not materialize.pair_holds(c, 0, 2))
c = Carve(with_(a0={"to_off": 0}, a2={"value": -1}), REGIONS)
check("a negative captured value is the harness's 64-bit value, past any object", not materialize.pair_holds(c, 0, 2))
two = {0: {"size": 130}, 1: {"size": 64}}
c = Carve(with_(a0={"to_region": 1, "to_off": 16}, a2={"value": 48}), two)
check("another region's extent is its size", materialize.pair_holds(c, 0, 2))
c = Carve(with_(a0={"to_region": 1, "to_off": 16}, a2={"value": 49}), two)
check("and bounds the pair there too", not materialize.pair_holds(c, 0, 2))
cut = {0: {"size": 130}, 1: {"size": 8, "alloc_size": 52}}
c = Carve(with_(a0={"to_region": 1, "to_off": 0}, a2={"value": 13}), cut)
check("a region the capture cut short is its whole allocation, as the harness tracks it (inlen 13, "
      "input captured 8 of 52)", materialize.pair_holds(c, 0, 2))
c = Carve(with_(a0={"to_region": 1, "to_off": 0}, a2={"value": 53}), cut)
check("and past that allocation the pair is broken", not materialize.pair_holds(c, 0, 2))
lay = {0: {"size": 130, "base_addr": "4096"}, 1: {"size": 200, "base_addr": "8192"}, 2: {"size": 16, "base_addr": "8292"}}
c = Carve(with_(a0={"to_region": 2, "to_off": 4}, a2={"value": 96}), lay)
check("a region the PoC run holds inside another is measured in its holder", materialize.pair_holds(c, 0, 2))
c = Carve(with_(a0={"to_region": 2, "to_off": 4}, a2={"value": 97}), lay)
check("up to the holder's end", not materialize.pair_holds(c, 0, 2))
c = Carve(with_(a0={"to_region": 7}), REGIONS)
check("a pointer into a region the carve does not hold refutes nothing", materialize.pair_holds(c, 0, 2))
c = Carve(with_(a0={"to_off": 0}, a2={"value": 130}), REGIONS)
LEN = [{"kind": "arg", "index": 2, "byte": b} for b in range(4)]
check("the carve's extent pairs are still locked", materialize.locked_pairs(c, {}, LEN, 3) == [(0, 2)],
      materialize.locked_pairs(c, {}, LEN, 3))
check("a pair past F's parameters is not", materialize.locked_pairs(c, {"arg_pairs": [[0, 5]]}, [], 3) == [])
src = open(os.path.join(SRC, "contract_synthesis", "harness_check.py")).read()
check("C1 states the value the PoC input needs before the harness's",
      "must be 0x{ref['args'][i]:x} on the PoC input" in src and "the draft passes 0x{ref" not in src)

print("ALL TESTS PASSED" if not fails else f"FAILED: {fails}")
sys.exit(1 if fails else 0)
