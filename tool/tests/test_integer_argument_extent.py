"""test_integer_argument_extent.py -- an input integer argument that measures a pointer argument's object stays at most its extent.

Phase 1 bounds a by-value length where F passes it beside its pointer to one call or indexes the pointer by it
(arg_pairs, vp_pair_bound). Where F only compares offsets against the length (a header_len beside a 173-byte
header), the carve's evidence pairs them too: the length's captured value is the measured extent of the
object the pointer points into. The agent's plan carries the analysis's pairs. Ends with ALL TESTS PASSED."""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import materialize                                                                # noqa: E402
import domain_gate                                                                # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:400]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


class Carve:
    def __init__(self, args, regions, target_region=0, size=173):
        self.d = {"args": args}
        self.regions = regions
        self.target_region = target_region
        self._size = size

    def arg(self, i):
        return next((a for a in self.d["args"] if a.get("index") == i), None)

    def region_bytes(self, rid):
        return getattr(self, "raw", {}).get(rid, bytes(int(self.regions[rid]["size"])))


materialize.object_size = lambda carve: carve._size
ARGS = [{"index": 0, "kind": "ptr", "to_region": 1, "to_off": 0}, {"index": 2, "kind": "ptr", "to_region": 0, "to_off": 0},
        {"index": 3, "kind": "int", "value": 173}]
REGIONS = {0: {"size": 173}, 1: {"size": 64}}
LEN = [{"kind": "arg", "index": 3, "byte": b} for b in range(4)]

check("a length whose captured value is its pointer's object extent is paired with it",
      materialize.extent_pairs(Carve(ARGS, REGIONS), LEN) == [(2, 3)], materialize.extent_pairs(Carve(ARGS, REGIONS), LEN))
check("an argument the input does not stand for is not",
      materialize.extent_pairs(Carve(ARGS, REGIONS), [{"kind": "region", "region": 0, "off": 5}]) == [])
other = [dict(a, value=40) if a["index"] == 3 else a for a in ARGS]
check("a value no object's extent matches is not (no evidence)", materialize.extent_pairs(Carve(other, REGIONS), LEN) == [])
off = [dict(a, to_off=73) if a["index"] == 2 else a for a in ARGS]
check("the extent counts from where the pointer points",
      materialize.extent_pairs(Carve([dict(a, value=100) if a["index"] == 3 else a for a in off], REGIONS), LEN) == [(2, 3)])
check("a pointer into a region the carve does not hold is no evidence",
      materialize.extent_pairs(Carve([dict(a, to_region=7) if a["index"] == 2 else a for a in ARGS], REGIONS), LEN) == [])
check("the agent's plan carries the analysis's pairs and count bounds", "arg_pairs" in domain_gate.CARRIED and "count_bounds" in domain_gate.CARRIED)

c = Carve(ARGS, {0: {"size": 173, "pointers": [{"off": 16, "to_region": 1, "to_off": 0}]}, 1: {"size": 64}})
raw = bytearray(173)
raw[8:16] = (173).to_bytes(8, "little")
raw[24:28] = (64).to_bytes(4, "little")
raw[40:48] = (40).to_bytes(8, "little")
c.raw = {0: bytes(raw)}
F = lambda offs: [{"kind": "region", "region": 0, "off": o} for o in offs]
got = materialize.extent_fields(c, F(range(8, 16)))
check("a captured field whose value is the target object's size stays at most it",
      got == [{"region": 0, "off": 8, "width": 8, "max": 173, "rule": "length"}], got)
got = materialize.extent_fields(c, F(range(24, 28)))
check("so does one whose value is the extent of the object a pointer of its region points to",
      got == [{"region": 0, "off": 24, "width": 4, "max": 64, "rule": "length"}], got)
check("a field no object's extent matches is not bounded", materialize.extent_fields(c, F(range(40, 48))) == [])
check("nor one the analysis's count bounds already hold",
      materialize.extent_fields(c, F(range(8, 16)), [{"region": 0, "off": 8, "width": 8, "max": 173}]) == [])
got = materialize.extent_fields(c, F(range(8, 12)))
check("the low bytes the input stands for are bounded as the field they are part of",
      got == [{"region": 0, "off": 8, "width": 4, "max": 173, "rule": "length"}], got)

print("ALL TESTS PASSED" if not fails else f"FAILED: {fails}")
sys.exit(1 if fails else 0)
