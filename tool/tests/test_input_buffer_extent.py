#!/usr/bin/env python3
"""test_input_buffer_extent.py -- the extent of the program's input buffer follows its length argument.

F is the fuzz entry and its target object is the whole input buffer. Bounding the symbolic size at the PoC's
8 bytes over an 8-byte object would admit only the PoC's class of input. Checked:
  1. allocmodel.input_extent: the shape (the fuzz entry, a heap block argument 0 starts and argument 1 sizes, the
     report's size the same), and each way a carve misses it;
  2. the backing: the widening's scan window past the PoC's bytes;
  3. Carve: the target region and the report's size are the backing, the document on disk untouched, a second
     load the same, a document that carries the mark grown again;
  4. the draft: the length bounded by the backing (the pair rule), the extent declared at the call, the guard on
     VP_S; none of it for a carve that misses the shape;
  5. VP_S: targetspec reads the record from carve.json, carve_plan.json's own record first, and the plan record
     carries it;
  6. the relaxation: a marked location past the PoC's bytes is held in no run.
Ends with ALL TESTS PASSED."""
import copy, json, os, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"),
                os.path.join(SRC, "differential_analysis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import allocmodel                                                                 # noqa: E402
import targetspec                                                                 # noqa: E402
import materialize                                                                # noqa: E402
import synthesize                                                                 # noqa: E402
import widen                                                                      # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:600]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


BASE = 105690555220144


def doc(**kw):
    d = {"function": "LLVMFuzzerTestOneInput", "target_region": 0, "calls": [],
         "regions": [{"id": 0, "role": "target", "base_addr": str(BASE), "size": 8, "alloc_size": 8,
                      "alloc_kind": "heap", "ownership": True, "truncated": False, "read_only": False,
                      "bytes_inline": "2020202020202020", "pointers": [], "unresolved_pointers": [],
                      "functions": []}],
         "crash": {"kind": "heap-buffer-overflow", "file": "f.c", "line": 302, "access_bytes": 4, "write": False,
                   "side": "right", "object_size": 8, "past_bytes": 4, "object_kind": "heap"},
         "args": [{"index": 0, "name": "data", "kind": "ptr", "to_region": 0, "to_off": 0},
                  {"index": 1, "name": "size", "kind": "int", "value": 8}],
         "faulting": {"fault_addr": str(BASE + 12), "in_region": None, "in_region_off": None}}
    d.update(kw)
    return d


def edit(path, value):
    d = doc()
    x = d
    for k in path[:-1]:
        x = x[k]
    x[path[-1]] = value
    return d


print("[1. the shape]")
ie = allocmodel.input_extent(doc())
check("the fuzz entry on its whole input buffer", ie == {"ptr": 0, "arg": 1, "name": "size", "poc": 8, "cap": 24}, ie)
MISS = {"another function": edit(["function"], "parse"),
        "a pointer into the buffer": edit(["args", 0, "to_off"], 2),
        "a length that is not the block's size": edit(["args", 1, "value"], 6),
        "a stack block": edit(["regions", 0, "alloc_kind"], "stack"),
        "a block larger than its carved bytes": edit(["regions", 0, "alloc_size"], 16),
        "a truncated block": edit(["regions", 0, "truncated"], True),
        "read-only data": edit(["regions", 0, "read_only"], True),
        "a report of another kind": edit(["crash", "kind"], "heap-use-after-free"),
        "a report that sizes another object": edit(["crash", "object_size"], 4),
        "a split carve": doc(split={"region": 0, "off": 0, "size": 8}),
        "an allocator's extent": doc(object_extent={"region": 0, "off": 0, "size": 8}),
        "no length argument": doc(args=[{"index": 0, "name": "data", "kind": "ptr", "to_region": 0, "to_off": 0}])}
for name, d in MISS.items():
    check("not " + name, allocmodel.input_extent(d) is None, allocmodel.input_extent(d))
rec = allocmodel.input_extent_record(ie)
check("the record: the backing as the object size, the extent symbolic, its site the length argument",
      rec.get("object_size") == 24 and rec.get("sym_extent") is True and rec.get("input_extent") == ie
      and "argument 1 (size)" in rec.get("sym_site", ""), rec)
check("no record for no shape", allocmodel.input_extent_record(None) == {})

print("[2. the backing]")
check("the bytes past the PoC's are the widening's scan window",
      allocmodel.VP_INPUT_SLACK == widen.SCAN_BYTES, (allocmodel.VP_INPUT_SLACK, widen.SCAN_BYTES))

print("[3. the carve]")
root = tempfile.mkdtemp(prefix="vp_input_buffer_extent_")
src = doc()
kept = copy.deepcopy(src)
c = materialize.Carve(src, root)
r = c.regions[0]
check("the target region is the backing", (r["size"], r["alloc_size"]) == (24, 24), r)
check("the report's object size is the backing", c.d["crash"]["object_size"] == 24 and materialize.object_size(c) == 24)
check("the PoC's bytes, then zeros", c.region_bytes(0) == b" " * 8 + bytes(16), c.region_bytes(0).hex())
check("the mark", materialize.input_extent(c) == ie, materialize.input_extent(c))
check("the document it was built from is untouched", src == kept)
check("a second build changes nothing", materialize.Carve(c.d, root).d is c.d)
small = dict(c.d, regions=[dict(kept["regions"][0])])
g = materialize.Carve(small, root)
check("a marked document whose region came back at the PoC's size is grown again",
      g.regions[0]["size"] == 24 and g.d["crash"]["object_size"] == 24)
plain = materialize.Carve(edit(["function"], "parse"), root)
check("a carve that misses the shape is left as captured",
      plain.regions[0]["size"] == 8 and "input_extent" not in plain.d and materialize.input_extent(plain) is None)
check("the record from the carve", materialize.input_extent_record(c) == rec
      and materialize.input_extent_record(plain) == {})

print("[4. the draft]")
SIG = {"ret": "int", "params": [["unsigned char *", "a_data"], ["unsigned long", "a_size"]], "tags": []}
PLAN = {"layout": "OWN", "n": 8, "decide_region": 0, "decide_off": 0, "decide_len": 0, "reason": "x"}
h = materialize.emit_harness(c, dict(PLAN), "", SIG)
call = h[h.index("int vp_harness_call(void)"):]
check("the length is bounded by the backing", "vp_pair_bound(vp_a0, (unsigned long long)(uintptr_t)vp_a1);" in call, call)
check("the extent is the length, declared at the call after its bound",
      0 < call.find("vp_pair_bound(vp_a0") < call.find("vp_sink_extent((size_t)(uintptr_t)vp_a1);")
      < call.find("LLVMFuzzerTestOneInput("), call)
check("a build whose object is smaller than the backing is refused",
      "#if defined(VP_S) && VP_S < 24\n#error" in h)
check("the object holds the backing's bytes", "memcpy(vp_obj, vp_obj_bytes, 24);" in h)
check("the length keeps the PoC's value in the setup", "vp_a1 = (void *)(uintptr_t)(8ULL);" in h)
hp = materialize.emit_harness(plain, dict(PLAN), "", dict(SIG))
check("no extent line and no guard for a carve that misses the shape",
      "vp_sink_extent(" not in hp and "the input buffer is backed" not in hp)
check("locked_pairs holds the input pair where the plan names none",
      materialize.locked_pairs(c, {}, [], 2) == [(0, 1)], materialize.locked_pairs(c, {}, [], 2))

print("[5. VP_S]")


class T:
    def __init__(self, d):
        self.directory = d


tdir = tempfile.mkdtemp(prefix="vp_input_buffer_extent_t_")
with open(os.path.join(tdir, "carve.json"), "w") as fh:
    json.dump(doc(), fh)
check("targetspec reads the record from carve.json", targetspec.carve_extent(T(tdir)) == rec,
      targetspec.carve_extent(T(tdir)))
with open(os.path.join(tdir, "carve_plan.json"), "w") as fh:
    json.dump({"rz": 8, "split": False, "frontier": True}, fh)
check("and where carve_plan.json records no extent", targetspec.carve_extent(T(tdir)) == rec)
cp = synthesize.carve_plan_record(dict({"rz": 8}, extent=rec), True)
check("the plan record carries the backing and the mark",
      cp.get("object_size") == 24 and (cp.get("object_extent") or {}).get("sym_extent") is True
      and (cp.get("object_extent") or {}).get("input_extent") == ie and cp.get("frontier") is True, cp)
with open(os.path.join(tdir, "carve_plan.json"), "w") as fh:
    json.dump(cp, fh)
check("read back from carve_plan.json it is the same record", targetspec.carve_extent(T(tdir)) == rec,
      targetspec.carve_extent(T(tdir)))
with open(os.path.join(tdir, "carve_plan.json"), "w") as fh:
    json.dump({"rz": 8, "object_size": 40, "object_extent": {"alloc_site": "x"}}, fh)
check("a recorded extent of another kind comes first",
      targetspec.carve_extent(T(tdir)) == {"alloc_site": "x", "object_size": 40})
odir = tempfile.mkdtemp(prefix="vp_input_buffer_extent_o_")
with open(os.path.join(odir, "carve.json"), "w") as fh:
    json.dump(edit(["function"], "parse"), fh)
check("no record for a carve that misses the shape, or for no carve",
      targetspec.carve_extent(T(odir)) == {} and targetspec.carve_extent(T(tempfile.mkdtemp())) == {})

print("[6. the relaxation]")
LOCS = [("arg", 1, 0), ("arg", 1, 1), (0, 3), (0, 8), (0, 12), (0, 23)]
check("the marked locations past the PoC's bytes", widen.unheld_tail(c, LOCS) == {3, 4, 5}, widen.unheld_tail(c, LOCS))
check("none for a carve that misses the shape", widen.unheld_tail(plain, LOCS) == set())
BASE_C = "void vp_harness_setup(void)\n{\n    unsigned char *vp_in = (unsigned char *)vp_input();\n}\n"
POC = bytes([8, 0, 0x20, 0, 0, 0])
wdir = tempfile.mkdtemp(prefix="vp_input_buffer_extent_w_")
sp = widen.write_state(wdir, LOCS, POC, BASE_C, "", unheld={3, 4, 5})
st = widen.read_state(os.path.join(wdir, "relax_state.json"))
check("the state names them", st.get("unheld") == [3, 4, 5], st.get("unheld"))
txt = widen.state_text(st, [], [])
check("a run that frees nothing holds the PoC's bytes and none of them",
      all("vp_in[%d] ==" % k in txt for k in (0, 1, 2)) and not any("vp_in[%d] ==" % k in txt for k in (3, 4, 5)), txt)
txt = widen.state_text(st, [0, 1], [])
check("a run that frees the length holds the one PoC byte left",
      "vp_in[2] ==" in txt and not any("vp_in[%d] ==" % k in txt for k in (0, 1, 3, 4, 5)), txt)
wdir2 = tempfile.mkdtemp(prefix="vp_input_buffer_extent_w_")
widen.write_state(wdir2, LOCS, POC, BASE_C, "")
st2 = widen.read_state(os.path.join(wdir2, "relax_state.json"))
check("a state with none holds every location", all("vp_in[%d] ==" % k in widen.state_text(st2, [], []) for k in range(6)))
old = {k: v for k, v in st2.items() if k != "unheld"}
check("a state written before this rule reads as before",
      all("vp_in[%d] ==" % k in widen.state_text(old, [], []) for k in range(6)))

if fails:
    print("FAILED: " + "; ".join(fails))
    sys.exit(1)
print("ALL TESTS PASSED")
