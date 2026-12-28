#!/usr/bin/env python3
"""A block only the candidate's run carved may hold code words (allocator_block_array: Ghostscript's chunk allocator procs table
reached through the candidate's own criteria). The view lays a word down by name only where the capture recorded it
as exactly a function's entry in the candidate's build (capture.name_functions: nm's symbol start); any other word in
the text (inside a function, or a data word that looks like an address) keeps its raw bytes; an exact
entry the module does not define is refused (vp_program_function could not give it). Host only. Ends with ALL TESTS
PASSED."""
import json, os, subprocess, sys, tempfile, types
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"),
                os.path.join(SRC, "differential_analysis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import materialize, capture, own_harness as O                                  # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:700]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


def region(rid, role, raw, name, pointers=(), unresolved=(), functions=()):
    return {"id": rid, "role": role, "base_addr": str(0x10000000 * (rid + 1)), "size": len(raw), "alloc_size": len(raw),
            "alloc_kind": "heap", "ownership": True, "shadow_span": len(raw), "truncated": False, "global_name": name,
            "bytes_inline": raw.hex(), "bytes_file": None,
            "pointers": [{"off": o, "to_region": r, "to_off": t} for o, r, t in pointers],
            "unresolved_pointers": [{"off": o} for o in unresolved], "functions": list(functions)}


def carve(regs):
    return {"format": "carve/v1", "target": "toy", "function": "F", "pointer_bytes": 8, "calls_before_fault": 1,
            "regions": regs, "target_region": 1, "args": [{"index": 0, "name": "pix", "kind": "ptr", "to_region": 0,
                                                            "to_off": 0}],
            "calls": {"ids": {}, "records": {}}}


ENTRY, MID = 0x401230, 0x401238              # an exact entry of fexact, and a value 8 bytes into it
procs = ENTRY.to_bytes(8, "little") + MID.to_bytes(8, "little")
tmp = tempfile.mkdtemp(prefix="vp_test_own_functions_", dir=os.environ.get("TMPDIR"))
vdir, pdir = os.path.join(tmp, "vul"), os.path.join(tmp, "own")
os.makedirs(vdir), os.makedirs(pdir)
V = carve([region(0, "arg", bytes(24), "pix", [(16, 1, 0)], [8]), region(1, "target", bytes(32), "pix")])
P = carve([region(0, "arg", bytes(24), "pix", [(16, 1, 0), (8, 2, 0)]), region(1, "target", bytes(32), "pix"),
           region(2, "path", procs, "procs", functions=[
               {"off": 0, "addr": str(ENTRY), "function": "fexact", "exact": True},
               {"off": 8, "addr": str(MID), "function": "fexact", "exact": False}])])
json.dump(V, open(os.path.join(vdir, "carve.json"), "w"))
json.dump(P, open(os.path.join(pdir, "carve.json"), "w"))
vc = materialize.Carve.load(vdir)
try:
    pc = O.align(vc, pdir); why = None
except O.NotOwn as e:
    pc, why = None, str(e)
check("an own-only block holding code words is aligned (no longer refused for them)", pc is not None, why)
if pc is not None:
    xf = O.extra_functions(pc)
    check("only the exact entry is laid by name; the mid-function value is not", xf == {2: [(0, "fexact")]}, xf)
    raw = pc.materialized_bytes(2)
    check("the mid-function value keeps its raw bytes; the exact entry's word is left for setup",
          raw[8:16] == MID.to_bytes(8, "little") and raw[0:8] == bytes(8), raw.hex())
    check("a note names the words kept raw", any("kept as raw bytes" in n for n in pc.own_notes), pc.own_notes)
    H = ("#include \"vp_harness.h\"\nunsigned char *vp_obj;\nvoid vp_harness_setup(void)\n{\n"
         "    unsigned char *vp_r0 = (unsigned char *)malloc(24);\n    vp_obj = (unsigned char *)vp_sink_object();\n"
         "    *(void **)((char *)vp_r0 + 16) = (char *)vp_obj + 0;\n}\n")
    inputs = {"regions": {}, "open": {}, "args": set(), "replay": False, "replay_callees": set()}
    d = O.delta(vc, pc, inputs, 32, 32)
    view = {"target_region": 1, "regions": [0, 1], "delta": d, "extent": 32, "shared_extent": 32, "differs": True,
            "fixups": pc.own_fixups, "extra": {x: pc.materialized_bytes(x) for x in pc.own_extra},
            "extra_functions": O.extra_functions(pc)}
    prod = O.emit(H, view, "product")
    key = materialize.program_function_key("fexact")
    line = '*(void **)(vp_ro_x2 + 0) = vp_program_function(0x%08xu, "fexact");' % key
    check("the view lays the exact entry down by name", line in prod, prod[-1200:])
    check("and nothing at the mid-function word", "vp_ro_x2 + 8) = vp_program_function" not in prod)
    check("the name is laid before the block is tracked",
          line in prod and prod.index(line) < prod.index("vp_track(vp_ro_x2, sizeof vp_ro_x2);"))
    # resolvability: the module (vulnerable text and closure) must define the exact entry's function
    tdir = os.path.join(tmp, "tgt"); os.makedirs(tdir)
    open(os.path.join(tdir, "vul.c"), "w").write("int other(void) { return 1; }\n")
    T = types.SimpleNamespace(vulnerable="vul.c", path=lambda n: os.path.join(tdir, n))
    check("an exact entry the module does not define is unresolved (build refuses it)",
          O.unresolved_functions(T, pc) == ["fexact"], O.unresolved_functions(T, pc))
    open(os.path.join(tdir, "closure.h"), "w").write("static void *fexact(int n) {\n  return 0;\n}\n")
    check("one the closure defines resolves", O.unresolved_functions(T, pc) == [], O.unresolved_functions(T, pc))
# exactness recorded by name_functions: nm's symbol starts, a fake image answering
real = capture.sh_in
def fake(remote, container, script, timeout=7200, stdin=None):
    if script.startswith("nm "):
        return subprocess.CompletedProcess([], 0, "%016x\nVPC_NM_DONE 0\n" % ENTRY, "")
    return subprocess.CompletedProcess([], 0, "fexact\nf.c:3:0\nfexact\nf.c:4:0\n", "")
capture.sh_in = fake
regs = [{"functions": [{"off": 0, "addr": str(ENTRY)}, {"off": 8, "addr": str(MID)}]}]
n = capture.name_functions(None, "c", (0x400000, "/out/fuzz"), regs)
fs = regs[0]["functions"]
check("name_functions records exactness: the symbol start is exact, a value inside the function is not",
      n == 2 and fs[0].get("exact") is True and fs[1].get("exact") is False, fs)
def fake_fail(remote, container, script, timeout=7200, stdin=None):
    if script.startswith("nm "):
        return subprocess.CompletedProcess([], 0, "VPC_NM_DONE 127\n", "")
    return subprocess.CompletedProcess([], 0, "fexact\nf.c:3:0\n", "")
capture.sh_in = fake_fail
regs = [{"functions": [{"off": 0, "addr": str(ENTRY)}]}]
capture.name_functions(None, "c", (0x400000, "/out/fuzz"), regs)
check("without nm's answer exactness is unknown (None), so the word stays raw", regs[0]["functions"][0].get("exact") is None,
      regs[0]["functions"])
capture.sh_in = real
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
