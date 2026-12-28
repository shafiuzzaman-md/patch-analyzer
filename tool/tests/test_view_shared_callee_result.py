#!/usr/bin/env python3
"""A candidate's view keeps the shared result of a callee only at the calls that hold the input
(where the domain is the first return of shim_strlen, the candidate's third shim_strlen call is
answered with its own run's 0x16, not the vulnerable run's 0x35).

1. The input's calls are read with the callee: a leaf's from its wrapper, a replayed block's from its name.
2. keep_shared replaces the candidate's records at those calls only.
3. The emitted view answers those calls from the shared replay and the callee's other calls from the
   candidate's own run; built and run natively where a C compiler is present.
4. A callee with no readable call stays shared at every call, and the emitted text is unchanged.

Ends with ALL TESTS PASSED.
"""
import json, os, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
TMP = tempfile.mkdtemp(prefix="vp_test_view_shared_callee_result_")
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"),
                os.path.join(SRC, "differential_analysis"), SRC]
import harness_check as hc, materialize, own_harness as OH             # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:900]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


def word(v):
    return int(v).to_bytes(8, "little").hex()


def region(rid, base, raw, name, role):
    return {"id": rid, "role": role, "base_addr": str(base), "size": len(raw), "alloc_size": len(raw),
            "alloc_kind": "heap", "ownership": True, "shadow_span": len(raw), "truncated": False,
            "global_name": name, "bytes_inline": raw.hex(), "bytes_file": None, "pointers": [],
            "unresolved_pointers": [], "functions": []}


R0, R1 = 0x603000000100, 0x602000000200


def carve(recs):
    """A run of F(io, table): region 0 is io, region 1 the target object."""
    return {"format": "carve/v1", "target": "t194", "function": "F", "pointer_bytes": 8, "calls_before_fault": 1,
            "crash": {"kind": "heap-buffer-overflow", "object_size": 4},
            "regions": [region(0, R0, bytes(16), "io", "arg"), region(1, R1, bytes(4), "table", "target")],
            "args": [{"index": 0, "name": "io", "kind": "ptr", "to_region": 0, "to_off": 0},
                     {"index": 1, "name": "table", "kind": "ptr", "to_region": 1, "to_off": 0}],
            "target_region": 1, "faulting": {"fault_addr": str(R1 + 4), "in_region": None, "in_region_off": None},
            "calls": {"ids": {n: i for i, n in enumerate(sorted(recs))}, "records": recs}}


def recs(vals):
    return [{"seq": k, "line": 7, "ret": word(v), "writes": []} for k, v in enumerate(vals)]


d = os.path.join(TMP, "t")
os.makedirs(os.path.join(d, "own_cand"))
# The candidate's own run measures a shorter string at the third call; its fourth call is
# past the vulnerable run's recording, where both views return the stub's zero (own_calls)
vul = carve({"len": recs([3, 1, 0x35]), "chr": recs([5, 6])})
cand = carve({"len": recs([4, 1, 0x16, 0x12]), "chr": recs([5, 7])})
for sub, c in (("", vul), ("own_cand", cand)):
    with open(os.path.join(d, sub, "carve.json"), "w") as fh:
        json.dump(c, fh)
vc = materialize.Carve.load(d)
pc = OH.align(vc, os.path.join(d, "own_cand"))
defs, regs, names = OH._replay(vc, [], [])
C_LEN = names.index("len")

LEAF = ("static unsigned char vp_ret_len[8];\n"
        "unsigned long long vprr__len() { unsigned vp_k = vp_rr_seq[%d]; unsigned long long vp_v = "
        "(unsigned long long)vp_rr_ret(%d); if (vp_k == 0u) { memcpy(&vp_v, vp_ret_len, sizeof vp_v); } "
        "return vp_v; }\n" % (C_LEN, C_LEN))
EVERY = ("static unsigned char vp_ret_len[8];\n"
         "unsigned long long vprr__len() { unsigned long long vp_v = (unsigned long long)vp_rr_ret(%d); "
         "memcpy(&vp_v, vp_ret_len, sizeof vp_v); return vp_v; }\n" % C_LEN)
HEAD = """#include <string.h>
#include <stdlib.h>
extern unsigned char vp_in[];
unsigned long vp_input_size(void);
void *vp_sink_object(void);
void vp_track(void *p, unsigned long n);
void vp_own_view_differs(void);
int F(void *io, void *table);
unsigned char *vp_obj;
static void *vp_a0, *vp_a1;
%s
%s
int vp_harness_call(void)
{
    return F(vp_a0, vp_a1);
}

void vp_harness_setup(void)
{
    unsigned char *vp_r0 = (unsigned char *)malloc(16);
    vp_obj = (unsigned char *)vp_sink_object();
%s
%s
    if (vp_input_size() > 0) vp_ret_len[0] = vp_in[0];
    vp_a0 = vp_r0;
    vp_a1 = vp_obj;
}
"""
H = HEAD % ("\n".join(defs), LEAF, "\n".join(regs), OH.ANCHOR)
H_EVERY = HEAD % ("\n".join(defs), EVERY, "\n".join(regs), OH.ANCHOR)
BLOCK = H.replace("    if (vp_input_size() > 0) vp_ret_len[0] = vp_in[0];",
                  "    if (vp_input_size() > 0) vp_rr_b%d_2[0] = vp_in[0];" % C_LEN)

print("[the calls that hold the input]")
loc = OH.input_locations(H, 1, 1)
check("a leaf is read by its callee's name", loc["replay"] and loc["replay_callees"] == {"len"}, loc)
check("its wrapper gives the call", hc.leaf_calls(H) == {"len": {0}}, hc.leaf_calls(H))
check("a wrapper that answers every call gives none", hc.leaf_calls(H_EVERY) == {"len": "all"}, hc.leaf_calls(H_EVERY))
loc = OH.input_locations(BLOCK, 1, 1)
check("a replayed block's call is read from its name",
      loc["replay_callees"] == {C_LEN} and loc["replay_calls"] == {C_LEN: {2}}, loc)

print("\n[the candidate's records]")
seqs = lambda c, n: [(int(r["seq"]), int.from_bytes(bytes.fromhex(r["ret"]), "little"))
                     for r in c.d["calls"]["records"].get(n) or []]
mixed = OH.keep_shared(vc, pc, set(), {"len": [0]})
check("the input's call takes the contract's record, the others stay the candidate's",
      seqs(mixed, "len") == [(0, 3), (1, 1), (2, 0x16)], seqs(mixed, "len"))
check("another callee's records stay the candidate's", seqs(mixed, "chr") == [(0, 5), (1, 7)], seqs(mixed, "chr"))
check("the input's call is no difference between the views",
      OH.differing_results(vc, mixed) == {"len": [2], "chr": [1]}, OH.differing_results(vc, mixed))
whole = OH.keep_shared(vc, pc, {"len"})
check("a callee named whole keeps every record the contract's, as before",
      seqs(whole, "len") == [(0, 3), (1, 1), (2, 0x35)] and whole.shared_callees == ["len"], seqs(whole, "len"))
none = OH.keep_shared(vc, pc, set(), {"len": [7]})
check("a call neither run recorded changes nothing", seqs(none, "len") == seqs(pc, "len"), seqs(none, "len"))


def view(c, callees=(), calls=None):
    odefs, oregs, onames = OH._replay(c, [], [])
    return {"target_region": 1, "regions": [0, 1], "delta": [], "extent": 4, "shared_extent": 4,
            "differs": False, "fixups": [], "extra": {}, "extra_functions": {},
            "differing": OH.differing_results(vc, c), "shared_callees": sorted(callees),
            "shared_calls": calls or {}, "geometry": materialize.geometry(vc),
            "geometry_own": materialize.geometry(c), "pointers_into": {},
            "replay_defs": odefs, "replay_regs": oregs, "replay_names": onames}


print("\n[the emitted view]")
new = OH.emit(H, view(mixed, calls={"len": [0]}), "alone")
old = OH.emit(H, view(whole, callees={"len"}), "alone")
check("the callee maps to the candidate's own results",
      "static const int vp_ro_map[2] = {0, 1};" in new, [x for x in new.splitlines() if "vp_ro_map[" in x][:1])
check("its input call answers from the shared replay",
      "static int vp_ro_shared(int c, unsigned k)" in new and "    case %d: return k == 0u;" % C_LEN in new
      and "    if (vp_ro_on && vp_ro_map[c] != -2 && !vp_ro_shared(c, vp_rr_seq[c])) {" in new
      and "(vp_ro_map[c] == -2 || vp_ro_shared(c, vp_rr_seq[c]))" in new)
check("a callee shared at every call is emitted as before",
      "vp_ro_shared" not in old and "static const int vp_ro_map[2] = {0, -2};" in old
      and "    if (vp_ro_on && vp_ro_map[c] != -2) {" in old
      and "    if (vp_ro_on && !(c >= 0 && c < 2 && vp_ro_map[c] == -2)) {" in old)

DRIVER = """
#include <stdio.h>
unsigned char vp_in[1] = {9};
unsigned long vp_input_size(void) { return 1; }
static unsigned char obj[4];
void *vp_sink_object(void) { return obj; }
void vp_track(void *p, unsigned long n) { (void)p; (void)n; }
void vp_own_view_differs(void) { }
unsigned long long vprr__len();
int F(void *io, void *table)
{
    (void)io; (void)table;
    for (int i = 0; i < 4; i++) printf("%llu ", vprr__len());
    return 0;
}
void vp_harness_setup(void);
int vp_harness_call(void);
int main(void) { vp_harness_setup(); vp_harness_call(); printf("\\n"); return 0; }
"""


def run(text, tag):
    src = os.path.join(TMP, tag + ".c")
    with open(src, "w") as fh:
        fh.write(text + DRIVER)
    exe = os.path.join(TMP, tag)
    b = subprocess.run([shutil.which("cc"), "-w", "-o", exe, src], capture_output=True, text=True)
    if b.returncode:
        return "build: " + b.stderr[:600]
    return subprocess.run([exe], capture_output=True, text=True, timeout=30).stdout.split()


print("\n[the view run natively]")
if shutil.which("cc"):
    check("the shared harness returns the input, then the vulnerable run's results",
          run(H, "shared") == ["9", "1", "53", "0"], run(H, "shared"))
    check("the candidate's view returns the input, then its own run's results",
          run(new, "own") == ["9", "1", "22", "0"], run(new, "own"))
    check("a callee shared at every call returns the vulnerable run's, as before",
          run(old, "whole") == ["9", "1", "53", "0"], run(old, "whole"))
else:
    print("  (no C compiler: not run)")

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
