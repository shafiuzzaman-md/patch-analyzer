#!/usr/bin/env python3
"""The own harness finds a region where H's setup registers it (an agent's setup that
allocates each region into vp_rr_reg[N] and declares no vp_rN).

1. A region the setup assigns in vp_rr_reg is registered for the view from that entry.
2. A setup that lays the region down nowhere the view can name is refused.
3. The generated setup (a local vp_rN) keeps its emitted form.
4. An assignment after the place the view's lines go is not taken.

Ends with ALL TESTS PASSED.
"""
import json, os, re, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
TMP = tempfile.mkdtemp(prefix="vp_test_own_harness_region_setup_")
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"),
                os.path.join(SRC, "differential_analysis"), SRC]
import materialize, own_harness as OH                                   # noqa: E402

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
    return {"format": "carve/v1", "target": "t174", "function": "F", "pointer_bytes": 8, "calls_before_fault": 1,
            "crash": {"kind": "heap-buffer-overflow", "object_size": 4},
            "regions": [region(0, R0, bytes(16), "io", "arg"), region(1, R1, bytes(4), "table", "target")],
            "args": [{"index": 0, "name": "io", "kind": "ptr", "to_region": 0, "to_off": 0},
                     {"index": 1, "name": "table", "kind": "ptr", "to_region": 1, "to_off": 0}],
            "target_region": 1, "faulting": {"fault_addr": str(R1 + 4), "in_region": None, "in_region_off": None},
            "calls": {"ids": {n: i for i, n in enumerate(sorted(recs))}, "records": recs}}


d = os.path.join(TMP, "t")
os.makedirs(os.path.join(d, "own_cand"))
# the vulnerable run writes twice; the candidate's rejects the table and asks where the handler's state is
vul = carve({"put": [{"seq": k, "line": 7, "ret": "01000000", "writes": []} for k in (0, 1)]})
cand = carve({"where": [{"seq": 0, "line": 5, "ret": word(R0 + 8), "writes": []}]})
for sub, c in (("", vul), ("own_cand", cand)):
    with open(os.path.join(d, sub, "carve.json"), "w") as fh:
        json.dump(c, fh)
vc = materialize.Carve.load(d)
pc = OH.align(vc, os.path.join(d, "own_cand"))

HEAD = """unsigned char *vp_obj;
static const unsigned char vp_r0_bytes[16];
static void *vp_a0, *vp_a1;
%s
void vp_own_view_differs(void);
int vp_harness_call(void)
{
    return F(vp_a0, vp_a1);
}

void vp_harness_setup(void)
{
%s}
"""
REGISTRY = HEAD % ("static unsigned char *vp_rr_reg[2];",
                   "    vp_rr_reg[0] = (unsigned char *)malloc(16);\n"
                   "    vp_obj = (unsigned char *)vp_sink_object();\n"
                   "    vp_rr_reg[1] = vp_obj;\n"
                   "    memcpy(vp_rr_reg[0], vp_r0_bytes, 16);\n"
                   "    vp_a0 = vp_rr_reg[0];\n    vp_a1 = vp_obj;\n")
NOWHERE = HEAD % ("", "    unsigned char *io = (unsigned char *)malloc(16);\n"
                      "    vp_obj = (unsigned char *)vp_sink_object();\n"
                      "    vp_a0 = io;\n    vp_a1 = vp_obj;\n")
GENERATED = HEAD % ("", "    unsigned char *vp_r0 = (unsigned char *)malloc(16);\n"
                        "    vp_obj = (unsigned char *)vp_sink_object();\n"
                        "    vp_a0 = vp_r0;\n    vp_a1 = vp_obj;\n")
LATE = HEAD % ("static unsigned char *vp_rr_reg[2];",
               "    unsigned char *io = (unsigned char *)malloc(16);\n"
               "    vp_obj = (unsigned char *)vp_sink_object();\n"
               + OH.ANCHOR + "\n"
               "    vp_rr_reg[0] = io;\n    vp_rr_reg[1] = vp_obj;\n"
               "    vp_a0 = io;\n    vp_a1 = vp_obj;\n")


def view(h, delta=()):
    keep = []
    real = OH.run_real(h, vc)
    defs, regs, names = OH._replay(pc, keep, real)
    v = {"target_region": 1, "regions": [0, 1], "delta": list(delta), "extent": 4, "shared_extent": 4,
         "differs": bool(delta), "fixups": [], "extra": {}, "extra_functions": {},
         "differing": OH.differing_results(vc, pc), "shared_callees": [],
         "geometry": materialize.geometry(vc), "geometry_own": materialize.geometry(pc), "pointers_into": {},
         "replay_defs": defs, "replay_regs": regs, "replay_names": names}
    return v


def emitted(h, mode="product", delta=()):
    try:
        return OH.emit(h, view(h, delta), mode), None
    except OH.NotOwn as e:
        return None, str(e)


print("[a setup that registers its regions in vp_rr_reg]")
check("the candidate's view replays its own result, a pointer into region 0",
      OH.replay_differs(vc, pc, [], []) and any("vp_rr_reg[0] + 8" in x for x in OH._replay(pc, [], [])[0]))
for mode in ("product", "alone"):
    t, why = emitted(REGISTRY, mode)
    check(f"{mode}: the view is emitted", t is not None, why)
    t = t or ""
    check(f"{mode}: region 0 is registered from H's registry",
          "    vp_ro_reg[0] = (unsigned char *)vp_rr_reg[0];\n" in t, [x for x in t.splitlines() if "vp_ro_reg[0] =" in x])
    check(f"{mode}: after the setup assigns it",
          0 <= t.find("    vp_rr_reg[0] = (unsigned char *)malloc(16);") < t.find("    vp_ro_reg[0] = (unsigned char *)vp_rr_reg[0];"))
    check(f"{mode}: no local the setup does not declare is named", not re.search(r"\bvp_r0\b(?!_bytes)", t))
t, why = emitted(REGISTRY, delta=[(0, 3, 0x7f)])
check("a pre-state byte of the view in region 0 is written through the same entry",
      t is not None and t.count("    vp_ro_reg[0] = (unsigned char *)vp_rr_reg[0];\n") >= 1, why)

print("\n[a setup that lays region 0 down nowhere the view can name]")
t, why = emitted(NOWHERE)
check("refused, naming the region", t is None and "region 0" in (why or "") and "not laid down" in (why or ""), why)

print("\n[the generated setup]")
t, why = emitted(GENERATED)
check("region 0 is registered from its local, as before",
      t is not None and "    vp_ro_reg[0] = (unsigned char *)vp_r0;\n" in t and "vp_rr_reg[0];" not in t, why)

print("\n[a registry entry assigned after the place the view's lines go]")
t, why = emitted(LATE)
check("not taken: refused", t is None and "region 0" in (why or ""), why)

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
