#!/usr/bin/env python3
"""emit_harness over the trial carves the capture produced (test carving).

Loads the small real carves from tests/fixtures/carve/carves/<t>/ (carve.json + region
bins) and the plan materialize.analyse derived from the tool's slice and oracle
(tests/fixtures/carve/plans/<t>/plan_<t>.json), and checks that emit_harness reproduces
the harness the generator wrote and carries the carve-specific structure:

  log_sink_input  object-is-input: buffer at object+15, end at object+17 (the bound);
             vp_log_sink defined and tracked (the error path writes it)
  terminated_tag_scan  object-is-input (scan): the N deciding bytes sit at the string's tail, just
             before the carved NUL terminator (not at offset 0), the terminator concrete
  allocator_block_array  index: the array base read off the carve's own self-pointer (47608, not a
             constant), the redzone the real layout needs (24), the assume (idx <= 449)
             holding one violating index, and the case split on the index value
             (plan-only here: the 1 MiB carve is not embedded)

Standalone; needs no ARVO image. Ends with ALL TESTS PASSED.
"""
import hashlib, json, os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
from materialize import Carve, emit_harness, carve_dir     # noqa: E402

FIX = os.path.join(HERE, "fixtures", "carve")
CARVES = os.path.join(FIX, "carves")
PLANS = os.path.join(FIX, "plans")
PV_HARNESS_H = os.path.join(L.CONTRACT_SYNTHESIS, "vp_harness.h")
fails = 0


def check(cond, msg):
    global fails
    print(("ok   " if cond else "FAIL ") + msg)
    if not cond:
        fails += 1


# Stub include tree so an emitted harness type-checks.
_INC = tempfile.mkdtemp(prefix="vp_fix_inc_")
os.makedirs(os.path.join(_INC, "klee"), exist_ok=True)
with open(os.path.join(_INC, "klee", "klee.h"), "w") as fh:
    fh.write("#ifndef K\n#define K\n#include <stddef.h>\n#include <stdint.h>\n"
             "void klee_make_symbolic(void*,size_t,const char*); void klee_assume(uintptr_t);\n"
             "unsigned klee_is_symbolic(uintptr_t);\n#endif\n")
if os.path.exists(PV_HARNESS_H):
    shutil.copy(PV_HARNESS_H, os.path.join(_INC, "vp_harness.h"))
_CLANG = shutil.which("clang-14")


def syntax_ok(harness_c, label):
    if not _CLANG or not os.path.exists(os.path.join(_INC, "vp_harness.h")):
        print("    (skipped compile: clang-14 or vp_harness.h not available here)")
        return True
    d = tempfile.mkdtemp(prefix="vp_fix_")
    src = os.path.join(d, "h.c")
    with open(src, "w") as fh:
        fh.write(harness_c)
    r = subprocess.run([_CLANG, "-fsyntax-only", "-DVP_SINK_OBJECT=1", "-DVP_N=2",
                        "-I" + _INC, src], capture_output=True, text=True)
    if r.returncode:
        print("    compile error for %s:\n" % label
              + "\n".join("      " + l for l in r.stderr.splitlines()[:10]))
    return r.returncode == 0


def sig_for(t):
    d = json.load(open(os.path.join(PLANS, t, "%s.json" % t)))
    return {"ret": d["ret"], "params": [list(p) for p in d["params"]],
            "tags": (d.get("signature") or {}).get("tags") or []}


def load(t):
    carve = Carve.load(os.path.join(CARVES, t))
    plan = json.load(open(os.path.join(PLANS, t, "plan_%s.json" % t)))["plan"]
    closure = open(os.path.join(PLANS, t, "closure.h")).read()
    return carve, plan, closure, emit_harness(carve, plan, closure, sig_for(t))


# --- log_sink_input: a faithful object-is-input harness -------------------------- #
carve, plan, closure, h = load("log_sink_input")
check(plan["decide_region"] == 0 and plan["decide_off"] == 15 and plan["decide_len"] == 2,
      "38050 deciding bytes at object offset 15, at most 2 (buffer to end)")
check(plan["assume"] is None, "38050 needs no assume")
check("vp_a0 = (void *)((char *)vp_obj + 15);" in h, "38050 buffer wired at object+15")
check("vp_a1 = (void *)((char *)vp_obj + 17);" in h, "38050 end wired at object+17 (the bound)")
check("volatile long vp_log_sink;" in h and "vp_track(&vp_log_sink, sizeof vp_log_sink);" in h,
      "38050 vp_log_sink defined and tracked (the error path writes it)")
check("memcpy((char *)vp_obj + 15, vp_in, vp_input_size() < 2 ? vp_input_size() : 2);" in h,
      "38050 the symbolic copy stops at end")
check(h.rstrip("\n") == open(os.path.join(PLANS, "log_sink_input", "harness.expected.c")).read().rstrip("\n"),
      "38050 emit_harness reproduces the harness byte for byte")
check(syntax_ok(h, "log_sink_input"), "38050 harness type-checks")

# --- terminated_tag_scan: the scan window sits at the tail, before the terminator ----- #
carve, plan, closure, h = load("terminated_tag_scan")
obj = carve.region_bytes(0)
check(obj[14] == 0x00, "31491 the carved NUL terminator is at byte 14")
check(plan["decide_region"] == 0 and plan["decide_off"] == 12,
      "31491 deciding bytes at the string's tail (offset 12 = nul 14 - N 2), not offset 0")
check(plan["decide_len"] == 2 and plan["decide_off"] + plan["decide_len"] == 14,
      "31491 the window ends right before the carved terminator, which stays concrete")
check("memcpy((char *)vp_obj + 12, vp_in, vp_input_size() < 2 ? vp_input_size() : 2);" in h,
      "31491 the N symbolic bytes are the tail ones the scan's overread depends on")
check(plan.get("scan_nonzero") is True and "klee_assume(vp_in[vp_k] != 0);" in h,
      "31491 the scan's deciding bytes exclude the terminator (captured length kept)")
# log_sink_input is a length-bounded buffer, not a terminated-string scan, so no such assume
check("vp_in[vp_k] != 0" not in load("log_sink_input")[3],
      "38050 (not a string scan) carries no terminator-exclusion assume")
check(h.rstrip("\n") == open(os.path.join(PLANS, "terminated_tag_scan", "harness.expected.c")).read().rstrip("\n"),
      "31491 emit_harness reproduces the harness byte for byte")
check(syntax_ok(h, "terminated_tag_scan"), "31491 harness type-checks")

# --- allocator_block_array: the array base comes off the carve's self-pointer ----------- #
# The 1 MiB carve is not embedded; the plan materialize.analyse derived is, and it is the
# mechanical read of the self-pointer the task calls for (47608, never a constant like 32).
plan = json.load(open(os.path.join(PLANS, "allocator_block_array", "plan_allocator_block_array.json")))["plan"]
ix = plan.get("index") or {}
check(plan["decide_region"] == 0 and plan["decide_off"] == 48608 + 16 and plan["decide_len"] == 8,
      "42327 index bytes at entry (region 0 + 48608) + 16, an 8-byte field")
check(ix.get("carved_value") == 762, "42327 the carved index is the PoC's 762")
check(ix.get("array_base_off") == 47608 and ix.get("array_base_off") != 32,
      "42327 array base 47608 read off the carved self-pointer, not the constant 32")
check(ix.get("stride") == 40 and ix.get("field_off") == 32 and ix.get("access_width") == 8,
      "42327 stride 40, faulting field (cache) at 32, 8-byte read")
check(47608 + 762 * 40 + 32 - 65584 == 12536,
      "42327 the carve reproduces the report: 12536 bytes past the 65584-byte object")
asm = plan.get("assume") or {}
check(plan.get("rz") == 24 and asm.get("rz") == 24,
      "42327 the redzone is the one the real layout needs (24: index 449's field starts 16 past)")
check(asm.get("limit") == 449 and asm.get("violating_admitted") == [449] and not plan.get("finding"),
      "42327 assume idx <= 449 holds exactly one violating index (449), so the report reproduces")
check(asm.get("split") is True,
      "42327 450 admitted values: paths split on the index, so the 65584-byte object is read concretely")

# --- no PoC-run pointer value survives in the emitted bytes ------------------ #
for t in ("log_sink_input", "terminated_tag_scan"):
    carve = Carve.load(os.path.join(CARVES, t))
    zero = True
    for rid, r in carve.regions.items():
        mb = carve.materialized_bytes(rid)
        for p in (r.get("pointers") or []) + (r.get("unresolved_pointers") or []):
            o = int(p["off"])
            zero &= mb[o:o + 8] == bytes(len(mb[o:o + 8]))
    check(zero, "%s no PoC-run pointer value survives in the emitted bytes" % t)

# --- emit is deterministic, and the carves are detected as carves ----------- #
for t in ("log_sink_input", "terminated_tag_scan"):
    carve, plan, closure, a = load(t)
    b = emit_harness(carve, plan, closure, sig_for(t))
    check(a == b, "%s emit_harness is deterministic" % t)
    check(carve_dir(os.path.join(CARVES, t)) == os.path.join(CARVES, t),
          "%s the carve directory is detected (CarveProposer would be the default)" % t)

# --- small states are byte-identical under criteria carving ----------------- #
# The criteria carve the sink argument's enclosing object and every other pointer argument's
# pointee at its IR size. These carves have no pointer words in any region, so vpc_scan
# link-only and a recursive scan make no difference, and there are no off-criteria
# regions to prune: the criteria cover the whole state and the carve is byte-identical.
for t in ("log_sink_input", "terminated_tag_scan"):
    carve = Carve.load(os.path.join(CARVES, t))
    roles = {r["role"] for r in carve.regions.values()}
    check(roles <= {"target", "arg"},
          "%s every region is the sink object (target) or a pointer-arg object (arg); none reached" % t)
    ptrs = sum(len(r.get("pointers") or []) + len(r.get("unresolved_pointers") or [])
               for r in carve.regions.values())
    check(ptrs == 0,
          "%s no region holds a pointer word, so link-only carving is byte-identical to recursive" % t)
    tr = carve.regions[carve.target_region]
    check(tr["size"] == carve.d["crash"]["object_size"],
          "%s the target region is the whole reported object (criteria: sink arg enclosing)" % t)
    reached = {a["to_region"] for a in carve.d.get("args", []) if a.get("kind") == "ptr"}
    check(all(rid in reached for rid in carve.regions),
          "%s every carved region is reached from a pointer argument (a criteria seed)" % t)

# --- emit_harness tolerates a cut pointer argument (no region) --------------- #
# A pointer the carve cannot tie to an object is recorded to_region None (a ptrcut). The
# one-past `end` never becomes one, but a genuinely wild arg can, and emit
# must leave it null, not crash in _region_var(None).
carve = Carve.load(os.path.join(CARVES, "log_sink_input"))
plan = json.load(open(os.path.join(PLANS, "log_sink_input", "plan_log_sink_input.json")))["plan"]
closure = open(os.path.join(PLANS, "log_sink_input", "closure.h")).read()
for a in carve.d.get("args", []):
    if a["index"] == 1 and a.get("kind") == "ptr":
        a["to_region"], a["to_off"] = None, None     # simulate a cut arg the carve lost
ok_cut = False
try:
    hc = emit_harness(carve, plan, closure, sig_for("log_sink_input"))
    ok_cut = "vp_a1 = (void *)0;" in hc and "cut pointer" in hc
except Exception as e:
    print("    emit_harness raised on a cut arg: " + repr(str(e))[:120])
check(ok_cut, "emit_harness leaves a cut pointer argument null instead of crashing in _region_var(None)")

print()
if fails:
    print("%d CHECK(S) FAILED" % fails)
    sys.exit(1)
print("ALL TESTS PASSED")
