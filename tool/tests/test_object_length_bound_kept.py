#!/usr/bin/env python3
"""The length or count of the target object keeps its bound under the domain agent's plan.

  A function reads ep->f_shdr[gseca] after comparing gseca with g_count, 4 in the PoC run
  beside the pointer to an array of 4 headers. Likewise md4c's ctx->size, 1 beside ctx->text with 1 byte
  left of its object. analyse records extent_rules, the key is
  carried, and plan_for takes the bounds of the locations its plan names.

Needs clang-14. Ends with ALL TESTS PASSED.
"""
import os, shutil, struct, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import materialize as M                                                 # noqa: E402
import domain_gate as DG                                                # noqa: E402
import slice as vp_slice                                                # noqa: E402

fails = []
def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name + (f"   {detail}" if detail and not ok else ""))
    if not ok:
        fails.append(name)

if not shutil.which("clang-14"):
    print("SKIPPED: no clang-14"); sys.exit(0)

MOD = """struct e { long a; long b; };
struct s { struct e *arr; long count; long other; char *text; unsigned size; unsigned eq; };
void f_cnt(struct s *s, long i) { if (i < s->count) s->arr[i].b = 1; }
void f_len(struct s *s, unsigned o) { if (o < s->size) s->text[o] = 1; }
void f_other(struct s *s, long i) { if (i < s->other) s->arr[i].b = 1; }
void f_nocmp(struct s *s) { s->arr[s->count - 1].b = 1; }
void f_eq(struct s *s, unsigned o) { if (o != s->eq) s->text[o] = 1; }
void f_away(struct s *s, long *n, long i) { if (i < *n) s->arr[i].b = 1; }
"""
LINE = {"f_cnt": 3, "f_len": 4, "f_other": 5, "f_nocmp": 6, "f_eq": 7, "f_away": 8}


def carve():
    # s beside an array of 4 elements of 16 bytes; s->text points at the array's last byte
    s = struct.pack("<QqqQII", 0, 4, 5, 0, 1, 1)
    away = struct.pack("<q", 4)
    return M.Carve({"format": "carve/v1", "target": "t", "function": "f", "target_region": 1,
                    "pointer_bytes": 8, "crash": {"line": 3, "past_bytes": 8, "access_bytes": 8, "write": True},
                    "args": [{"index": 0, "kind": "ptr", "to_region": 0, "to_off": 0},
                             {"index": 1, "kind": "ptr", "to_region": 2, "to_off": 0}],
                    "regions": [{"id": 0, "size": len(s), "role": "reachable", "bytes_inline": s.hex(),
                                 "pointers": [{"off": 0, "to_region": 1, "to_off": 0},
                                              {"off": 24, "to_region": 1, "to_off": 63}]},
                                {"id": 1, "size": 64, "role": "target", "bytes_inline": bytes(64).hex()},
                                {"id": 2, "size": len(away), "role": "reachable", "bytes_inline": away.hex()}]},
                   "/nonexistent")


d = tempfile.mkdtemp(prefix="vp_test_object_length_bound_kept_")
src = os.path.join(d, "m.c")
open(src, "w").write(MOD)
subprocess.run(["clang-14", "-S", "-emit-llvm", "-g", "-O0", src, "-o", src[:-2] + ".ll"], check=True)
ssa = vp_slice.ssa_form(open(src[:-2] + ".ll").read())
c = carve()
COUNT = {"region": 0, "off": 8, "width": 8, "max": 4}
LEN = {"region": 0, "off": 32, "width": 4, "max": 1, "rule": "length"}

print("[extent_rules: the target object's length or count]")
rules = M.extent_rules(c, "f_cnt", ssa, (LINE["f_cnt"], True))
check("i < s->count before s->arr[i]: the count is at most the object's elements", rules == [COUNT], str(rules))
lens = M.extent_rules(c, "f_len", ssa, (LINE["f_len"], True))
check("o < s->size before s->text[o]: a length of 1 is at most the byte left of the object", lens == [LEN], str(lens))
check("a compared field that is not the object's extent is not bounded",
      M.extent_rules(c, "f_other", ssa, (LINE["f_other"], True)) == [])
check("nor the count where F orders nothing against it",
      M.extent_rules(c, "f_nocmp", ssa, (LINE["f_nocmp"], True)) == [])
check("nor a field F only tests for equality", M.extent_rules(c, "f_eq", ssa, (LINE["f_eq"], True)) == [])
check("nor an integer away from every pointer to the object",
      M.extent_rules(c, "f_away", ssa, (LINE["f_away"], True)) == [])
check("no access at the line, no rule", M.extent_rules(c, "f_cnt", ssa, (99, True)) == [])
check("no IR, no fault, no function: no rule",
      M.extent_rules(c, "f_cnt", "", (3, True)) == [] and M.extent_rules(c, "f_cnt", ssa, None) == []
      and M.extent_rules(c, "f_none", ssa, (3, True)) == [])
check("the call leaves the plan's PoC-placed record and the PoC source alone",
      M._POC_PLACED == [] and M.POC_SOURCE is None)

print("\n[plan_for: the agent's plan takes the bounds of the locations it names]")
check("extent_rules is a carried key", "extent_rules" in DG.CARRIED)
check("carry records it",
      DG.carry(c, {"layout": "OWN", "extent_rules": rules, "leaves": [1]}).get("extent_rules") == rules)
plan = DG.plan_for(c, [(0, 8), (0, 9)], 2, {"extent_rules": rules})
check("a plan naming the count's bytes bounds it", plan.get("count_bounds") == [COUNT], str(plan.get("count_bounds")))
check("a plan naming one of its bytes does too",
      DG.plan_for(c, [(0, 15)], 1, {"extent_rules": rules}).get("count_bounds") == [COUNT])
check("a plan that does not name it takes no bound",
      "count_bounds" not in DG.plan_for(c, [(0, 16)], 1, {"extent_rules": rules}))
check("nor a plan on a base without the key", "count_bounds" not in DG.plan_for(c, [(0, 8)], 1, {"layout": "OWN"}))
have = dict(COUNT, rule="count")
check("a location the analysis already bounded keeps that one bound",
      DG.plan_for(c, [(0, 8)], 1, {"extent_rules": rules, "count_bounds": [have]}).get("count_bounds") == [have])
ctr = {"region": 0, "off": 36, "width": 4, "max": 1}
both = DG.plan_for(c, [(0, 32), (0, 36)], 2, {"extent_rules": lens, "counter_rules": [ctr]}).get("count_bounds")
check("a counter bound stays beside it", both == [ctr, LEN], str(both))
shutil.rmtree(d, ignore_errors=True)
print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
