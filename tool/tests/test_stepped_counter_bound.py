#!/usr/bin/env python3
"""A counter F steps by one that decides the faulting access keeps its bound under the domain agent's plan.

The shape is a write to an array at an index F increments (marks[depth++]). Where the domain agent's plan
moves the input from the object's first bytes to the counter, the counter keeps its bound. analyse records
counter_bounds for the load leaves of the faulting access whatever plan it took (counter_rules), the key is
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

MOD = """struct s { int i; int j; int len; char buf[16]; };
void f_ctr(struct s *s) { s->buf[s->i++] = 1; }
void f_set(struct s *s, int k) { s->len = k; s->buf[s->len] = 1; }
void f_two(struct s *s) { s->buf[s->j] = 1; s->j += 2; }
void f_away(struct s *s) { s->i++; s->buf[s->j] = 1; }
"""
LINE = {"f_ctr": 2, "f_set": 3, "f_two": 4, "f_away": 5}


def carve():
    raw = struct.pack("<iii", 1, 2, 3) + bytes(16)
    return M.Carve({"format": "carve/v1", "target": "t", "function": "f", "target_region": 0,
                    "pointer_bytes": 8, "crash": {"line": 2, "past_bytes": 2, "access_bytes": 1, "write": True},
                    "args": [{"index": 0, "kind": "ptr", "to_region": 0, "to_off": 0}],
                    "regions": [{"id": 0, "size": len(raw), "role": "target", "bytes_inline": raw.hex()}]},
                   "/nonexistent")


d = tempfile.mkdtemp(prefix="vp_test_stepped_counter_bound_")
src = os.path.join(d, "m.c")
open(src, "w").write(MOD)
subprocess.run(["clang-14", "-S", "-emit-llvm", "-g", "-O0", src, "-o", src[:-2] + ".ll"], check=True)
ssa = vp_slice.ssa_form(open(src[:-2] + ".ll").read())
c = carve()
RULE = {"region": 0, "off": 0, "width": 4, "max": 1}

print("[counter_rules: the counter that decides the faulting access]")
rules = M.counter_rules(c, "f_ctr", ssa, (LINE["f_ctr"], True))
check("s->buf[s->i++]: s->i is at most its captured value", rules == [RULE], str(rules))
check("a location F sets from elsewhere is not bounded", M.counter_rules(c, "f_set", ssa, (LINE["f_set"], True)) == [])
check("nor a step of 2", M.counter_rules(c, "f_two", ssa, (LINE["f_two"], True)) == [])
check("nor a counter the faulting access does not read",
      M.counter_rules(c, "f_away", ssa, (LINE["f_away"], True)) == [])
check("no access at the line, no rule", M.counter_rules(c, "f_ctr", ssa, (99, True)) == [])
check("no IR, no fault, no function: no rule",
      M.counter_rules(c, "f_ctr", "", (2, True)) == [] and M.counter_rules(c, "f_ctr", ssa, None) == []
      and M.counter_rules(c, "f_none", ssa, (2, True)) == [])
check("the call leaves the plan's PoC-placed record and the PoC source alone",
      M._POC_PLACED == [] and M.POC_SOURCE is None)

print("\n[plan_for: the agent's plan takes the bounds of the locations it names]")
check("counter_rules is a carried key", "counter_rules" in DG.CARRIED)
check("carry records it",
      DG.carry(c, {"layout": "OWN", "counter_rules": rules, "leaves": [1]}).get("counter_rules") == rules)
plan = DG.plan_for(c, [(0, 0), (0, 1)], 2, {"counter_rules": rules})
check("a plan naming the counter's bytes bounds it", plan.get("count_bounds") == [RULE], str(plan.get("count_bounds")))
check("a plan naming one of its bytes does too",
      DG.plan_for(c, [(0, 3)], 1, {"counter_rules": rules}).get("count_bounds") == [RULE])
check("a plan that does not name it takes no bound",
      "count_bounds" not in DG.plan_for(c, [(0, 4)], 1, {"counter_rules": rules}))
check("nor a plan on a base without the key", "count_bounds" not in DG.plan_for(c, [(0, 0)], 1, {"layout": "OWN"}))
have = {"region": 0, "off": 0, "width": 4, "max": 1, "rule": "count"}
check("a location the analysis already bounded keeps that one bound",
      DG.plan_for(c, [(0, 0)], 1, {"counter_rules": rules, "count_bounds": [have]}).get("count_bounds") == [have])
cur = {"region": 0, "off": 8, "width": 4, "max": 28, "rule": "cursor"}
both = DG.plan_for(c, [(0, 0), (0, 8)], 2, {"counter_rules": rules, "cursor_rules": [cur]}).get("count_bounds")
check("a cursor bound stays beside it", both == [cur, RULE], str(both))
shutil.rmtree(d, ignore_errors=True)
print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
