#!/usr/bin/env python3
"""An integer argument of F that is an offset into a carved object is bounded at the object's size by the tool
(the offset bound rule); the agent's values=any for it is the tool's bound, not a refusal.

An offset every caller passes as a cursor has no source line that takes it from the input, so values=any for it
cannot be cited. Checked here: the recognizer (an index formed from an argument alone into the target object,
through a callee's parameter, through a loaded pointer word, into another carved region; not an index that also reads
memory, not an argument used in arithmetic only, not a PoC value outside the bound; VP_ARG_OFFSET_TARGET_ONLY); the key is
carried and plan_for keeps it; the harness emits the bound beside the argument it makes symbolic; check_range_plan takes
values=any, values=extent and no values for a bounded argument as the tool's bound and refuses values=extent elsewhere;
the values=any refusal names the alternative; unstated_ranges asks no plan line for a bounded argument; tool_bounds adds
the line a harness lacks and with_tool_bounds places it; a dropped line is refused. Needs clang-14. Ends with ALL TESTS PASSED."""
import json, os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
sys.path[:0] = [L.CONTRACT_SYNTHESIS, os.path.join(HERE, "fixtures")]
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.pop("VP_ARG_OFFSET_TARGET_ONLY", None)
import materialize as M                                                 # noqa: E402
import domain_gate as DG                                                # noqa: E402
import harness_check as HC                                              # noqa: E402
import evidence as EV                                                   # noqa: E402
import slice as vp_slice                                                # noqa: E402
import gtoy                                                             # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name + (f"   {str(detail)[:700]}" if detail and not ok else ""))
    if not ok:
        fails.append(name)


if not shutil.which("clang-14"):
    print("SKIPPED: no clang-14"); sys.exit(0)

# gtoy's carve: region 0 the 8-byte target object, region 1 a struct S {len, buf -> region 0, ext}; here F takes the
# object as buf, two integers and the struct
C = """#include "shim.h"
int helper(const unsigned char *p, int k) { return p[k]; }
int F_direct(unsigned char *buf, int off, int n, struct S *s) { return buf[off] + n; }
int F_callee(unsigned char *buf, int off, int n, struct S *s) { return helper(buf, off) + n; }
int F_struct(unsigned char *buf, int off, int n, struct S *s) { return s->buf[off]; }
int F_other(unsigned char *buf, int off, int n, struct S *s) { return ((unsigned char *)s)[n]; }
int F_none(unsigned char *buf, int off, int n, struct S *s) { return off * 2 + n; }
int F_load(unsigned char *buf, int off, int n, struct S *s) { return buf[off + s->len]; }
"""
CALLER = "int F_none(unsigned char *buf, int off, int n, struct S *s);\n" \
         "int caller(unsigned char *b, int x) { return F_none(b, x, 1, 0); }\n"
TMP = tempfile.mkdtemp(prefix="vp_test_offset_any_")
td, T = gtoy.make(TMP, name="offset_any", extra_files={"cur.c": C, "caller.c": '#include "shim.h"\n' + CALLER})
ARGS = [{"index": 0, "name": "buf", "kind": "ptr", "to_region": 0, "to_off": 0},
        {"index": 1, "name": "off", "kind": "int", "value": 3},
        {"index": 2, "name": "n", "kind": "int", "value": 5},
        {"index": 3, "name": "s", "kind": "ptr", "to_region": 1, "to_off": 0}]
d = json.load(open(os.path.join(T, "carve.json")))
d["args"], d["function"] = ARGS, "F_direct"
json.dump(d, open(os.path.join(T, "carve.json"), "w"))
subprocess.run(["clang-14", "-O0", "-g", "-S", "-emit-llvm", "-I", T, os.path.join(T, "cur.c"), "-o",
                os.path.join(TMP, "cur.ll")], check=True)
ssa = vp_slice.ssa_form(open(os.path.join(TMP, "cur.ll")).read())
c = M.Carve.load(T)
RULE = {"index": 1, "width": 4, "region": 0, "max": 8, "rule": "cursor"}
OTHER = {"index": 2, "width": 4, "region": 1, "max": 24, "rule": "cursor"}

print("[arg_offset_rules: an integer argument that is an offset into a carved object]")
r = M.arg_offset_rules(c, "F_direct", ssa)
check("an argument indexing the target object is bounded at its size", r == [RULE], r)
r = M.arg_offset_rules(c, "F_callee", ssa)
check("so is one a callee of F's module indexes the object with", r == [RULE], r)
r = M.arg_offset_rules(c, "F_struct", ssa)
check("and one indexing the object through a loaded pointer word", r == [RULE], r)
r = M.arg_offset_rules(c, "F_other", ssa)
check("an argument indexing another carved region is bounded at that region's size", r == [OTHER], r)
os.environ["VP_ARG_OFFSET_TARGET_ONLY"] = "1"
check("unless VP_ARG_OFFSET_TARGET_ONLY=1", M.arg_offset_rules(c, "F_other", ssa) == []
      and M.arg_offset_rules(c, "F_direct", ssa) == [RULE])
os.environ.pop("VP_ARG_OFFSET_TARGET_ONLY")
check("an argument used in arithmetic only is not", M.arg_offset_rules(c, "F_none", ssa) == [])
check("nor one whose index also reads memory", M.arg_offset_rules(c, "F_load", ssa) == [])
check("no IR, no rule", M.arg_offset_rules(c, "F_direct", "") == [] and M.arg_offset_rules(c, "F_absent", ssa) == [])
check("the call leaves the PoC-placed record and the PoC source alone", M._POC_PLACED == [] and M.POC_SOURCE is None)
d["args"][1]["value"] = 9
json.dump(d, open(os.path.join(T, "carve.json"), "w"))
check("an argument the PoC run holds past the object is not bounded", M.arg_offset_rules(M.Carve.load(T), "F_direct", ssa) == [])
d["args"][1]["value"] = -1
json.dump(d, open(os.path.join(T, "carve.json"), "w"))
check("nor a negative one", M.arg_offset_rules(M.Carve.load(T), "F_direct", ssa) == [])
d["args"][1]["value"] = 3
json.dump(d, open(os.path.join(T, "carve.json"), "w"))
c = M.Carve.load(T)

print("\n[the plan carries the rule and the harness holds its line]")
check("arg_offset_rules is a carried key", "arg_offset_rules" in DG.CARRIED)
check("carry records it", DG.carry(c, {"layout": "OWN", "arg_offset_rules": [RULE], "leaves": []}).get("arg_offset_rules") == [RULE])
locs = [("arg", 1, 0), ("arg", 1, 1)]
plan = DG.plan_for(c, locs, 2, {"arg_offset_rules": [RULE]})
check("a plan naming the argument keeps the rule", plan.get("arg_offset_rules") == [RULE], plan.get("arg_offset_rules"))
SIG = {"ret": "int", "params": [["unsigned char *", "a_buf"], ["int", "a_off"], ["int", "a_n"], ["struct S *", "a_s"]],
       "tags": [], "headers": []}
LINE = "klee_assume((unsigned long long)(uintptr_t)vp_a1 <= 8ULL); /* vp_domain_rule: cursor bound */"
text = M.emit_harness(c, dict(plan, n=2), "/* closure.h */\n", SIG)
check("the harness bounds the argument it makes symbolic", LINE in text, [l for l in text.split("\n") if "vp_domain_rule" in l])
check("the line follows the argument's placement", text.index("vp_a1 = (void *)(uintptr_t)vp_v; }") < text.index(LINE))
other = M.emit_harness(c, dict(DG.plan_for(c, [("arg", 2, 0)], 1, {"arg_offset_rules": [RULE]}), n=1), "/* closure.h */\n", SIG)
check("a plan that leaves the argument concrete emits no bound", LINE not in other)

print("\n[check_range_plan: values=any on a bounded argument is the tool's bound]")


class Tgt:
    function = "F_direct"
    source_file = "cur.c"
    cflags = []

    def source_tree(self):
        return T


t = Tgt()
rp = lambda body: "/* VP_RANGE_PLAN\n" + body + " */"                      # noqa: E731
f_, recs, ok = EV.check_range_plan(t, "F_direct", rp(" * off (argument 1): values=any\n"), tool_args={1: RULE})
check("values=any for the bounded argument: no failure, the tool's rule recorded, 0 to the size allowed",
      f_ == [] and recs and recs[0].get("tool_rule") == "cursor" and recs[0]["ok"] and ok.get(1) == ("range", (0, 8)), (f_, recs, ok))
f_, recs, ok = EV.check_range_plan(t, "F_direct", rp(" * off (argument 1): values=extent\n"), tool_args={1: RULE})
check("values=extent for it too", f_ == [] and ok.get(1) == ("range", (0, 8)), (f_, ok))
f_, recs, ok = EV.check_range_plan(t, "F_direct", rp(" * off (argument 1): callers=cur.c:3\n"), tool_args={1: RULE})
check("and a line with no values", f_ == [] and ok.get(1) == ("range", (0, 8)), (f_, ok))
f_, recs, ok = EV.check_range_plan(t, "F_none", rp(" * n (argument 2): values=extent\n"), tool_args={})
check("values=extent for an argument the tool sees no address from is refused, the alternative named",
      len(f_) == 1 and "forms no address of a carved object" in f_[0] and "values=any" in f_[0], f_)
f_, recs, ok = EV.check_range_plan(t, "F_none", rp(" * off (argument 1): values=any\n"), tool_args={})
check("values=any with no source for such an argument is refused as before, and the refusal names the tool's rule",
      len(f_) == 1 and "cites no source" in f_[0] and "offset into the target object" in f_[0], f_)
check("the parser reads values=extent", EV._values("extent") == ("extent", None) and EV._values(" any ") == ("any", None))

print("\n[the domain check: no plan line asked, the line added where missing, kept where present]")
DG.carry(c, {"layout": "OWN", "arg_offset_rules": [RULE], "leaves": []})
check("unstated_ranges asks no line for the bounded argument",
      HC.unstated_ranges(c, "", [("arg", 1), ("arg", 2)]) == [2], HC.unstated_ranges(c, "", [("arg", 1), ("arg", 2)]))
check("carried_arg_rules reads the record", HC.carried_arg_rules(c) == [RULE], HC.carried_arg_rules(c))
gone = text.replace("    " + LINE + "\n", "")
tb = HC.tool_bounds(c, gone, {("arg", 1)})
check("tool_bounds names the bound a harness lacks, with its line", len(tb) == 1 and tb[0]["line"].strip() == LINE, tb)
check("and none when the harness holds it", HC.tool_bounds(c, text, {("arg", 1)}) == [])
check("nor when the argument stays concrete", HC.tool_bounds(c, gone, {("arg", 2)}) == [])
placed = HC.with_tool_bounds(gone, tb)
check("with_tool_bounds places the line", LINE in placed and placed.count(LINE) == 1)
check("dropped_extent_bounds names a dropped line", len(HC.dropped_extent_bounds(text, gone)) == 1, HC.dropped_extent_bounds(text, gone))
out = HC.locked_check(text, gone, "F_direct")
check("locked_check refuses the harness without it (C3)", any(x.startswith("C3") and "vp_a1 <= 8ULL" in x for x in out), str(out)[:300])
check("and passes the unchanged one", not any("vp_a1 <= 8ULL" in x for x in HC.locked_check(text, text, "F_direct")))

shutil.rmtree(TMP, ignore_errors=True)
print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
