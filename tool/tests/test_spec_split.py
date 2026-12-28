"""A candidate path the vulnerable version never ran on is split by the vulnerable version's
own run: its excluded inputs leave the domain, its violating inputs are remaining, the rest are
introduced. The split is exact, and impact() files each part in its cell."""
import json, os, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "patch_impact_analysis"))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common"))
os.environ.setdefault("VP_COUNT_TIME", "60")
try:
    import count
except SystemExit as e:                     # needs the counting interpreter
    print(f"SKIPPED: {e}")
    sys.exit(0)

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


HDR = "(set-logic QF_AUFBV)\n(declare-fun vp_input () (Array (_ BitVec 32) (_ BitVec 8)))\n"
def smt(*asserts, extra=""):
    return HDR + extra + "".join(f"(assert {a})\n" for a in asserts) + "(check-sat)\n(exit)\n"

B0 = "(select vp_input (_ bv0 32))"
tmp = tempfile.mkdtemp(prefix="vp_test_spec_split_")
out = os.path.join(tmp, "kleeout"); os.makedirs(out)
# the candidate's path: byte 0 >= 100, ended by the candidate before the vulnerable version ran
with open(os.path.join(out, "cand.smt2"), "w") as fh:
    fh.write(smt(f"(bvuge {B0} (_ bv100 8))",
                 extra="(declare-fun vp_rec () (Array (_ BitVec 32) (_ BitVec 8)))\n"))
cov = "(declare-fun vp_cov () (Array (_ BitVec 32) (_ BitVec 8)))\n"
split = {"complete": True,
         # the vulnerable version excludes byte 0 >= 200 (with a coverage array of its own)
         "excluded": [smt(f"(bvuge {B0} (_ bv200 8))", "(= (select vp_cov (_ bv3 32)) (_ bv1 8))", extra=cov)],
         # and violates M on 150..199
         "violating": [smt(f"(bvuge {B0} (_ bv150 8))", f"(bvult {B0} (_ bv200 8))")]}
arrays = {"vp_input": 1, "vp_rec": 12}

n, _ = count.count_path(os.path.join(out, "cand.smt2"), arrays)
check("the candidate path holds 156 inputs", n == 156, str(n))
parts = count.split_by_spec(os.path.join(out, "cand.smt2"), n, split, arrays)
check("56 excluded, 50 remaining, 50 introduced",
      parts == {"excluded": 56, "remaining": 50, "introduced": 50}, str(parts))

handoff = {"verdict": {"verdict": "STILL CRASHES", "completeness": "EXHAUSTIVE"},
           "domain": 100, "space": 256, "spec_split": split,
           "paths": [{"ktest": "cand", "class": "candidate_violates_bound",
                      "regression": False, "v_ran": False}]}
per, fb, unknown, unmeasured, _ = count.impact(out, arrays, handoff)
check("impact files the parts in their cells",
      per is not None and per["remaining"] == 50 and per["introduced"] == 50, str(per))
check("nothing is left unmeasured", unmeasured == 0, str(unmeasured))

handoff["spec_split"] = dict(split, complete=False)
handoff["domain"] = 156                     # the fallback keeps every input of the path
per, fb, unknown, unmeasured, _ = count.impact(out, arrays, handoff)
check("an incomplete split falls back to the old reading (remaining, unmeasured)",
      per is not None and per["remaining"] == 156 and unmeasured == 156, f"{per} {unmeasured}")

print("ALL TESTS PASSED" if not fails else f"{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
