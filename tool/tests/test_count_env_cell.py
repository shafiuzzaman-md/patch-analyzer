#!/usr/bin/env python3
"""The fallback for near-null paths off the target object (envfault.py): where no agent fixed E, their inputs are
counted into their own cell, environment_incomplete, which is in neither V nor R and never dropped. Runs under the
counting interpreter. Ends with ALL TESTS PASSED."""
import io, os, sys, tempfile, contextlib
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "patch_impact_analysis")]
os.environ.setdefault("VP_TARGET", "strntol")
import count                                                                   # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:500]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


d = tempfile.mkdtemp(prefix="vp_test_env_cell_", dir=os.environ.get("TMPDIR"))
HEAD = "(set-logic QF_AUFBV )\n(declare-fun vp_input () (Array (_ BitVec 32) (_ BitVec 8) ) )\n"
for stem, cond in (("test000001", "(bvult (select vp_input (_ bv0 32) ) (_ bv16 8) )"),
                   ("test000002", "(and (bvuge (select vp_input (_ bv0 32) ) (_ bv16 8) ) "
                                  "(bvult (select vp_input (_ bv0 32) ) (_ bv64 8) ) )"),
                   ("test000003", "(bvuge (select vp_input (_ bv0 32) ) (_ bv64 8) )")):
    open(os.path.join(d, stem + ".smt2"), "w").write(HEAD + f"(assert {cond} )\n(check-sat)\n(exit)\n")
arrays = {"vp_input": 1, "vp_rec": 12, "vp_win": 12}
count.PATH_DEPENDENT = set()
handoff = {"verdict": {"completeness": "EXHAUSTIVE"}, "domain": 256,
           "paths": [{"ktest": "test000001", "class": "crash_removed"},
                     {"ktest": "test000003", "class": "effects_agree"}],
           "env_paths": ["test000002"]}
per, fb, unk, _u, _e = count.impact(d, arrays, handoff)
check("the near-null paths are counted into their own cell", per and per.get("environment_incomplete") == 48, per)
check("the cells partition the domain", per and sum(per.values()) == 256 and fb is None, (per, fb))
buf = io.StringIO()
with contextlib.redirect_stdout(buf):
    count.report(per, 256, 0, "ganak")
out = buf.getvalue()
check("R leaves them out: of the 192 that do not crash and are not near-null, 100% behave as before",
      "of the 192 input(s) that do not crash" in out and "100.0%" in out, out[-900:])
check("the machine line names the cell", "environment_incomplete=48" in out, out[-400:])
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
