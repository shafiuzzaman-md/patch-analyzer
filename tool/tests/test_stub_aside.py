#!/usr/bin/env python3
"""test_stub_aside.py -- a violation the candidate has only under a stub is set aside under enforce.

A path whose witness M does not fail on, once a stubbed callee's own code replaces the stub, leaves the classes
and is counted in its own cell outside V and R. Checked here: which paths leave and which stay, what is recorded,
the transcript line, the cell and its place in the count, and that nothing changes unless enforce is selected.
The native replays are not run here; the count itself runs where the interpreter has z3. Ends with ALL TESTS PASSED."""
import contextlib, inspect, io, os, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"),
                os.path.join(SRC, "differential_analysis"), os.path.join(SRC, "patch_impact_analysis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
import classify as C                                                    # noqa: E402
import stub_validation as V                                             # noqa: E402
import stub_aside as A                                                  # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:500]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


def path(stem, viol_p, viol_v=False):
    return C.Path(hit=True, viol_v=viol_v, viol_p=viol_p, eq=False, ktest=stem)


print("[which paths are set aside]")
paths = [path("t1", True), path("t2", True, viol_v=True), path("t3", True), path("t4", True), path("t5", False),
         path("t6", True)]
LINE = {"t1": "in=01", "t2": "in=02", "t3": "in=03", "t4": "in=04", "t5": "in=05"}   # t6's witness does not read
asked = []


def fake_check(lines, detail):
    asked.append(list(lines))
    detail["in=01"] = (V.INCONSISTENT, ["select_file"])
    detail["in=02"] = (V.INCONSISTENT, ["select_file", "get_acl"])
    detail["in=03"] = (V.CONSISTENT, [])
    detail["in=04"] = (V.UNCHECKED, [])
    return {"mode": "enforce", "witnesses": len(lines)}


kept, rec = A.set_aside(paths, LINE.get, fake_check)
check("only the candidate's violating paths with a readable witness are checked",
      asked == [["in=01", "in=02", "in=03", "in=04"]], asked)
check("an inconsistent path leaves the classes", [p.ktest for p in kept] == ["t3", "t4", "t5", "t6"], kept)
check("a consistent, an unchecked and an unread path stay violations",
      all(p.viol_p for p in kept if p.ktest in ("t3", "t4", "t6")))
check("the set-aside paths are listed", A.ASIDE == ["t1", "t2"], A.ASIDE)
check("each with the callees whose own code ends its violation",
      A.BY == {"t1": ["select_file"], "t2": ["get_acl", "select_file"]}, A.BY)
check("the vulnerable version's violation on a set-aside path is remembered", A.VIOL_V[0] is True)
check("the record is the validation's", rec == {"mode": "enforce", "witnesses": 4}, rec)
line = A.report()
check("the transcript line counts the paths and names the callees",
      len(line) == 1 and "2 path(s)" in line[0] and "get_acl, select_file" in line[0]
      and "neither V nor R" in line[0], line)

print("[nothing to set aside]")
asked.clear()
kept, rec = A.set_aside([path("t5", False)], LINE.get, fake_check)
check("no violating path: the validation is not run", asked == [] and rec is None and len(kept) == 1)
check("and the lists are empty", A.ASIDE == [] and A.BY == {} and A.VIOL_V[0] is False and A.report() == [])
kept, rec = A.set_aside([path("t3", True)], LINE.get, fake_check)
check("no inconsistent witness: every path stays", [p.ktest for p in kept] == ["t3"] and A.ASIDE == [])

print("[the validation reports per witness]")
sig = inspect.signature(V.check).parameters
check("check takes the per-witness detail and a cap", "detail" in sig and "cap" in sig
      and sig["detail"].default is None and sig["cap"].default is None, list(sig))

print("[only enforce sets aside]")
run_src = open(os.path.join(SRC, "differential_analysis", "run.py")).read()
fn = run_src[run_src.index("def set_aside_stub_paths(paths):"):run_src.index("_held = None")]
check("the run leaves the paths as they are unless enforce is selected",
      'if stub_validation.mode() != "enforce":\n        return paths' in fn)
check("the handoff names the paths only where some were set aside",
      '"stub_inconsistent_paths": sorted(stub_aside.ASIDE)' in run_src and "if stub_aside.ASIDE else {})" in run_src)
check("a run with set-aside paths is not exhaustive", "or bool(stub_aside.ASIDE))" in run_src)

print("[the cell]")
count_src = open(os.path.join(SRC, "patch_impact_analysis", "count.py")).read()
check("the count reads the set-aside paths from the handoff and leaves them out of R",
      'handoff.get("stub_inconsistent_paths")' in count_src and "per[STUB] += n" in count_src
      and "- per.get(STUB, 0)" in count_src)
check("the machine line names the cell only where it holds inputs",
      '(f" {STUB}={per[STUB]}" if per.get(STUB) else "")' in count_src)
try:
    import z3                                                           # noqa: F401
    HAVE_COUNTER = True
except ImportError:
    HAVE_COUNTER = False
    print("  (no z3 in this interpreter: the count itself is checked under the counting interpreter)")
check("the cell is in the worst-cell order, after the divergent inputs and before the removed crashes",
      'STUB = "stub_inconsistent"' in count_src
      and '"divergent", "environment_incomplete", "stub_inconsistent",' in count_src)
if HAVE_COUNTER:
    import count                                                        # noqa: E402
    W = count.WORST_ORDER
    check("the order holds in the loaded module",
          W.index("divergent") < W.index(count.STUB) < W.index("removed"), W)
    d = tempfile.mkdtemp(prefix="vp_test_stub_aside_", dir=os.environ.get("TMPDIR"))
    HEAD = "(set-logic QF_AUFBV )\n(declare-fun vp_input () (Array (_ BitVec 32) (_ BitVec 8) ) )\n"
    for stem, cond in (("test000001", "(bvult (select vp_input (_ bv0 32) ) (_ bv16 8) )"),
                       ("test000002", "(and (bvuge (select vp_input (_ bv0 32) ) (_ bv16 8) ) "
                                      "(bvult (select vp_input (_ bv0 32) ) (_ bv64 8) ) )"),
                       ("test000003", "(bvuge (select vp_input (_ bv0 32) ) (_ bv64 8) )")):
        open(os.path.join(d, stem + ".smt2"), "w").write(HEAD + f"(assert {cond} )\n(check-sat)\n(exit)\n")
    arrays = {"vp_input": 1, "vp_rec": 12, "vp_win": 12}
    count.PATH_DEPENDENT = set()
    base = {"verdict": {"completeness": "PARTIAL"}, "domain": 256,
            "paths": [{"ktest": "test000001", "class": "crash_removed"},
                      {"ktest": "test000003", "class": "effects_agree"}]}
    per, fb, unk, _u, _e = count.impact(d, arrays, dict(base, stub_inconsistent_paths=["test000002"]))
    check("the set-aside paths are counted into their own cell", per and per.get(count.STUB) == 48, per)
    check("and into no other", per and per.get("introduced") == 0 and per.get("remaining") == 0, per)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        count.report(per, 256, 0, "ganak")
    out = buf.getvalue()
    check("R leaves them out", "of the 192 input(s) that do not crash" in out, out[-900:])
    check("the machine line names the cell", "stub_inconsistent=48" in out, out[-400:])
    per0, fb0, _k, _u, _e = count.impact(d, arrays, dict(base, paths=base["paths"] + [
        {"ktest": "test000002", "class": "effects_agree"}]))
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        count.report(per0, 256, 0, "ganak")
    check("a count without such paths prints the line as before", "stub_inconsistent" not in buf.getvalue(),
          buf.getvalue()[-300:])
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
