#!/usr/bin/env python3
"""test_synthesis_agent_feedback.py -- what the synthesis agent is told.

1. A VP_STUB_PLAN entry wrapped over comment lines keeps every key.
2. Input code past the task's N is reported as never running.
3. The undo log's reasons for unsound paths reach HARNESS_UNSOUND's detail.
4. The BUILD line tells replayed functions from zero stand-ins.
5. A new object inside a carved block is written whole up to the block's end, read off the source.

Ends with ALL TESTS PASSED.
"""
import inspect, os, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
sys.path.insert(0, os.path.join(SRC, "contract_synthesis"))
import harness_check as hc, engine, klee_feedback as kf, materialize      # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

print("[1. a wrapped plan entry]")
text = ("/* VP_STUB_PLAN\n * pixGetData: influences=vulnerability (the data pointer); preserves=\n"
        " *   symbolic; constraint=recorded {vp_rr_reg[1]+0} (recorded_calls: pixGetData #0 at tiffio.c:554,\n"
        " *   the data block); how=recorded value\n"
        " * pixCreate: influences=functionality; preserves=symbolic; constraint=type (any 8-byte pointer value,\n"
        " *   never null); how=x\n */\n")
p = hc.stub_plan(text)
check("both entries parsed", set(p) == {"pixGetData", "pixCreate"}, str(p))
check("the wrapped constraint is kept", (p.get("pixGetData") or {}).get("constraint", "").startswith("recorded {vp_rr_reg[1]+0}"),
      str(p.get("pixGetData")))
check("preserves joins its next line", (p.get("pixGetData") or {}).get("preserves") == "symbolic")
check("a value with a comma runs to its next key", (p.get("pixCreate") or {}).get("constraint") ==
      "type (any 8-byte pointer value, never null)", str(p.get("pixCreate")))
check("an unwrapped plan reads as before", hc.stub_plan(
    "/* VP_STUB_PLAN\n get_len: influences=functionality; preserves=symbolic; constraint=recorded {7}; how=x\n*/\n")
      == {"get_len": {"influences": "functionality", "preserves": "symbolic", "constraint": "recorded {7}", "how": "x"}})

print("[2. input code past N]")
h = ("#ifndef VP_N\n#define VP_N 16\n#endif\n"
     "if (vp_input_size() > 3) x = vp_in[3];\nif (vp_input_size() > 4) y = vp_in[4];\n")
f = hc.dead_input_reads(h, 4)
check("a guard past N is reported", len(f) == 1 and "vp_input_size() > 4" in f[0] and f[0].startswith("DOMAIN"), str(f))
check("a guard inside N is not", hc.dead_input_reads("if (vp_input_size() > 3) x = 1;", 4) == [])
check(">= counts its bound", len(hc.dead_input_reads("if (vp_input_size() >= 5) x = 1;", 4)) == 1
      and hc.dead_input_reads("if (vp_input_size() >= 4) x = 1;", 4) == [])
check("an index past N is reported", len(hc.dead_input_reads("x = vp_input()[6];", 4)) == 1)
check("a commented guard is not", hc.dead_input_reads("/* if (vp_input_size() > 9) */", 4) == [])

print("[3. the unsound reasons]")
d = tempfile.mkdtemp(prefix="vp_test_synthesis_agent_feedback_")
with open(os.path.join(d, "warnings.txt"), "w") as fh:
    fh.write("KLEE: WARNING: vp__mark_unsound: store outside the registered pre-state\n"
             "KLEE: WARNING: vp__mark_unsound: store outside the registered pre-state\n"
             "KLEE: WARNING: vp__mark_unsound: undo log overflow\n"
             "KLEE: WARNING: something else\n")
why = engine.unsound_reasons(d)
check("each reason counted", why == {"store outside the registered pre-state": (2, []), "undo log overflow": (1, [])},
      str(why))
det = engine.unsound_detail({"unsound_why": why})
check("the detail names them", "store outside the registered pre-state on 2 path(s)" in det
      and "undo log overflow on 1 path(s)" in det, det)
check("no reasons, the bare detail", engine.unsound_detail({}) == "the runtime could not restore the pre-state")
rt = open(os.path.join(SRC, "runtime", "vp_undolog.c")).read()
check("the runtime warns with the reason under KLEE", "klee_warning(why);" in rt)

print("[4. replayed functions in the BUILD line]")
os.makedirs(os.path.join(d, "spec"), exist_ok=True)
with open(os.path.join(d, "spec", "stubs.ll"), "w") as fh:
    fh.write('define i64 @vprr__ttfReader__Byte(i8* %0) {\n  %2 = call i64 @vp_rr_ret(i32 8)\n  ret i64 %2\n}\n'
             'define i32 @helper(i32 %0) {\n  call void @vp_rr_arg(i32 0, i32 0, i64 0, i32 0)\n  ret i32 0\n}\n')
b = kf.build_facts_of(os.path.join(d, "spec", "linked.bc"), None)
check("the replayed wrapper is not a zero stand-in", b["stubbed"] == ["helper"] and b["replayed"] == ["vprr__ttfReader__Byte"],
      str(b))
src = inspect.getsource(kf.render)
check("render names the replayed ones", "replay the PoC run's recorded results" in src)

print("[5. a new object inside a carved block]")
src = inspect.getsource(materialize.replay_runtime)
check("written up to the block's end, not its first 64 bytes", "min(len(b), room)" in src)

print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
