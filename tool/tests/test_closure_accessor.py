"""A closure.h stand-in that answers through a replay accessor is no escape and is a replayed callee."""
import os, sys, json, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
for d in ("common", "contract_synthesis", "differential_analysis"):
    sys.path.insert(0, os.path.join(HERE, "..", d))
import probes, stubs, engine, synthesize

FAIL = []
def check(name, ok, detail=""):
    print(("ok:   " if ok else "FAIL: ") + name + ("" if ok else f"   {detail}"))
    if not ok:
        FAIL.append(name)

CLOSURE = '''
extern unsigned long long vp_rr_ret(int c);
/* static int commented_out(void) { return 0; } */
static unsigned char rd__Byte(reader *r)
{   (void)r;
    return (unsigned char)vp_rr_ret(8);
}
static signed char rd__SByte(reader *r)
{   (void)r;
    return 0;
}
'''
LL = '''
declare i64 @vp_rr_ret(i32)
declare i64 @vp_rr_put(i32, i32)
declare i32 @ext(i32)
define internal zeroext i8 @rd__Byte(i8* %r) {
  %a = call i64 @vp_rr_ret(i32 8)
  %b = trunc i64 %a to i8
  ret i8 %b
}
define internal signext i8 @rd__SByte(i8* %r) {
  ret i8 0
}
define i32 @F(i8* %r) {
  %x = call zeroext i8 @rd__Byte(i8* %r)
  %y = call i64 @vp_rr_ret(i32 3)
  %z = call i32 @ext(i32 1)
  ret i32 0
}
define void @vpic.1(i8* %r) {
  %a = call i64 @vp_rr_ret(i32 2)
  ret void
}
'''
si = probes.closure_standins(CLOSURE)
check("closure_standins reads the defined functions", si == {"rd__Byte", "rd__SByte"}, si)
check("a commented definition is not one", "commented_out" not in si)
check("an empty closure has none", probes.closure_standins("") == frozenset())

esc0, _ = probes.module_escapes(LL)
k0 = [(k, at.split(":")[0]) for k, at in esc0]
check("without the stand-ins the accessor call in rd__Byte escapes", ("call vp_rr_ret", "rd__Byte") in k0, k0)
esc1, _ = probes.module_escapes(LL, standins=si)
k1 = [(k, at.split(":")[0]) for k, at in esc1]
check("with them it does not", ("call vp_rr_ret", "rd__Byte") not in k1, k1)
check("a module function calling the accessor still escapes", ("call vp_rr_ret", "F") in k1, k1)
check("another declared callee still escapes", ("call ext", "F") in k1, k1)
check("the dispatcher rule is unchanged", not [e for e in k1 if e[1] == "vpic.1"], k1)
check("a name outside REPLAY_ACCESSORS from a stand-in escapes",
      ("call ext", "rd__Byte") in [(k, at.split(":")[0]) for k, at in
       probes.module_escapes(LL.replace("call i64 @vp_rr_ret(i32 8)", "call i32 @ext(i32 8)"), standins=si)[0]])
for a in ("vp_rr_put", "vp_rr_count", "vp_rr_mod", "vp_rr_at", "vp_rr_past_c", "vp_rr_out", "vp_rr_left"):
    l2 = LL.replace("call i64 @vp_rr_ret(i32 8)", f"call i64 @{a}(i32 8)") + f"\ndeclare i64 @{a}(i32)\n"
    check(f"{a} from a stand-in is no escape",
          not [1 for k, at in probes.module_escapes(l2, standins=si)[0] if at.startswith("rd__Byte")])

check("standin_replays names the stand-in that answers by the replay", probes.standin_replays(LL, si) == {"rd__Byte"},
      probes.standin_replays(LL, si))
check("a stand-in returning a constant is not one", "rd__SByte" not in probes.standin_replays(LL, si))
check("F is not a stand-in", "F" not in probes.standin_replays(LL, si | {"nope"}))

class T: pass
with tempfile.TemporaryDirectory() as d:
    t = T(); t.directory = d
    check("engine.closure_standins is empty without the file", engine.closure_standins(t) == frozenset())
    open(os.path.join(d, "closure.h"), "w").write(CLOSURE)
    check("engine.closure_standins reads the task's closure.h", engine.closure_standins(t) == si)
    engine.keep_escapes(d, esc1)
    kept = json.load(open(os.path.join(d, "escapes.json")))
    check("the escape records are kept with their calling function",
          any(e["kind"] == "call ext" and e["at"].startswith("F:") for e in kept), kept)

check("the signal names the calling function", synthesize.escape_text(("call vp_rr_ret", "rd__Byte: %a = call i64 @vp_rr_ret(i32 8)"))
      == "call vp_rr_ret in rd__Byte")
check("a record without a function keeps its kind", synthesize.escape_text(("call ext", "")) == "call ext")
sig = synthesize.diagnose({"sink_object": {"enabled": True, "resolved": True}, "escapes_v": esc1}, {}, [], {})
check("diagnose carries it", sig and sig[0] == "CALL_LEAVES_MODULE" and " in F" in sig[1], sig)

import inspect, harness_check
src = inspect.getsource(harness_check._replayed)
check("C2's module-defined rule leaves a stand-in that answers by the replay to the replayed callees",
      "standin_replays" in src and "nm not in standins" in src)

print("ALL TESTS PASSED" if not FAIL else f"{len(FAIL)} FAILED: {FAIL}")
sys.exit(1 if FAIL else 0)
