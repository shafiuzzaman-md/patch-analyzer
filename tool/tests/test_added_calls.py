#!/usr/bin/env python3
"""test_added_calls.py -- a call only the candidate makes is modelled on the patch side.

A candidate may add a call to a noreturn function the target's closure stands in for, or to a
callee the program defines. The model, in order:
 (i)   a callee the program defines is compiled into the candidate;
 (ii)  a noreturn one (on the callee, or on the name the candidate wrote where the closure
       renames it) ends the candidate's run as an error exit; the vulnerable version then runs
       from the same pre-state: PATCH_VERIFIED where it exits only where the vulnerable version
       violates M, divergent where the vulnerable version returns normally;
 (iii) otherwise the agent's stub (a canned reply through VP_AGENT), marked agent_stub.
M, the entry point and the vulnerable side are unchanged.

KLEE and clang-14 (the image); skipped without KLEE. Ends with ALL TESTS PASSED.
"""
import json, os, sys, tempfile
# The per-candidate harness, the havoc stubs and native enumeration are the defaults; this test checks
# its mechanism without them (toys have no own PoC run): the shared harness, zero stubs, KLEE
os.environ.setdefault("VP_CANDIDATE_HARNESS", "shared")
os.environ.setdefault("VP_STUB_MODE", "off")
os.environ.setdefault("VP_ENUM_NATIVE", "0")
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")     # the target these checks are written against
os.environ.setdefault("VP_HARNESS", "reference")   # never spend agent rounds in a test
os.environ["VP_SINK_OBJECT"] = "1"
os.environ.pop("VP_NO_AGENT", None)
import targetspec, engine, classify as C                                         # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

# the program's header: fail() is noreturn, clamp_depth() is defined in the project's util.c,
# depth_limit() is defined nowhere
LIB = r'''#ifndef LIB_H
#define LIB_H
#include <stdarg.h>
__attribute__((noreturn)) void fail(int code);
__attribute__((noreturn)) void die(int code);
int clamp_depth(int n);
int depth_limit(void);
int log_err(int code, const char *fmt, ...);
#endif
'''
# the target's closure: fail() reports to a stand-in and leaves the frame
CLOSURE = r'''/* closure.h */
#define fail fail_unwinding
#include "lib.h"
#undef fail
void h_fail(int code);
#define fail(code) do { h_fail(code); return -1; } while (0)
'''
UTIL = r'''#include <stdarg.h>
#include "lib.h"
int clamp_depth(int n) { return n > 3 ? 3 : n; }
int log_err(int code, const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	va_end(ap);
	return code;
}
'''
VUL = r'''#include "closure.h"
#include "lib.h"
/* four slots; the depth is not checked */
int push(int *slots, int n)
{
	slots[n] = 1;
	return n + 1;
}
'''
FIX = {
    "exit_ok.c": VUL.replace("\tslots[n] = 1;", "\tif (n >= 4)\n\t\tdie(1);\n\tslots[n] = 1;"),
    "exit_early.c": VUL.replace("\tslots[n] = 1;", "\tif (n >= 2)\n\t\tdie(1);\n\tslots[n] = 1;"),
    "throw_ok.c": VUL.replace("\tslots[n] = 1;", "\tif (n >= 4)\n\t\tfail(1);\n\tslots[n] = 1;"),
    "defined_ok.c": VUL.replace("\tslots[n] = 1;\n\treturn n + 1;",
                                "\tint m = clamp_depth(n);\n\tslots[m] = 1;\n\treturn m == n ? n + 1 : -1;"),
    "defined_va.c": VUL.replace("\tslots[n] = 1;", "\tif (n >= 4)\n\t\treturn log_err(-1, \"too deep %d\", n);\n\tslots[n] = 1;"),
    "stub_ok.c": VUL.replace("\tslots[n] = 1;", "\tif (n >= depth_limit())\n\t\treturn -1;\n\tslots[n] = 1;"),
}
HARNESS = r'''#include "vp_harness.h"
#define VP_INPUT_LAYOUT VP_INPUT_OWN
int push(int *slots, int n);
static int *h_slots;
static const unsigned char *h_in;
void vp_harness_setup(void)
{
	h_slots = (int *)vp_sink_object();	/* the four slots */
	h_in = (const unsigned char *)vp_input();
}
int vp_harness_call(void)
{
	return push(h_slots, h_in[0] & 7);
}
'''

print("[a fault of the vulnerable version run from the exit hook, above the candidate's frame]")
stack = "\n".join(f"\t#{i:09d} in {f}(...) at x.c:{i}" for i, f in enumerate(
    ["push_vul", "vp__frontier_diff", "vp_frontier", "vpex__die", "push_patched", "push", "main"]))
err = f"Error: memory error: out of bound pointer\nFile: x.c\nLine: 1\nStack:\n{stack}\n"
p, where = engine.attribute_error(err, [], "push", "t", "ptr")
check("the innermost of the two frames died: the vulnerable version's", where == "vulnerable", where)
stack2 = stack.replace("push_vul", "TMP").replace("push_patched", "push_vul").replace("TMP", "push_patched")
check("and the candidate's where its frame is the innermost",
      engine.attribute_error(f"Error: x\nStack:\n{stack2}\n", [], "push", "t", "ptr")[1] == "candidate")

if not os.path.exists(L.klee()):
    print(f"SKIPPED: no KLEE at {L.klee()}")
    sys.exit(1 if fails else 0)

tmp = tempfile.mkdtemp(prefix="vp_addedcalls_")      # the work stays (nothing is deleted)
d = os.path.join(tmp, "addcall")
os.makedirs(os.path.join(d, "tree", "proj", "src"))
files = {"lib.h": LIB, "closure.h": CLOSURE, "vul.c": VUL, "noop.c": VUL, "harness.c": HARNESS,
         os.path.join("tree", "proj", "src", "util.c"): UTIL,
         os.path.join("tree", "proj", "src", "push.c"): VUL}
files.update(FIX)
for name, text in files.items():
    with open(os.path.join(d, name), "w") as fh:
        fh.write(text)
with open(os.path.join(tmp, "addcall.json"), "w") as fh:     # the 16-byte object is the four slots
    json.dump({"name": "addcall", "function": "push", "ret": "int",
               "params": [["int *", "a_slots"], ["int", "a_n"]], "sink_arg": 0, "dir": "addcall",
               "source": "tree", "source_file": "proj/src/push.c",
               "environment": {"sink": {"size": 16}}}, fh)
target = targetspec.load_targets(tmp)["addcall"]
REPLY = os.path.join(tmp, "reply.txt")
with open(REPLY, "w") as fh:
    fh.write("The limit is the number of slots.\n```c\nint depth_limit(void) { return 4; }\n```\n")


def judge(cand):
    """(path classes, decision, build facts) for one candidate over the 1-byte domain."""
    work = os.path.join(tmp, target.name + "_" + cand[:-2])
    linked, info = engine.build_diff(target, target.path("harness.c"), target.path(cand), 1, work)
    facts, paths, notes = engine.run_klee(linked, os.path.join(work, "kleeout"),
                                          max_time=120, fn=target.function)
    classes = {}
    for p in paths:
        n = C.CLASS_NAME[C.classify(p)]
        classes[n] = classes.get(n, 0) + 1
    v = C.decide(paths, violation_present=any(p.viol_v for p in paths),
                 exploration_completed=facts["exploration_completed"],
                 path_loss=facts["path_loss"] or bool(notes["unattributed"]),
                 blocked=engine.blocking_signals(info, notes, False))
    print(f"    {cand}: {classes}")
    return classes, (v.signal if isinstance(v, C.Feedback) else v.label), info


print("[the unchanged program still crashes]")
cls, got, _ = judge("noop.c")
check("noop: STILL CRASHES", got == C.STILL_CRASHES, f"{got} {cls}")

print("\n[(ii) a noreturn callee the candidate adds: an error exit]")
cls, got, info = judge("exit_ok.c")
check("die is modelled as an exit, not an unobserved call",
      (info.get("added_calls") or {}).get("exit") == ["die"] and not info["calls_added"],
      f"{info.get('added_calls')} {info['calls_added']}")
check("it exits only where the vulnerable version violates M: PATCH_VERIFIED",
      got == C.PATCH_VERIFIED, f"{got} {cls}")
check("no path is unattributed (the vulnerable version's fault under the exit is its own)",
      "unexplained_difference" not in cls and cls.get("crash_removed", 0) >= 1, str(cls))
cls, got, info = judge("exit_early.c")
check("it exits where the vulnerable version returns normally: divergent",
      got == C.FIXES_BUT_CHANGES and cls.get("effects_differ", 0) >= 1, f"{got} {cls}")

print("\n[(ii) at F's own new call to a noreturn callee the file already calls elsewhere]")
d2 = os.path.join(tmp, "addcall2")
os.makedirs(d2)
VUL2 = VUL + "\nint check_or_die(int v)\n{\n\tif (v < 0)\n\t\tdie(2);\n\treturn v;\n}\n"
for name, text in {"lib.h": LIB, "closure.h": CLOSURE, "vul.c": VUL2, "harness.c": HARNESS,
                   "exit_ok.c": FIX["exit_ok.c"] + VUL2[len(VUL):]}.items():
    with open(os.path.join(d2, name), "w") as fh:
        fh.write(text)
with open(os.path.join(tmp, "addcall2.json"), "w") as fh:
    json.dump({"name": "addcall2", "function": "push", "ret": "int",
               "params": [["int *", "a_slots"], ["int", "a_n"]], "sink_arg": 0, "dir": "addcall2",
               "environment": {"sink": {"size": 16}}}, fh)
target2 = targetspec.load_targets(tmp)["addcall2"]
target, target1 = target2, target
cls, got, info = judge("exit_ok.c")
target = target1
check("die, which check_or_die calls in both versions, is an exit at push's own call",
      (info.get("added_calls") or {}).get("exit_local") == ["die"], f"{info.get('added_calls')}")
check("PATCH_VERIFIED", got == C.PATCH_VERIFIED, f"{got} {cls}")

print("\n[(ii) through the closure: the stand-in of a noreturn program function]")
cls, got, info = judge("throw_ok.c")
check("h_fail is read as the noreturn fail the candidate wrote",
      (info.get("added_calls") or {}).get("exit") == ["h_fail"] and not info["calls_added"],
      f"{info.get('added_calls')} {info['calls_added']}")
check("PATCH_VERIFIED", got == C.PATCH_VERIFIED, f"{got} {cls}")

print("\n[(i) a callee the program defines: compiled in]")
cls, got, info = judge("defined_ok.c")
check("clamp_depth's definition is compiled into the candidate",
      (info.get("added_calls") or {}).get("defined") == ["clamp_depth"] and not info["calls_added"]
      and info.get("candidate_c") and "int clamp_depth(int n)" in open(info["candidate_c"]).read(),
      f"{info.get('added_calls')} {info['calls_added']}")
check("PATCH_VERIFIED", got == C.PATCH_VERIFIED, f"{got} {cls}")
cls, got, info = judge("defined_va.c")
check("a variadic definition's own va_start/va_end are not escapes of the candidate",
      (info.get("added_calls") or {}).get("defined") == ["log_err"] and not info["calls_added"]
      and not info["escapes_c"], f"{info.get('added_calls')} {info['calls_added']} {info.get('escapes_c')}")
check("PATCH_VERIFIED", got == C.PATCH_VERIFIED, f"{got} {cls}")
check("the vulnerable module is untouched", "clamp_depth" not in open(target.path("vul.c")).read())

print("\n[(iii) neither: the agent's stub, this candidate only]")
os.environ["VP_NO_AGENT"] = "1"
cls, got, info = judge("stub_ok.c")
check("with the agent off it stays CALL_NOT_OBSERVED, with the cause",
      got == "CALL_NOT_OBSERVED" and any("VP_NO_AGENT" in w for _n, w in (info.get("added_calls") or {}).get("unmodelled") or []),
      f"{got} {info.get('added_calls')}")
del os.environ["VP_NO_AGENT"]
os.environ["VP_AGENT"] = f"cat {REPLY}"
cls, got, info = judge("stub_ok.c")
check("the canned stub stands in for depth_limit, marked agent_stub",
      (info.get("added_calls") or {}).get("agent_stub") == ["depth_limit"] and not info["calls_added"],
      f"{info.get('added_calls')} {info['calls_added']}")
check("PATCH_VERIFIED", got == C.PATCH_VERIFIED, f"{got} {cls}")

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
