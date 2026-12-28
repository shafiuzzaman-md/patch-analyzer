#!/usr/bin/env python3
"""test_candidate_macro_expanded.py -- a macro the candidate uses is expanded, not stubbed as an added call.

A candidate may use macros (LWS_ARRAY_SIZE, assert) from a header the target's closure stands in for,
so each use would be a call to an undeclared function and take a havoc stub.
place_macros puts the program's definition (the header
the module includes by name first) or the C library header's include ahead of a copy of the candidate,
patch side only; what the expansion calls is modelled as any added call.

clang-14; the verdict checks need KLEE and are skipped without it. Ends with ALL TESTS PASSED.
"""
import json, os, sys, tempfile
os.environ.setdefault("VP_CANDIDATE_HARNESS", "shared")
os.environ.setdefault("VP_STUB_MODE", "off")
os.environ.setdefault("VP_ENUM_NATIVE", "0")
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
os.environ["VP_SINK_OBJECT"] = "1"
os.environ["VP_NO_AGENT"] = "1"
import targetspec, engine, classify as C, added_calls as AC                      # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

# the program's header: the closure stands in for it by defining its guard
PRIV = r'''#ifndef PRIV_H
#define PRIV_H
#define SLOTS_OF(a) \
	(sizeof(a) / sizeof((a)[0]))
#endif
'''
OTHER = "#define SLOTS_OF(a) 1024\n"          # a header the module does not include
CLOSURE = "/* closure.h: stands in for priv.h */\n#define PRIV_H\n"
VUL = r'''#include "closure.h"
#include <priv.h>
/* four slots; the depth is not checked */
int push(int *slots, int n)
{
	slots[n] = 1;
	return n + 1;
}
'''
FIX = {
    "macro_ok.c": VUL.replace("\tslots[n] = 1;", "\tint probe[4];\n\tif ((unsigned)n >= SLOTS_OF(probe))\n\t\treturn -1;\n\tslots[n] = 1;"),
    "assert_ok.c": VUL.replace("\tslots[n] = 1;", "\tassert(n < 4);\n\tslots[n] = 1;"),
    "undeclared.c": VUL.replace("\tslots[n] = 1;", "\tif (n >= slot_limit())\n\t\treturn -1;\n\tslots[n] = 1;"),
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

print("[the definition of a function-like macro, with its continuation lines]")
got = AC._macro_def(PRIV, "SLOTS_OF")
check("the definition and its line", got == ("#define SLOTS_OF(a) \\\n\t(sizeof(a) / sizeof((a)[0]))\n", 3), str(got))
check("an object-like macro is not one", AC._macro_def("#define SLOTS_OF 4\n", "SLOTS_OF") is None)
check("a longer name is not it", AC._macro_def("#define SLOTS_OF_X(a) 1\n", "SLOTS_OF") is None)

tmp = tempfile.mkdtemp(prefix="vp_candidate_macro_expanded_")           # the work stays (nothing is deleted)
d = os.path.join(tmp, "macro")
os.makedirs(os.path.join(d, "tree", "proj", "src"))
files = {"closure.h": CLOSURE, "vul.c": VUL, "noop.c": VUL, "harness.c": HARNESS,
         os.path.join("tree", "proj", "src", "priv.h"): PRIV,
         os.path.join("tree", "proj", "src", "other.h"): OTHER,
         os.path.join("tree", "proj", "src", "push.c"): VUL}
files.update(FIX)
for name, text in files.items():
    with open(os.path.join(d, name), "w") as fh:
        fh.write(text)
with open(os.path.join(tmp, "macro.json"), "w") as fh:        # the 16-byte object is the four slots
    json.dump({"name": "macro", "function": "push", "ret": "int",
               "params": [["int *", "a_slots"], ["int", "a_n"]], "sink_arg": 0, "dir": "macro",
               "source": "tree", "source_file": "proj/src/push.c", "include_dirs": ["proj/src"],
               "environment": {"sink": {"size": 16}}}, fh)
target = targetspec.load_targets(tmp)["macro"]
work = os.path.join(tmp, "plain")
os.makedirs(work)
vul_ll = AC.emit(target, target.path("vul.c"), os.path.join(work, "vul.ll"))


def placed(cand):
    w = os.path.join(work, cand[:-2])
    os.makedirs(w, exist_ok=True)
    ll = AC.emit(target, target.path(cand), os.path.join(w, "cnd.ll"))
    return ll, AC.place_macros(target, vul_ll, target.path(cand), ll, w)


print("\n[a macro of the program the closure does not carry]")
ll, (src, ll2, got) = placed("macro_ok.c")
check("its use is a call to an undeclared function", AC._implicit(ll, "SLOTS_OF"))
check("the definition of the header the module includes is taken, not the other header's",
      got == [("SLOTS_OF", "proj/src/priv.h:3")], str(got))
check("it is placed ahead of a copy, and the call is gone",
      src != target.path("macro_ok.c") and open(src).read().startswith(AC.MACRO_MARK + "\n#define SLOTS_OF(a) \\\n")
      and "SLOTS_OF" not in (AC._called(ll2) | AC._called_cast(ll2)), src)
check("the copy's lines are the candidate's", f'#line 1 "{os.path.abspath(target.path("macro_ok.c"))}"\n' + FIX["macro_ok.c"]
      in open(src).read())
check("the candidate and the vulnerable module are untouched",
      open(target.path("macro_ok.c")).read() == FIX["macro_ok.c"] and open(target.path("vul.c")).read() == VUL)

print("\n[a macro of the C library]")
ll, (src, ll2, got) = placed("assert_ok.c")
check("assert is the library header's", got == [("assert", "<assert.h>")], str(got))
check("what it expands to is an added call of its own, noreturn",
      AC.added_callees(vul_ll, ll2) == ["__assert_fail"] and AC.noreturn_in_ir(ll2, "__assert_fail"),
      str(AC.added_callees(vul_ll, ll2)))
src, facts = AC.model(target, vul_ll, target.path("assert_ok.c"), ll, os.path.join(work, "assert_ok"))
check("the model: the macro placed, the expansion's callee an error exit",
      facts.get("macro") == [("assert", "<assert.h>")] and facts.get("exit") == ["__assert_fail"]
      and src != target.path("assert_ok.c"), str(facts))

print("\n[a callee that is no macro, and a candidate with none]")
ll, (src, ll2, got) = placed("undeclared.c")
check("nothing is placed and the candidate is compiled as it is",
      got == [] and src == target.path("undeclared.c") and ll2 == ll, str(got))
ll, (src, ll2, got) = placed("noop.c")
check("the unchanged program: nothing placed", got == [] and src == target.path("noop.c"))

if not os.path.exists(L.klee()):
    print(f"SKIPPED: no KLEE at {L.klee()}")
    print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
    sys.exit(1 if fails else 0)


def judge(cand):
    """(path classes, decision, build facts) for one candidate over the 1-byte domain."""
    w = os.path.join(tmp, target.name + "_" + cand[:-2])
    linked, info = engine.build_diff(target, target.path("harness.c"), target.path(cand), 1, w)
    facts, paths, notes = engine.run_klee(linked, os.path.join(w, "kleeout"), max_time=120, fn=target.function)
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


print("\n[the verdicts]")
cls, got, _ = judge("noop.c")
check("noop: STILL CRASHES", got == C.STILL_CRASHES, f"{got} {cls}")
cls, got, info = judge("macro_ok.c")
a = info.get("added_calls") or {}
check("the macro is recorded, no call is added and nothing is stubbed",
      a.get("macro") == [("SLOTS_OF", "proj/src/priv.h:3")] and not info["calls_added"]
      and not a.get("havoc") and not a.get("agent_stub") and not a.get("unmodelled"), f"{a} {info['calls_added']}")
check("the bound the macro gives decides the fix: PATCH_VERIFIED", got == C.PATCH_VERIFIED, f"{got} {cls}")
cls, got, info = judge("assert_ok.c")
a = info.get("added_calls") or {}
check("assert: the macro placed, its failure an error exit",
      a.get("macro") == [("assert", "<assert.h>")] and a.get("exit") == ["__assert_fail"] and not info["calls_added"],
      f"{a} {info['calls_added']}")
check("it exits only where the vulnerable version violates M: PATCH_VERIFIED", got == C.PATCH_VERIFIED, f"{got} {cls}")

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
