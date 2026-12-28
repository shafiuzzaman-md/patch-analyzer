#!/usr/bin/env python3
"""test_stand_in_static.py -- a closure stand-in that returns a pointer to its own static.

The closure is compiled into each version's module, so each version has its own copy of
the static and stores its own address. The copies pair by name like any other global of
the module, whatever the name. Were the static of an msStrdup stand-in (vp_strdup_text)
left unpaired, every stored pointer would compare as different. Two identical
versions classify every path equivalent, the unchanged program is not
MEASUREMENT_INCONSISTENT, and a fix whose check runs on every token diverges nowhere.
"""
import json, os, shutil, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")     # the target these checks are written against
os.environ.setdefault("VP_HARNESS", "reference")   # never spend agent rounds in a test
os.environ["VP_SINK_OBJECT"] = "1"                 # the module's globals are registered in this mode
import targetspec, engine, classify as C                                         # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

CLOSURE = r'''/* closure.h: arvo:52066's msStrdup stand-in, a fixed string the module owns */
static char vp_strdup_text[2] = "x";
static char *msStrdup(const char *s) { (void)s; return vp_strdup_text; }
'''
VUL = r'''#include "closure.h"
#define MAXARGS 4
/* one stored copy per token; the check lets a fifth past the four slots */
int load_args(char **args, int ntokens)
{
	int i;
	for (i = 0; i < ntokens; i++) {
		if (i > MAXARGS)
			return -1;
		args[i] = msStrdup("x");
	}
	return i;
}
'''
HARNESS = r'''#include "vp_harness.h"
#define VP_INPUT_LAYOUT VP_INPUT_OWN
#ifndef TOKENS
#define TOKENS 7
#endif
int load_args(char **args, int ntokens);
static char **h_args;
static const unsigned char *h_in;
void vp_harness_setup(void)
{
	h_args = (char **)vp_sink_object();	/* the four slots */
	h_in = (const unsigned char *)vp_input();
}
int vp_harness_call(void)
{
	return load_args(h_args, h_in[0] & TOKENS);
}
'''

if not os.path.exists(L.klee()):
    print(f"SKIPPED: no KLEE at {L.klee()}")
    sys.exit(0)

tmp = tempfile.mkdtemp(prefix="vp_standin_")
try:
    os.makedirs(os.path.join(tmp, "standin"))
    for name, text in (("closure.h", CLOSURE), ("vul.c", VUL), ("noop.c", VUL),
                       ("patched.c", VUL.replace("i > MAXARGS", "i >= MAXARGS")),
                       ("harness.c", HARNESS)):
        with open(os.path.join(tmp, "standin", name), "w") as fh:
            fh.write(text)
    with open(os.path.join(tmp, "standin.json"), "w") as fh:     # the 32-byte object is the four slots
        json.dump({"name": "standin", "function": "load_args", "ret": "int",
                   "params": [["char **", "a_args"], ["int", "a_ntokens"]], "sink_arg": 0,
                   "dir": "standin", "environment": {"sink": {"size": 32}}}, fh)
    target = targetspec.load_targets(tmp)["standin"]

    def judge(cand, tokens):
        """The path classes and the decision for one candidate over the 1-byte domain."""
        work = os.path.join(tmp, f"{cand[:-2]}{tokens}")
        linked, info = engine.build_diff(target, target.path("harness.c"), target.path(cand), 1,
                                         work, (f"TOKENS={tokens}",))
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
        return classes, (v.signal if isinstance(v, C.Feedback) else v.label)

    print("[two identical versions, every token stored inside the four slots]")
    cls, _ = judge("noop.c", 3)
    check("every path is equivalent, the stored pointers included",
          set(cls) == {"patch_not_reached"}, str(cls))

    print("\n[two identical versions, over the domain that writes past the slots]")
    cls, got = judge("noop.c", 7)
    check("no path differs where no changed block ran", "unexplained_difference" not in cls, str(cls))
    check("a path is equivalent unless both versions write past the slots",
          set(cls) == {"patch_not_reached", "candidate_violates_bound"}, str(cls))
    check("the unchanged program still crashes, and is not MEASUREMENT_INCONSISTENT",
          got == C.STILL_CRASHES, got)

    print("\n[the fix, whose check runs on every token]")
    cls, got = judge("patched.c", 7)
    check("no path diverges", "effects_differ" not in cls, str(cls))
    check("the paths that store tokens agree", cls.get("effects_agree", 0) > 0, str(cls))
    check("the fix is verified", got == C.PATCH_VERIFIED, got)
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
