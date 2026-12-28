#!/usr/bin/env python3
"""A harness's own klee_make_symbolic made while a version runs (an agent's stub of a callee filling its result at
call time; unpaired, each version draws its own value and a noop is MEASUREMENT_INCONSISTENT)
is paired between the two versions by the havoc stubs' rule (vp_havoc.c, vp_hv_harness_symbolic):
 - a noop judged on such a hand stub: no unexplained_difference;
 - a candidate that changes one branch: effects_differ only there, no unexplained difference;
 - a candidate that skips one stub call before a later one: the same classification as the tool's havoc stub of
   the same callee in the same situation (the pairing is by site and number: those paths end as unrecorded).
KLEE end to end (the image; skipped without KLEE). Ends with ALL TESTS PASSED."""
import json, os, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
os.environ["VP_SINK_OBJECT"] = "1"
os.environ["VP_NO_AGENT"] = "1"
os.environ["VP_STUB_MODE"] = "havoc"
import targetspec, engine, classify as C                                   # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


if not os.path.exists(L.klee()):
    print(f"SKIPPED: no KLEE at {L.klee()}")
    sys.exit(0)
tmp = tempfile.mkdtemp(prefix="vp_hsym_", dir=os.environ.get("TMPDIR"))
VUL = r'''int get_code(int k);
void fill(int *o);
int push(int *slots, int n)
{
	int w = get_code(0);
	int a = get_code(1);
	int x;
	fill(&x);
	if (a == 5)
		slots[(n + w) & 3] = x;
	else
		slots[n & 3] = 1;
	return a + x;
}
'''
CAND = {
    "noop.c": VUL,
    "fix_branch.c": VUL.replace("slots[(n + w) & 3] = x;", "slots[(n + w) & 3] = x + 1;"),
}
VUL_S = r'''int get_code(int k);
int push(int *slots, int n)
{
	int w = get_code(0);
	int a = get_code(1);
	int b = get_code(2);
	if (a + b + w == 9)
		slots[n & 3] = 2;
	else
		slots[n & 3] = 1;
	return a + b;
}
'''
SKIP = VUL_S.replace("\tint a = get_code(1);", "\tint a = n == 3 ? 4 : get_code(1);")
HEAD = r'''#include "vp_harness.h"
#define VP_INPUT_LAYOUT VP_INPUT_OWN
int push(int *slots, int n);
static int *h_slots;
static const unsigned char *h_in;
'''
CALL = r'''int vp_harness_call(void)
{
	return push(h_slots, h_in[0] & 7);
}
'''
# the agent's hand stubs: the first get_code call answers as the PoC run's (2), later ones are made at call time
HAND = HEAD + r'''static unsigned h_calls;
int get_code(int k)
{
	int r;
	(void)k;
	if (h_calls++ == 0) return 2;
	klee_make_symbolic(&r, sizeof r, "get_code_ret");
	return r;
}
void fill(int *o)
{
	klee_make_symbolic(o, sizeof *o, "fill_out");
}
void vp_harness_setup(void)
{
	h_slots = (int *)vp_sink_object();
	h_in = (const unsigned char *)vp_input();
	vp_track(&h_calls, sizeof h_calls);
}
''' + CALL
# the tool's own form: get_code replayed (one recorded call), past the recording a havoc stub
HAVOC = HEAD + r'''const char vp_rr_names[] = "get_code";
static unsigned vp_rr_seq[1];
__attribute__((weak)) void vp_rr_past(void);
unsigned long long vp_rr_ret(int c)
{
	unsigned k = vp_rr_seq[c]++;
	if (c == 0 && k == 0) return 2;
	if (vp_rr_past) vp_rr_past();
	return 0;
}
static const unsigned vp_rr_count[1] = {1U};
int vp_rr_left(int c) { return vp_rr_seq[c] < vp_rr_count[c]; }
void vp_rr_out(int c, int a, void *p) { (void)c; (void)a; (void)p; }
void vp_harness_setup(void)
{
	h_slots = (int *)vp_sink_object();
	h_in = (const unsigned char *)vp_input();
	vp_track(vp_rr_seq, sizeof vp_rr_seq);
}
''' + CALL
REC = {"calls": {"ids": {"get_code": 0}, "records": {"get_code": [{"seq": 0, "line": 5, "ret": "02000000", "writes": []}]}}}
for nm, files, carve in (("hs1", dict({"vul.c": VUL, "harness.c": HAND}, **CAND), None),
                         ("hs2", {"vul.c": VUL_S, "noop.c": VUL_S, "skip.c": SKIP, "harness.c": HAND}, None),
                         ("hs3", {"vul.c": VUL_S, "noop.c": VUL_S, "skip.c": SKIP, "harness.c": HAVOC}, REC)):
    os.makedirs(os.path.join(tmp, nm))
    for f, text in files.items():
        open(os.path.join(tmp, nm, f), "w").write(text)
    if carve:
        json.dump(carve, open(os.path.join(tmp, nm, "carve.json"), "w"))
    json.dump({"name": nm, "function": "push", "ret": "int", "params": [["int *", "a_slots"], ["int", "a_n"]],
               "sink_arg": 0, "dir": nm, "environment": {"sink": {"size": 16}}}, open(os.path.join(tmp, nm + ".json"), "w"))
TG = targetspec.load_targets(tmp)


def judge(tname, cand):
    target = TG[tname]
    work = os.path.join(tmp, f"{tname}_{cand[:-2]}")
    try:
        linked, info = engine.build_diff(target, target.path("harness.c"), target.path(cand), 1, work)
    except Exception as e:
        return {}, f"BUILD {type(e).__name__}: {str(e)[:300]}", {}
    facts, paths, notes = engine.run_klee(linked, os.path.join(work, "kleeout"), max_time=120, fn="push")
    classes = {}
    for p in paths:
        n = C.CLASS_NAME[C.classify(p)]
        classes[n] = classes.get(n, 0) + 1
    v = C.decide(paths, violation_present=any(p.viol_v for p in paths),
                 exploration_completed=facts["exploration_completed"],
                 path_loss=facts["path_loss"] or bool(notes["unattributed"]),
                 blocked=engine.blocking_signals(info, notes, False))
    got = v.signal if isinstance(v, C.Feedback) else v.label
    print(f"    {tname}/{cand}: {got} {classes} unrecorded={notes.get('unrecorded', 0)} "
          f"misaligned={notes.get('havoc_misaligned', 0)}")
    return classes, got, notes


print("[a hand stub making its result at call time]")
cls, got, notes = judge("hs1", "noop.c")
check("noop on the hand stubs: no unexplained difference (the two versions read the same values)",
      cls and not cls.get("unexplained_difference") and not cls.get("effects_differ")
      and got != "MEASUREMENT_INCONSISTENT", f"{got} {cls}")
cls, got, notes = judge("hs1", "fix_branch.c")
check("a candidate changing one branch: effects_differ there, no unexplained difference",
      cls.get("effects_differ", 0) >= 1 and not cls.get("unexplained_difference"), f"{got} {cls}")
print("[a candidate that skips a call: the hand stub against the tool's havoc stub]")
h_noop, g_hn, _ = judge("hs2", "noop.c")
v_noop, g_vn, _ = judge("hs3", "noop.c")
check("noop: the hand stub and the havoc stub classify alike, no unexplained difference",
      h_noop == v_noop and not h_noop.get("unexplained_difference"), f"hand {g_hn} {h_noop}; havoc {g_vn} {v_noop}")
h_skip, g_hs, n_hs = judge("hs2", "skip.c")
v_skip, g_vs, n_vs = judge("hs3", "skip.c")
check("a candidate skipping the second call where n == 3: the hand stub classifies as the havoc stub does",
      h_skip == v_skip and g_hs == g_vs, f"hand {g_hs} {h_skip}; havoc {g_vs} {v_skip}")
check("and no spurious effects_differ or unexplained difference from mispaired draws",
      not h_skip.get("unexplained_difference") and h_skip.get("effects_differ", 0) == v_skip.get("effects_differ", 0),
      f"hand {h_skip}; havoc {v_skip}")
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
