#!/usr/bin/env python3
"""test_havoc.py -- state-preserving (havoc) stubs, VP_STUB_MODE=havoc (common/havoc.py,
runtime/vp_havoc.c).

Where the replay alone ends a path or guesses, the havoc mode gives the call unconstrained
outputs instead, the same symbolic object to both versions per (key, call number) where their
arguments agree:
 - a direct callee called past its recording: explored, where the replay gives a zero (past_recording);
 - an indirect call to a target not recorded at that site, or past its recording (the indirect-call
   dispatcher): explored, where the replay gives the boundary (unrecorded);
 - a call only the candidate makes that nothing models: a havoc stub of the candidate's own, where
   the replay gives CALL_NOT_OBSERVED;
 - a violation reachable only through a havoc value stands, flagged RESTS_ON_STUB_VALUES (there is no
   STUB_DEPENDENT verdict);
 - the two versions reading the same havoc value show no difference; with other arguments they
   read their own values, the path is marked (havoc_args_differ) and a difference is flagged;
 - every cut the havoc runtime hands out is published (engine.cut_table, engine.unrecorded: "unrecorded").
Host part, then the KLEE part (the image; skipped without KLEE). Ends with ALL TESTS PASSED.
"""
import json, os, re, shutil, subprocess, sys, tempfile, zlib
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
os.environ["VP_SINK_OBJECT"] = "1"
os.environ["VP_NO_AGENT"] = "1"
os.environ["VP_STUB_MODE"] = "off"          # off: not the default
import targetspec, engine, classify as C, stubs, ktest                          # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

try:
    import havoc
except ImportError as e:
    havoc = None
    check("common/havoc.py exists", False, str(e))

print("[layouts and shapes]")
LL = ("%struct.A = type { i32, i8*, [3 x i16], %struct.B }\n%struct.B = type { double, i32* }\n"
      "%struct.O = type opaque\n")
if havoc:
    check("a struct's size and pointer words from the IR", havoc.ir_layout(LL, "%struct.A") == (40, [8, 32]),
          str(havoc.ir_layout(LL, "%struct.A")))
    check("a byte buffer and an opaque type have no layout",
          havoc.ir_layout(LL, "i8") is None and havoc.ir_layout(LL, "%struct.O") is None)
    sh = havoc.shape(LL, "i8*", ["i32", "%struct.A*", "i8*"], None)
    check("an i8* result with no record cannot be havocked (unrecorded)", sh["ret"] == ("none",), str(sh["ret"]))
    check("without records a struct pointee is written whole, its pointer words cut",
          sh["args"][1][1] == [("bytes", 0, 40, [8, 32])] and sh["args"][1][0] == ("mem", 40, (8, 32)), str(sh["args"][1]))
    check("a byte buffer of unknown extent is compared as differing and not written",
          sh["args"][2] == (("mem", 0, ()), []), str(sh["args"][2]))
    recs = [{"seq": 0, "ret": "", "writes": [{"arg": 1, "off": 16, "hex": "01020304"}],
             "block": {"size": 24, "hex": "00" * 8 + "e800000000600000" + "00" * 8}}]
    sh = havoc.shape(LL, "i8*", ["i32", "%struct.A*", "i8*"], recs)
    check("with records the result block has the recorded size and its address words cut",
          sh["ret"] == ("ptr", 24, [8]), str(sh["ret"]))
    check("with records an argument is written only where a record wrote",
          sh["args"][1][1] == [("bytes", 16, 4, [])] and sh["args"][2][1] == [], str(sh["args"]))

print("\n[the site marks]")
FLL = """define i32 @F(i32 %n) {
entry:
  %a = call i32 @get(i32 1), !dbg !5
  %b = call i32 @vprr__get(i32 2)
  %c = call i32 @other(i32 3)
  ret i32 %a
}
declare i32 @get(i32)
"""
if havoc:
    m = havoc.mark_sites(FLL, "F", {"get": 4})
    check("each of F's calls of a replayed callee carries its ordinal",
          "call void @vp_hv_site(i32 4, i32 1)\n  %a = call" in m and "call void @vp_hv_site(i32 4, i32 2)\n  %b" in m
          and m.count("call void @vp_hv_site(") == 2 and "declare void @vp_hv_site(i32, i32)" in m, m)
    m2 = havoc.mark_sites(FLL, "F", {"get": 4}, offset={"get"})
    check("a callee the versions call a different number of times never pairs",
          "vp_hv_site(i32 4, i32 65537)" in m2)
    check("the call counts in F", havoc.call_counts(FLL, "F", ["get", "other"]) == {"get": 2, "other": 1})

print("\n[RESTS_ON_STUB_VALUES]")
if havoc:
    P = lambda **k: C.Path(**dict(dict(hit=True, viol_v=True, viol_p=True, eq=False, v_ran=True, ktest="t"), **k))
    names = ["get", "add:depth_limit"]
    hvp = ((2, 0, 0),)
    paths = [P(hv=hvp, ktest="a"), P(hv=hvp, ktest="b"), P(viol_p=False, eq=True, ktest="c")]
    v = C.decide(paths, violation_present=True, exploration_completed=True)
    v2, rec = havoc.judge(v, paths, C, names)
    check("a STILL CRASHES every violating path of which read a havoc value stands, flagged RESTS_ON_STUB_VALUES, "
          "callee named (r10: no STUB_DEPENDENT verdict)",
          v.label == C.STILL_CRASHES and isinstance(v2, C.Verdict) and v2.label == C.STILL_CRASHES
          and "RESTS_ON_STUB_VALUES" in v2.flags and "get" in rec.get("detail", "") and rec["rests_on_stubs"],
          str(rec))
    paths2 = paths + [P(ktest="d")]
    v = C.decide(paths2, violation_present=True, exploration_completed=True)
    v3, _ = havoc.judge(v, paths2, C, names)
    check("one violating path without a havoc value keeps STILL CRASHES",
          isinstance(v3, C.Verdict) and v3.label == C.STILL_CRASHES)
    pv = ((1, 0, 0),)
    paths3 = [P(hv=pv, ktest="e")]
    v = C.decide(paths3, violation_present=True, exploration_completed=True)
    v4, _ = havoc.judge(v, paths3, C, names)
    check("a havoc value only the vulnerable version read does not make the candidate's violation depend on it",
          isinstance(v4, C.Verdict) and v4.label == C.STILL_CRASHES)
    v = C.decide(paths, violation_present=True, exploration_completed=True)
    v5, rec5 = havoc.judge(v, paths, C, names, confirm=lambda sup: True)
    check("the real program's confirm (PPOC reproduced, the PoC on a supporting path) keeps STILL, flagged",
          isinstance(v5, C.Verdict) and v5.label == C.STILL_CRASHES and "HAVOC_CONFIRMED_BY_POC" in v5.flags
          and rec5["confirmed"])
    paths6 = [P(viol_v=False, viol_p=False, eq=False, hv=((1, 4, 0), (2, 0, 0)), ktest="f"), P(viol_p=False, ktest="g")]
    v = C.decide(paths6, violation_present=True, exploration_completed=True)
    v6, _ = havoc.judge(v, paths6, C, names, confirm=lambda sup: True)
    check("a behaviour difference resting on havoc values stands, flagged, no confirm",
          v.label == C.FIXES_BUT_CHANGES and isinstance(v6, C.Verdict) and "RESTS_ON_STUB_VALUES" in v6.flags)
    pv = [P(viol_p=False, hv=hvp, ktest="h"), P(viol_v=False, viol_p=False, eq=True, ktest="i")]
    v = C.decide(pv, violation_present=True, exploration_completed=True)
    v7, _ = havoc.judge(v, pv, C, names)
    check("PATCH_VERIFIED over havoc values stands", isinstance(v7, C.Verdict) and v7.label == C.PATCH_VERIFIED)
    notes = {}
    havoc.count_reads(notes, ((2, 0, 0), (1, 4, 1)))
    havoc.count_reads(notes, ())
    check("the report line", havoc.report_line(notes, names)
          == "HAVOC: havoc_paths=1 havoc_callees=get,add:depth_limit havoc_misaligned=0 havoc_args_differ=1",
          havoc.report_line(notes, names))
    check("havoc values are not inputs of a count",
          "vp_hvr" in ktest.RECORD_OBJECTS and getattr(ktest, "HAVOC_PREFIX", "") == "vp_hv_")

print("\n[the cuts are published]")
if havoc:
    a = havoc.HV_CUT_LO + 0xff000 + 32
    log = "vp_cut:%d\nvp_cut_end:%d\n" % (a, a + 16)
    err = "Error: memory error: out of bound pointer\naddress: %d\n" % a
    err2 = "Error: memory error: out of bound pointer\naddress: %d\n" % (havoc.HV_CUT_LO + 0x100)
    cuts = engine.cut_table(log) if hasattr(engine, "cut_table") else []
    check("a published havoc cut is the recording's boundary", engine.unrecorded(err, cuts))
    check("an unpublished address in the havoc block is not", not engine.unrecorded(err2, cuts))

if not os.path.exists(L.klee()):
    print(f"SKIPPED (KLEE part): no KLEE at {L.klee()}")
    print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
    sys.exit(1 if fails else 0)

# ------------------------------------------------------------------ KLEE part
tmp = tempfile.mkdtemp(prefix="vp_havoc_", dir=os.environ.get("TMPDIR"))
VUL = r'''int get(int k);
/* four slots; the second result is past the recording */
int push(int *slots, int n)
{
	int a = get(1);
	int b = get(2);
	if (b == 5)
		slots[n] = 1;
	else
		slots[n & 3] = 1;
	return a + b;
}
'''
FIX = {
    "fix_same.c": VUL.replace("if (b == 5)", "if (b == 5 && n < 4)"),
    "fix_args.c": VUL.replace("if (b == 5)", "if (b == 5 && n < 4)").replace("get(2)", "get(3)"),
    "fix_order.c": VUL.replace("if (b == 5)", "if (b == 5 && n < 4)").replace(
        "\tint a = get(1);", "\tint c = get(1);\n\tint a = get(1) + c - c;"),
}
HARNESS = r'''#include "vp_harness.h"
#define VP_INPUT_LAYOUT VP_INPUT_OWN
int push(int *slots, int n);
static int *h_slots;
static const unsigned char *h_in;
/* the replay: get was called once in the run on the PoC, returning 2 */
const char vp_rr_names[] = "get";
static unsigned vp_rr_seq[1];
__attribute__((weak)) void vp_rr_past(void);
unsigned long long vp_rr_ret(int c)
{
	unsigned k = vp_rr_seq[c]++;
	if (c == 0 && k == 0) return 2;
	if (vp_rr_past) vp_rr_past();
	return 0;
}
void vp_rr_out(int c, int a, void *p) { (void)c; (void)a; (void)p; }
void vp_harness_setup(void)
{
	h_slots = (int *)vp_sink_object();
	h_in = (const unsigned char *)vp_input();
	vp_track(vp_rr_seq, sizeof vp_rr_seq);
}
int vp_harness_call(void)
{
	return push(h_slots, h_in[0] & 7);
}
'''
VUL_A = r'''/* four slots; the depth is not checked */
int depth_limit(void);
int push(int *slots, int n)
{
	slots[n] = 1;
	return n + 1;
}
'''
STUB_OK = VUL_A.replace("\tslots[n] = 1;", "\tif (n >= depth_limit())\n\t\treturn -1;\n\tslots[n] = 1;")
HARNESS_A = r'''#include "vp_harness.h"
#define VP_INPUT_LAYOUT VP_INPUT_OWN
int push(int *slots, int n);
static int *h_slots;
static const unsigned char *h_in;
void vp_harness_setup(void)
{
	h_slots = (int *)vp_sink_object();
	h_in = (const unsigned char *)vp_input();
}
int vp_harness_call(void)
{
	return push(h_slots, h_in[0] & 7);
}
'''
VUL_R = r'''int get(int k);
/* get, in the run on the PoC, also wrote slots[1] (a carved region the replay does not restore) */
int push(int *slots, int n)
{
	get(1);
	get(2);
	if (slots[1] == 9)
		slots[n] = 1;
	else
		slots[n & 3] = 1;
	return 0;
}
'''
HARNESS_R = HARNESS.replace("\tvp_track(vp_rr_seq, sizeof vp_rr_seq);",
                            "\tvp_track(vp_rr_seq, sizeof vp_rr_seq);\n\th_slots[1] = 0;").replace(
    "void vp_rr_out(", "unsigned char *vp_rr_region(int r) { return r == 0 ? (unsigned char *)h_slots : 0; }\nvoid vp_rr_out(")
RW = [{"base": 4096, "off": 4, "hex": "00000000"}]      # the record's "rwrites"
for nm, rws in (("hvr", RW), ("hvr0", None), ("hvx", "unchecked")):
    os.makedirs(os.path.join(tmp, nm))
    for f, text in {"vul.c": VUL_R, "noop.c": VUL_R, "harness.c": HARNESS_R}.items():
        with open(os.path.join(tmp, nm, f), "w") as fh:
            fh.write(text)
    r0 = dict({"seq": 0, "line": 5, "ret": "02000000", "writes": []},
              **({"rwrites": rws} if isinstance(rws, list) else {"rwrites": RW, "rw_unchecked": True} if rws else {}))
    with open(os.path.join(tmp, nm, "carve.json"), "w") as fh:
        json.dump({"regions": {"0": {"base_addr": "4096", "size": 16}},
                   "calls": {"ids": {"get": 0}, "records": {"get": [r0]}}}, fh)
    with open(os.path.join(tmp, nm + ".json"), "w") as fh:
        json.dump({"name": nm, "function": "push", "ret": "int",
                   "params": [["int *", "a_slots"], ["int", "a_n"]], "sink_arg": 0, "dir": nm,
                   "environment": {"sink": {"size": 16}}}, fh)
os.makedirs(os.path.join(tmp, "hvs"))
for f, text in {"vul.c": VUL, "noop.c": VUL, "harness.c": HARNESS}.items():
    with open(os.path.join(tmp, "hvs", f), "w") as fh:
        fh.write(text)
with open(os.path.join(tmp, "hvs", "carve.json"), "w") as fh:
    json.dump({"calls": {"ids": {"get": 0}, "records": {"get": [{"seq": 0, "line": 5, "ret": "02000000", "writes": []}]}}}, fh)
with open(os.path.join(tmp, "hvs.json"), "w") as fh:
    json.dump({"name": "hvs", "function": "push", "ret": "int", "params": [["int *", "a_slots"], ["int", "a_n"]],
               "sink_arg": 0, "dir": "hvs", "environment": {"sink": {"size": 16}}}, fh)
for nm, files in (("hvd", dict({"vul.c": VUL, "noop.c": VUL, "harness.c": HARNESS}, **FIX)),
                  ("hva", {"vul.c": VUL_A, "stub_ok.c": STUB_OK, "harness.c": HARNESS_A,
                           "implicit_ok.c": VUL_A.replace("\tslots[n] = 1;", "\tif (n >= depth_lim2(n))\n\t\treturn -1;\n\tslots[n] = 1;")})):
    os.makedirs(os.path.join(tmp, nm))
    for f, text in files.items():
        with open(os.path.join(tmp, nm, f), "w") as fh:
            fh.write(text)
    with open(os.path.join(tmp, nm + ".json"), "w") as fh:
        json.dump({"name": nm, "function": "push", "ret": "int",
                   "params": [["int *", "a_slots"], ["int", "a_n"]], "sink_arg": 0, "dir": nm,
                   "environment": {"sink": {"size": 16}}}, fh)
TG = targetspec.load_targets(tmp)


def judge(tname, cand, mode):
    """(classes, decision, info, notes, paths) for one candidate, havoc on or off."""
    if mode:
        os.environ["VP_STUB_MODE"] = "havoc"
    else:
        os.environ["VP_STUB_MODE"] = "off"
    target = TG[tname]
    work = os.path.join(tmp, f"{tname}_{cand[:-2]}_{'on' if mode else 'off'}")
    try:
        linked, info = engine.build_diff(target, target.path("harness.c"), target.path(cand), 1, work)
    except Exception as e:
        os.environ["VP_STUB_MODE"] = "off"
        return {}, f"BUILD {type(e).__name__}: {str(e)[:300]}", {}, {}, []
    facts, paths, notes = engine.run_klee(linked, os.path.join(work, "kleeout"), max_time=120, fn="push")
    os.environ["VP_STUB_MODE"] = "off"
    classes = {}
    for p in paths:
        n = C.CLASS_NAME[C.classify(p)]
        classes[n] = classes.get(n, 0) + 1
    v = C.decide(paths, violation_present=any(p.viol_v for p in paths),
                 exploration_completed=facts["exploration_completed"],
                 path_loss=facts["path_loss"] or bool(notes["unattributed"]),
                 blocked=engine.blocking_signals(info, notes, False))
    if mode and havoc and info.get("havoc") is not None:
        v, _rec = havoc.judge(v, paths, C, info["havoc"]["keys"])
    got = v.signal if isinstance(v, C.Feedback) else v.label
    # A verdict resting on havoc values stands, flagged RESTS_ON_STUB_VALUES (no STUB_DEPENDENT verdict)
    if isinstance(v, C.Verdict) and "RESTS_ON_STUB_VALUES" in v.flags:
        got = "RESTS_ON_STUB_VALUES"
    print(f"    {tname}/{cand} havoc {'on' if mode else 'off'}: {got} {classes} "
          f"past_recording={notes.get('past_recording', 0)} "
          + (havoc.report_line(notes, (info.get('havoc') or {}).get('keys') or []) if havoc else ""))
    return classes, got, info, notes, paths


print("\n[KLEE: a direct callee past its recording]")
cls, got, info, notes, paths = judge("hvd", "noop.c", False)
check("havoc off (today): the second get is a zero, no path reads past the slots",
      cls and not any(p.viol_v or p.viol_p for p in paths) and notes.get("past_recording", 0) >= 1,
      f"{got} {cls} {notes.get('past_recording')}")
cls, got, info, notes, paths = judge("hvd", "noop.c", True)
check("havoc on: the second get's result is explored (b == 5 reached, the slots overrun)",
      any(p.viol_v for p in paths) and notes.get("havoc_paths", 0) >= 1, f"{got} {cls}")
check("the violation needs the havoc value: the verdict stands, flagged RESTS_ON_STUB_VALUES (get named)",
      got == "RESTS_ON_STUB_VALUES" and "get" in sorted((info.get("havoc") or {}).get("keys") or []), got)
cls, got, info, notes, paths = judge("hvd", "fix_same.c", True)
check("f and f_p read the same havoc value: no difference, PATCH_VERIFIED",
      got == C.PATCH_VERIFIED and not cls.get("effects_differ") and not cls.get("unexplained_difference")
      and notes.get("havoc_args_differ", 0) == 0, f"{got} {cls}")
cls, got, info, notes, paths = judge("hvd", "fix_args.c", True)
check("other arguments: each version its own value, the paths marked (havoc_args_differ)",
      notes.get("havoc_args_differ", 0) >= 1, str(notes.get("havoc_args_differ")))
check("and the difference there is flagged RESTS_ON_STUB_VALUES", got == "RESTS_ON_STUB_VALUES", f"{got} {cls}")

cls, got, info, notes, paths = judge("hvd", "fix_order.c", True)
check("a candidate calling get at other sites: the pairing is not by site and number, those calls "
      "end as unrecorded (havoc_misaligned)", notes.get("havoc_misaligned", 0) >= 1
      and notes.get("unrecorded", 0) >= 1, f"{got} {cls} {notes.get('havoc_misaligned')} {notes.get('unrecorded')}")

print("\n[KLEE: past the recording, the carved bytes the callee wrote in a recorded call]")
cls, got, info, notes, paths = judge("hvr", "noop.c", False)
check("havoc off: slots[1] stays 0, no violation", cls and not any(p.viol_v or p.viol_p for p in paths), f"{got} {cls}")
cls, got, info, notes, paths = judge("hvr0", "noop.c", True)
check("havoc on, the callee wrote no carved byte in its records: slots[1] untouched, no violation",
      cls and not any(p.viol_v or p.viol_p for p in paths) and notes.get("havoc_paths", 0) >= 1, f"{got} {cls}")
cls, got, info, notes, paths = judge("hvr", "noop.c", True)
check("havoc on: the union of its recorded region writes (slots[1]) is symbolic past the recording: "
      "the violation is reached, flagged RESTS_ON_STUB_VALUES", any(p.viol_v for p in paths) and got == "RESTS_ON_STUB_VALUES",
      f"{got} {cls}")

cls, got, info, notes, paths = judge("hvx", "noop.c", True)
check("a callee some recorded call of which d2 left unchecked (RWX): its write set is not known, so past "
      "the recording the call is unrecorded, not narrowed", not any(p.viol_v or p.viol_p for p in paths)
      and notes.get("unrecorded", 0) >= 1 and notes.get("havoc_paths", 0) >= 1, f"{got} {cls} {notes.get('unrecorded')}")

print("\n[KLEE: the optional agent summary, through the agent interface (a canned reply)]")
class Canned:
    def __init__(self, expr): self.expr = expr
    def answer(self, prompt, d): return "```c\n%s\n```" % self.expr
os.environ.pop("VP_NO_AGENT", None)
os.environ["VP_HAVOC_SUMMARY"] = "1"
engine.MODEL_PROPOSER = Canned("r >= 0 && r < 5")
cls, got, info, notes, paths = judge("hvs", "noop.c", True)
check("a summary that holds on every recorded result is accepted and narrows the values (b == 5 gone)",
      (info.get("havoc") or {}).get("summaries") == {"get": "r >= 0 && r < 5"}
      and not any(p.viol_v or p.viol_p for p in paths) and notes.get("havoc_paths", 0) >= 1,
      f"{got} {cls} {(info.get('havoc') or {}).get('summaries')}")
engine.MODEL_PROPOSER = Canned("r == 7")
cls, got, info, notes, paths = judge("hvs", "noop.c", True)
check("a summary false on a recorded result is refused (unconstrained values, flagged RESTS_ON_STUB_VALUES)",
      not (info.get("havoc") or {}).get("summaries") and got == "RESTS_ON_STUB_VALUES", f"{got} {cls}")
engine.MODEL_PROPOSER = None
os.environ["VP_NO_AGENT"] = "1"
os.environ.pop("VP_HAVOC_SUMMARY", None)

print("\n[KLEE: a call only the candidate makes]")
cls, got, info, notes, paths = judge("hva", "stub_ok.c", False)
check("havoc off (today): CALL_NOT_OBSERVED", got == "CALL_NOT_OBSERVED", got)
cls, got, info, notes, paths = judge("hva", "stub_ok.c", True)
check("havoc on: depth_limit is a havoc stub of the candidate's own, not an unobserved call",
      (info.get("added_calls") or {}).get("havoc") == ["depth_limit"] and not info.get("calls_added")
      and notes.get("havoc_paths", 0) >= 1, f"{info.get('added_calls')} {info.get('calls_added')}")
check("explored: the violation where depth_limit exceeds the slots is flagged RESTS_ON_STUB_VALUES",
      got == "RESTS_ON_STUB_VALUES", f"{got} {cls}")

print("\n[KLEE: a call only the candidate makes, through an implicit declaration (a bitcast call)]")
cls, got, info, notes, paths = judge("hva", "implicit_ok.c", False)
check("havoc off (today): CALL_NOT_OBSERVED (defined nowhere, stubbed)", got == "CALL_NOT_OBSERVED", got)
cls, got, info, notes, paths = judge("hva", "implicit_ok.c", True)
check("havoc on: depth_lim2 is a havoc stub of the candidate's own, the call explored, flagged RESTS_ON_STUB_VALUES",
      (info.get("added_calls") or {}).get("havoc") == ["depth_lim2"] and not info.get("calls_added")
      and notes.get("havoc_paths", 0) >= 1 and got == "RESTS_ON_STUB_VALUES",
      f"{got} {cls} {info.get('added_calls')} {info.get('calls_added')}")

print("\n[KLEE: an unrecorded indirect target and a call past its recording (the indirect-call dispatcher)]")
import capture, materialize, probes                                                  # noqa: E402
FI = """struct rd { int (*get)(struct rd *, int, short *); int (*tell)(struct rd *); int pos; };
int tell_m(struct rd *r) { return r->pos; }
int F(struct rd *r, int n) {
    short side = 0;
    int t = 0, i;
    if (r->get(r, n, &side) < 0)
        return -1;
    for (i = 0; i < 2; i++)
        t += (*r->get)(r, i, &side) + side;
    return t + r->tell(r);
}
"""
def run(*a, **k): return subprocess.run(list(a), capture_output=True, text=True, **k)
p = lambda n: os.path.join(tmp, n)
open(p("fi.c"), "w").write(FI)
ll = run("clang-14", "-S", "-emit-llvm", "-g", "-O0", p("fi.c"), "-o", "-").stdout
if not hasattr(stubs, "indirect_sites"):
    check("the indirect-call dispatcher is there", False)
    print("\nFAILURES: " + "; ".join(fails)); sys.exit(1)
ms = {m["site"]: m for m in stubs.indirect_sites(ll, "F")}
def site(nm, targets):
    m = ms[nm]
    return {"line": m["line"], "col": m["col"], "slot": m["slot"], "ftype": m["ftype"],
            "calls": sum(targets.values()), "targets": targets, "unnamed": 0}
SITES = {"vpic:6:9": site("vpic:6:9", {"get_a": 1}), "vpic:9:14": site("vpic:9:14", {"get_b": 1}),
         "vpic:10:16": site("vpic:10:16", {"tell_m": 1})}
def rec(seq, ret, pos, side):
    return {"seq": seq, "line": 0, "ret": ret, "writes": [{"arg": 0, "off": 16, "hex": pos},
                                                         {"arg": 2, "off": 0, "hex": side}]}
RECS = {"vpic:6:9:get_a": [rec(0, "0a000000", "0a000000", "0800")],
        "vpic:9:14:get_b": [rec(0, "e8030000", "e8030000", "6400")],
        "vpic:10:16:tell_m": [{"seq": 0, "line": 10, "ret": "1e000000", "writes": []}]}
class Carve: pass
cv = Carve(); cv.target_region = 0; cv.regions = {0: {"base_addr": "4096", "size": 64}}
cv.d = {"calls": {"records": RECS, "sites": SITES}}
defs, regs, rrnames = materialize.replay_runtime(cv)
RT = os.path.join(SRC, "runtime")
for f, extra in (("vp_undolog.c", ["-DVP_LOG_CAP=2048"]), ("vp_probes.c", []), ("vp_havoc.c", [])):
    run("clang-14", "-O0", "-g0", "-c", "-emit-llvm", "-DVP_UNDER_KLEE", *extra, "-I" + RT,
        os.path.join(RT, f), "-o", p(f + ".bc"))
k = lambda s: "0x%08xu" % (zlib.crc32(s.encode()) & 0xffffffff)
MAIN = "\n".join([
    "#include <stdlib.h>", "#include <string.h>",
    "struct rd { int (*get)(struct rd *, int, short *); int (*tell)(struct rd *); int pos; };",
    "int F(struct rd *r, int n);", "void *vp_program_function(unsigned key, const char *name);",
    "void klee_print_expr(const char *, ...);"] + defs + [
    "static void vp_track(void *p, unsigned long n) { (void)p; (void)n; }",
    "int main(void) {", "  unsigned char *vp_obj = calloc(1, 64);"] + regs + [
    "  struct rd *r = (struct rd *)vp_obj;",
    "  r->get = vp_program_function(%s, \"get_b\");" % k("get_b"),
    "  r->tell = vp_program_function(%s, \"tell_m\");" % k("tell_m"),
    "  return F(r, 1) == 7 ? 0 : 1; }"])
open(p("main.c"), "w").write(MAIN)
run("clang-14", "-O0", "-g", "-c", "-emit-llvm", "-w", p("main.c"), "-o", p("main.bc"))
for tag, ctx in (("icut", None), ("ihv", {"keys": havoc.Keys(), "records": RECS} if havoc else None)):
    if tag == "ihv" and ctx is None:
        check("havoc context for the indirect-call dispatcher", False)
        continue
    try:
        rll, n = stubs.redirect_indirect(ll, "F", SITES, rrnames, **({"havoc": ctx} if ctx else {}))
    except TypeError as e:
        check(f"{tag}: the indirect-call dispatcher takes the havoc context", False, str(e))
        continue
    fll = probes.program_functions(rll, ["tell_m"], "vul", stubs.recorded_targets(SITES))
    open(p(tag + ".ll"), "w").write(fll)
    b = run("llvm-as-14", p(tag + ".ll"), "-o", p(tag + ".bc"))
    run("llvm-link-14", p(tag + ".bc"), p("main.bc"), p("vp_undolog.c.bc"), p("vp_probes.c.bc"),
        p("vp_havoc.c.bc"), "-o", p(tag + "_l.bc"))
    kr = run(L.klee(), "--output-dir=" + p(tag + "_out"), "--max-time=60s", p(tag + "_l.bc"))
    outd = p(tag + "_out")
    errs = [open(os.path.join(outd, f)).read() for f in sorted(os.listdir(outd)) if f.endswith(".err")] \
        if os.path.isdir(outd) else []
    tests = [f for f in os.listdir(outd) if f.endswith(".ktest")] if os.path.isdir(outd) else []
    cuts = engine.cut_table(kr.stderr)
    if tag == "icut":
        check("havoc off: a target not recorded at the site ends the path at the published cut (unrecorded)",
              len(errs) == 1 and engine.unrecorded(errs[0], cuts) and len(tests) == 1,
              f"{len(errs)} err(s), {len(tests)} test(s) {b.stderr[:200]} {kr.stderr[-300:]}")
    else:
        hv_reads = []
        for t in tests:
            hv_reads += [r for r in havoc.reads(ktest.read(os.path.join(outd, t)))]
        keys = ctx["keys"].names
        check("havoc on: the unrecorded target and the call past its recording are explored, no cut read",
              not [e for e in errs if engine.unrecorded(e, cuts)] and len(tests) >= 2
              and "vpic:6:9:?" in keys and "vpic:9:14:get_b" in keys,
              f"{len(errs)} err(s) {[e[:200] for e in errs][:2]} {len(tests)} test(s) keys={keys} {b.stderr[:300]}")
        check("each path that took them carries the havoc marker", len(hv_reads) >= len(tests), str(hv_reads)[:200])

print("\n[KLEE: a havoc cut is published before it is read]")
UNREC = "\n".join(["void vp_hv_begin(int); void vp_hv_unrecorded(int);",
                   "int vp__variant_running(void);",
                   "int main(void) { vp_hv_begin(3); vp_hv_unrecorded(2); return 0; }"])
open(p("unrec.c"), "w").write(UNREC)
run("clang-14", "-O0", "-g", "-c", "-emit-llvm", "-w", p("unrec.c"), "-o", p("unrec.bc"))
run("llvm-link-14", p("unrec.bc"), p("vp_undolog.c.bc"), p("vp_probes.c.bc"), p("vp_havoc.c.bc"), "-o", p("unrec_l.bc"))
kr = run(L.klee(), "--output-dir=" + p("unrec_out"), "--max-time=60s", p("unrec_l.bc"))
errs = [open(os.path.join(p("unrec_out"), f)).read() for f in os.listdir(p("unrec_out")) if f.endswith(".err")] \
    if os.path.isdir(p("unrec_out")) else []
cuts = engine.cut_table(kr.stderr)
check("the fall-back read is a ptr error in a published havoc cut (unrecorded)",
      len(errs) == 1 and engine.unrecorded(errs[0], cuts)
      and all(havoc.HV_CUT_LO <= lo < havoc.HV_CUT_HI for lo, _hi in cuts[0]), f"{cuts} {errs[:1]}")

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
