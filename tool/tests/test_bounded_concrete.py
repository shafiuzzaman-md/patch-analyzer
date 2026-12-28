#!/usr/bin/env python3
"""A cell whose exploration stopped at its limit with no verdict is decided, where it can be, by concrete
execution: the PoC and the run's own test inputs natively through both versions (concrete_bound.py). The verdict
carries BOUNDED_n and no impact is counted for it. Host; the shim part needs clang-14. Ends with ALL TESTS PASSED."""
import os, re, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"),
                os.path.join(SRC, "differential_analysis")]
os.environ.setdefault("VP_TARGET", "strntol")
import classify as C                                                 # noqa: E402
import enumerate_native as EN                                        # noqa: E402
import concrete_bound as B                                           # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:600]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


def slot(kind, inp=b"\0", variant=0, hit=0, viol_v=0, viol_p=0, eq=1, unsound=0, suffix="", viol_at_kill=0):
    raw = EN.SLOT.pack(kind, variant, int(kind == EN.K_REC), 0, 0, 0, 0, viol_at_kill,
                       0, hit, viol_v, viol_p, eq, unsound, 1, eq, eq, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                       suffix.encode(), 0, 0, 0, 0)
    return EN.Slot(raw, inp)


REMOVED = dict(hit=1, viol_v=1, viol_p=0, eq=0)
AGREE = dict(hit=1, viol_v=0, viol_p=0, eq=1)
DIFFER = dict(hit=1, viol_v=0, viol_p=0, eq=0)
STILL = dict(hit=1, viol_v=1, viol_p=1, eq=0)
UNTOUCHED = dict(hit=0, viol_v=0, viol_p=0, eq=1)
UNEXPLAINED = dict(hit=0, viol_v=0, viol_p=0, eq=0)


def run(kinds, poc_fails=True):
    """tally and decide over [(label, slot)]: the first is the PoC."""
    items = [("the PoC" if i == 0 else f"kleeout/test{i:06d}", bytes([i]), []) for i in range(len(kinds))]
    t = B.tally(items, kinds, poc_fails)
    v, why = B.decide(t, poc_fails)
    return t, v, why


print("1. the qualifier")
check("bounded(12) is BOUNDED_12 and is_bounded reads it", C.bounded(12) == "BOUNDED_12" and C.is_bounded("BOUNDED_12"))
check("EXHAUSTIVE, PARTIAL, BOUNDED and BOUNDED_x are not bounded qualifiers",
      not any(C.is_bounded(x) for x in ("EXHAUSTIVE", "PARTIAL", "BOUNDED", "BOUNDED_x", "", None)))
check("a Verdict takes BOUNDED_n", C.Verdict(C.PATCH_VERIFIED, C.bounded(3)).completeness == "BOUNDED_3")
try:
    C.Verdict(C.PATCH_VERIFIED, "BOUNDED")
    check("a Verdict refuses any other qualifier", False)
except ValueError:
    check("a Verdict refuses any other qualifier", True)
check("the qualifier matches the \\w+ every reader of the VERDICT line uses",
      re.search(r"^VERDICT: (.*?)\s+\[(\w+)\]", f"VERDICT: {C.PATCH_VERIFIED}   [{C.bounded(40)}]", re.M).group(2)
      == "BOUNDED_40")

print("2. the verdict rules")
t, v, why = run([slot(EN.K_REC, **REMOVED), slot(EN.K_REC, **AGREE), slot(EN.K_REC, **STILL)])
check("the candidate fails M on a replayed input: Incomplete fix, BOUNDED_3, that input the witness",
      v is not None and v.label == C.STILL_CRASHES and v.completeness == "BOUNDED_3" and v.witness == "02", (v, why))
t, v, why = run([slot(EN.K_REC, **REMOVED), slot(EN.K_REC, **AGREE), slot(EN.K_REC, **DIFFER),
                 slot(EN.K_REC, **UNTOUCHED)])
check("no violation by the candidate, a clean input differs: Complete fix but functionality differs",
      v is not None and v.label == C.FIXES_BUT_CHANGES and v.completeness == "BOUNDED_4" and v.witness == "02", (v, why))
t, v, why = run([slot(EN.K_REC, **REMOVED), slot(EN.K_REC, **AGREE), slot(EN.K_REC, **UNTOUCHED)])
check("neither: Complete fix and functionally equivalent, flagged BOUNDED_CONCRETE",
      v is not None and v.label == C.PATCH_VERIFIED and v.completeness == "BOUNDED_3" and "BOUNDED_CONCRETE" in v.flags
      and v.counts["crash_removed"] == 1 and v.counts["effects_agree"] == 1, (v, why))
t, v, why = run([slot(EN.K_REC, **REMOVED)])
check("only the PoC measured: no bounded verdict", v is None and "beyond the PoC" in why, why)
t, v, why = run([slot(EN.K_REC, **AGREE), slot(EN.K_REC, **REMOVED), slot(EN.K_REC, **AGREE)])
check("the PoC does not fail M natively where the contract's replay did: no bounded verdict",
      v is None and "PoC" in why and t["poc"].startswith("does not fail"), why)
t, v, why = run([slot(EN.K_REC, **AGREE), slot(EN.K_REC, **REMOVED)], poc_fails=False)
check("without that claim about the PoC the same replays decide", v is not None and v.label == C.PATCH_VERIFIED, why)
t, v, why = run([slot(EN.K_REC, **REMOVED), slot(EN.K_REC, **UNEXPLAINED)])
check("a difference where no changed block ran: no bounded verdict", v is None and "no changed block" in why, why)
t, v, why = run([slot(EN.K_REC, **UNTOUCHED), slot(EN.K_REC, **AGREE)], poc_fails=False)
check("no replayed input fails M in the vulnerable version: no complete-fix claim", v is None and "vulnerable" in why, why)
t, v, why = run([slot(EN.K_REC, **REMOVED), slot(EN.K_EXCL), slot(EN.K_TIMEOUT), slot(EN.K_REC, unsound=1, **AGREE),
                 slot(EN.K_REC, **AGREE)])
check("an input outside the domain is skipped and counted, a timeout and an unsound record are not measured",
      t["excluded"] == 1 and t["unmeasured"] == {"lost": 1, "unsound": 1} and t["measured"] == 2
      and v is not None and v.completeness == "BOUNDED_2" and "INPUTS_UNMEASURED" in v.flags, (t, why))
t, v, why = run([slot(EN.K_REFUSE, suffix="vp_fmt"), slot(EN.K_REFUSE, suffix="vp_fmt")])
check("every replay refused for an object with no value: no verdict, the object named",
      v is None and "vp_fmt" in why and t["unmeasured"] == {"refused": 2}, (t, why))
t, v, why = run([slot(EN.K_REFUSE, suffix="vp_fmt"), slot(EN.K_REC, **REMOVED), slot(EN.K_REC, **AGREE)])
check("a PoC that could not be measured does not block the inputs that were",
      v is not None and v.label == C.PATCH_VERIFIED and v.completeness == "BOUNDED_2", (t, why))
t, v, why = run([slot(EN.K_REC, **REMOVED), slot(EN.K_FAULT, variant=1, viol_at_kill=1)])
check("the candidate's fault at M before the vulnerable version ran: Incomplete fix, VULNERABLE_NOT_RUN",
      v is not None and v.label == C.STILL_CRASHES and "VULNERABLE_NOT_RUN" in v.flags, (v, why))

print("3. the inputs")
tmp = tempfile.mkdtemp(prefix="vp_test_bounded_concrete_", dir=os.environ.get("TMPDIR"))
out = os.path.join(tmp, "kleeout")
for d in (out, out + "_1800s", os.path.join(tmp, "side")):
    os.makedirs(d)
table = {("kleeout", "test000001"): (b"\x01\x00", []), ("kleeout", "test000002"): (b"\x02\x00", []),
         ("kleeout", "test000003"): (b"\x01\x00", []),                      # the PoC again
         ("kleeout", "test000004"): None,                                      # no readable input
         ("kleeout_1800s", "test000001"): (b"\x02\x00", []),                  # a duplicate of the other run's
         ("kleeout_1800s", "test000002"): (b"\x03\x00", [("vp_fmt", b"%s")]),
         ("kleeout_1800s", "test000003"): (b"\x03\x00", [("vp_fmt", b"%d")]),  # same bytes, another object value
         ("side", "test000009"): (b"\x09\x00", [])}
for (d, stem) in table:
    open(os.path.join(tmp, d, stem + ".ktest"), "w").close()


def fake_read(d, stem, n):
    got = table[(os.path.basename(d), stem)]
    if got is None:
        raise ValueError("no input object")
    return got


os.environ["VP_BOUNDED_KTESTS"] = os.path.join(tmp, "side")
dirs = B.ktest_dirs(out)
check("the run's output, the base run kept on escalation, and VP_BOUNDED_KTESTS",
      [os.path.basename(d) for d in dirs] == ["kleeout", "kleeout_1800s", "side"], dirs)
os.environ.pop("VP_BOUNDED_KTESTS")
items, stats = B.inputs(dirs, 2, b"\x01\x00\xff", read=fake_read)
check("the PoC first, then each distinct test; duplicates and unreadable tests counted",
      [i[0] for i in items] == ["the PoC", "kleeout/test000002", "kleeout_1800s/test000002",
                                "kleeout_1800s/test000003", "side/test000009"]
      and stats["on_record"] == 8 and stats["duplicate"] == 3 and stats["unreadable"] == 1
      and stats["with_other_objects"] == 2, (items, stats))
items3, stats3 = B.inputs(dirs, 2, b"\x01\x00", cap=3, read=fake_read)
check("the cap keeps the PoC and spreads the rest; what it left out is stated",
      len(items3) == 3 and items3[0][0] == "the PoC" and stats3["left_out"] == 2, (items3, stats3))

check("a test's values are its symbolic objects beside the input and beside what the engine writes back",
      B.values([("vp_input", b"\1"), ("vp_fmt", b"%s"), ("vp_rec", b"\0"), ("vp_mismatch", b"\0"), ("vp_hv_7_0_0", b"\2"),
                ("vp_unsound_addr", b"\0"), ("vp_intro_reach", b"\0"), ("vp_impact", b"\3")])
      == [("vp_fmt", b"%s"), ("vp_hv_7_0_0", b"\2"), ("vp_impact", b"\3")])

print("4. the replay")
calls = []


def fake_one(binary, work, n, inp, other=()):
    calls.append((inp, tuple(other)))
    return slot(EN.K_REC, inp, **(REMOVED if inp == b"\x01\x00" else AGREE))


slots = B.replay("twin", os.path.join(tmp, "runs"), 2, items, jobs=2, run_one=fake_one)
check("one process an input where a test carries other objects, each with its objects",
      len(slots) == 5 and all(s is not None for s in slots)
      and (b"\x03\x00", (("vp_fmt", b"%s"),)) in calls and (b"\x03\x00", (("vp_fmt", b"%d"),)) in calls, calls)
plain = [i for i in items if not i[2]]
got = []
slots_b = B.replay("twin", os.path.join(tmp, "runs"), 2, plain, run_batch=lambda: got.append(1) or
                   [slot(EN.K_REC, w, **AGREE) for _l, w, _o in plain])
check("a domain of at most eight bytes with no other object runs as one batch", got == [1] and len(slots_b) == 3)
slots0 = B.replay("twin", os.path.join(tmp, "runs"), 2, items, jobs=1, budget_s=-1, run_one=fake_one)
check("past the time budget an input is not run", slots0 == [None] * 5)
t = B.tally(items, slots, True)
v, why = B.decide(t, True)
lines = B.report(stats, t, v, why, 1.5)
text = "\n".join(lines)
check("the transcript block states the inputs on record, replayed, skipped, violating, removed and differing",
      "on record: 8 test input(s) in kleeout, kleeout_1800s, side" in text and "replayed: 5 input(s)" in text
      and "measured: 5" in text and "1 fail M in the vulnerable version, 1 of them removed" in text
      and "bounded by concrete execution" in text and "no impact is counted" in text, text)
t0 = B.tally(items, slots0, True)
v0, why0 = B.decide(t0, True)
check("with nothing measured the block says EXPLORATION_PARTIAL stands",
      v0 is None and "EXPLORATION_PARTIAL stands" in "\n".join(B.report(stats, t0, v0, why0, 0.1)))

print("5. the switch and the readers")
os.environ.pop("VP_BOUNDED_CONCRETE", None)
check("off unless the run environment turns it on", not B.on())
os.environ["VP_BOUNDED_CONCRETE"] = "1"
check("VP_BOUNDED_CONCRETE=1 turns it on", B.on())
os.environ.pop("VP_BOUNDED_CONCRETE")
rsrc = open(os.path.join(SRC, "differential_analysis", "run.py")).read()
m = re.search(r"\nBOUNDED = None\nif isinstance\(v, C\.Feedback\) and v\.signal == \"EXPLORATION_PARTIAL\":\n(.*?)\n\n",
              rsrc, re.S)
check("run.py asks only where the differential run ended EXPLORATION_PARTIAL, and only with the switch on",
      bool(m) and "concrete_bound.on()" in m.group(1) and "concrete_bound.judge(" in m.group(1))
check("run.py files the evidence in the handoff and reviews no bounded verdict",
      '"evidence": concrete_bound.EVIDENCE' in rsrc and "own_edit.review_on() and BOUNDED is None" in rsrc)
vsrc = open(os.path.join(SRC, "verify.py")).read()
check("verify.py runs no count for a bounded verdict and says so",
      'startswith("BOUNDED")' in vsrc and "no impact is counted for it" in vsrc
      and "impact output: not counted (bounded verdict)" in vsrc)
sys.path.insert(0, SRC)
import record_run                                                    # noqa: E402
res = record_run.verdict_line(f"x\nVERDICT: {C.FIXES_BUT_CHANGES}   [BOUNDED_17]\nHARNESS: own\n")
check("record_run files the verdict with its qualifier and the evidence",
      res.get("verdict") == C.FIXES_BUT_CHANGES and res.get("completeness") == "BOUNDED_17"
      and res.get("evidence") == "bounded_concrete", res)
res = record_run.verdict_line(f"x\nVERDICT: {C.PATCH_VERIFIED}   [EXHAUSTIVE]\nHARNESS: own\n")
check("a symbolic verdict carries no such evidence", "evidence" not in res, res)

print("6. the shim: a test's value for a symbolic object beside the domain bytes")
PROG = r"""
#include <stdint.h>
#include <stddef.h>
struct vp_record { uint32_t magic; uint8_t hit, viol_v, viol_p, eq, unsound, nobs, ret_eq, mem_eq; };
void klee_make_symbolic(void *, size_t, const char *);
void vp_native_emit(const struct vp_record *, const char *);
int vp_probe_viol(int v) { (void)v; return 0; }
void __real_vp_probe_running(int v) { (void)v; }
void __real_vp_bound_check_w(int v, const void *a, uint64_t n) { (void)v; (void)a; (void)n; }
void __real_vp_bound_check_range(int v, const void *a, uint64_t n) { (void)v; (void)a; (void)n; }
void __real_vp_harness_setup(void) { }
static unsigned char vp_input[9], vp_fmt[2], vp_fmt2[2];
int vp_klee_main(void)
{
    klee_make_symbolic(vp_input, sizeof vp_input, "vp_input");
    klee_make_symbolic(vp_fmt, sizeof vp_fmt, "vp_fmt");
    klee_make_symbolic(vp_fmt2, sizeof vp_fmt2, "vp_fmt");
    struct vp_record r = {0};
    r.hit = vp_fmt[0]; r.viol_v = vp_fmt[1]; r.viol_p = vp_fmt2[0]; r.eq = vp_input[8];
    vp_native_emit(&r, "vp_rec");
    return 0;
}
"""
if shutil.which("clang-14"):
    open(os.path.join(tmp, "obj.c"), "w").write(PROG)
    binary = os.path.join(tmp, "obj")
    EN.build(os.path.join(tmp, "obj.c"), binary, 1, 8, taint=False)
    s0 = B._run_one(binary, os.path.join(tmp, "o0"), 1, bytes([5]))
    check("with no value on hand the shim refuses the object by name, as before",
          s0.kind == EN.K_REFUSE and s0.suffix == "vp_fmt", (s0.kind, s0.suffix))
    s1 = B._run_one(binary, os.path.join(tmp, "o1"), 1, bytes([5]), [("vp_fmt", b"\x07\x09"), ("vp_fmt", b"\x0b\x00")])
    check("with the test's values each object takes its own, in creation order",
          s1.kind == EN.K_REC and s1.rec[1:5] == (7, 9, 11, 5), (s1.kind, s1.rec, s1.suffix))
    s2 = B._run_one(binary, os.path.join(tmp, "o2"), 1, bytes([5]), [("vp_fmt", b"\x07\x09")])
    check("a test that holds fewer objects than the run makes is refused at the first one missing",
          s2.kind == EN.K_REFUSE and s2.suffix == "vp_fmt", (s2.kind, s2.suffix))
    s3 = B._run_one(binary, os.path.join(tmp, "o3"), 1, bytes([5]), [("vp_fmt", b"\x07"), ("vp_fmt", b"\x0b\x00")])
    check("a value of another size is not taken", s3.kind == EN.K_REFUSE, (s3.kind, s3.rec))
    try:
        EN.build(os.path.join(tmp, "obj.c"), binary + "_t", 1, 8, taint=True)
        s4 = B._run_one(binary + "_t", os.path.join(tmp, "o4"), 1, bytes([5]),
                        [("vp_fmt", b"\x07\x09"), ("vp_fmt", b"\x0b\x00")])
        check("the same under DFSan, the build the twin uses", s4.kind == EN.K_REC and s4.rec[1:5] == (7, 9, 11, 5),
              (s4.kind, s4.rec, s4.suffix))
    except RuntimeError as e:
        print(f"  skip: no DFSan build on this host ({str(e)[:80]})")
else:
    print("  skip: clang-14 is not on this host")
shutil.rmtree(tmp, ignore_errors=True)
print("ALL TESTS PASSED" if not fails else f"{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
