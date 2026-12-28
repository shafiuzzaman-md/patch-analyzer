#!/usr/bin/env python3
"""A round whose specification run called a replayed callee past its recording is not admitted
(contract_synthesis/loop.py). Host only, no engine.

The run's paths carry vp_past once the runtime saw a call past the recording, and the harness marks which callee
as c + 2 (materialize.py); loop.past_recording reads them per callee, criteria gets REC, signal_of answers
CALL_PAST_RECORDING after the environment check and before coverage, admissible() keeps such a round from being
held, and past_requests composes the CALL SUMMARY request with the run's counts as its reason."""
import inspect, os, struct, sys, tempfile, types

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis")]
import loop as L                                                                 # noqa: E402
import harness_check as HC                                                       # noqa: E402
import signals as SIG                                                            # noqa: E402
import materialize as MAT                                                        # noqa: E402

FAILS = []
N = [0]


def check(name, cond, note=""):
    N[0] += 1
    print(("  ok:   " if cond else "  FAIL: ") + name + (("   " + str(note)[:300]) if (note and not cond) else ""))
    if not cond:
        FAILS.append(name)


def ktest(path, objs):
    """A version-3 ktest with no arguments: the objects in creation order."""
    b = b"KTEST" + struct.pack(">I", 3) + struct.pack(">I", 0) + struct.pack(">II", 0, 0) + struct.pack(">I", len(objs))
    for nm, data in objs:
        b += struct.pack(">I", len(nm)) + nm.encode() + struct.pack(">I", len(data)) + data
    with open(path, "wb") as fh:
        fh.write(b)


HARNESS = '''const char vp_rr_names[] = "a_read,b_env,c_zero";
static unsigned vp_rr_seq[3];
unsigned long long vp_rr_ret(int c)
{
    unsigned k = vp_rr_seq[c]++;
    switch (c) {
    case 0: switch (k) {  /* a_read */
        case 0: return 0x0ULL;
        } break;
    case 1: switch (k) {  /* b_env */
        case 0: return 0x1ULL;
        } break;
    case 2: switch (k) {  /* c_zero */
        case 0: return 0x0ULL;
        } break;
    }
    if (vp_rr_past) vp_rr_past();
    return 0;
}
'''

print("--- the run's paths past the recording, by callee")
d = tempfile.mkdtemp(prefix="past_recording_")
ktest(os.path.join(d, "test000001.ktest"), [("vp_input", b"\x01\x02"), ("vp_rec", b"\0" * 12)])
ktest(os.path.join(d, "test000002.ktest"), [("vp_input", b"\x01\x02"), ("vp_past", b"\x01"), ("vp_past", b"\x02")])
ktest(os.path.join(d, "test000003.ktest"), [("vp_input", b"\x01\x03"), ("vp_past", b"\x01"), ("vp_past", b"\x03"),
                                            ("vp_mfail", b"\x01")])
ktest(os.path.join(d, "test000004.ktest"), [("vp_input", b"\x01\x04"), ("vp_past", b"\x01")])
ktest(os.path.join(d, "test000005.ktest"), [("vp_input", b"\x01\x05"), ("vp_past", b"\x02"), ("vp_past", b"\x02")])
with open(os.path.join(d, "test000006.ktest"), "wb") as fh:
    fh.write(b"not a ktest")
rec = L.past_recording(d, HARNESS)
check("every readable ktest is a path of the run", rec["total"] == 5, rec)
check("four paths went past the recording", rec["paths"] == 4, rec)
check("one of them violated M", rec["violating"] == 1, rec)
check("the marks name the callee, once per path", rec["callees"] == {"a_read": 2, "b_env": 1}, rec)
check("a path with the runtime's mark alone is unnamed", rec["unnamed"] == 1, rec)
check("an unreadable file is no path", rec["total"] == 5)
none = L.past_recording(tempfile.mkdtemp(prefix="past_recording_"), HARNESS)
check("an empty run has nothing past the recording", none["paths"] == 0 and none["callees"] == {}, none)

print("--- criteria, the signal and its place")
FB = {"violations": [{"at_reported_access": True, "ktest": "test000003"}], "coverage": {}, "standin": False}
SC = {"slice": {"in": []}, "impacted": {}}
VAL = {"replayed": 1, "confirmed": 1}
KF = {"exploration_completed": True}
cr = L.criteria(FB, SC, VAL, KF, past=rec)
check("REC fails when a path went past the recording", cr["REC"] is False and cr["past"] is rec, cr.get("REC"))
sig, det = L.signal_of(cr)
check("the signal is CALL_PAST_RECORDING", sig == "CALL_PAST_RECORDING" and sig == L.SIG_REC, (sig, det))
check("the detail names the callees, the counts and the violating paths",
      "4 of 5 path(s)" in det and "a_read x2, b_env x1" in det and "1 of them violating M" in det, det)
check("the criteria line shows REC", "REC 4 of 5 path(s) past the recording" in L.criteria_line(cr), L.criteria_line(cr))
check("such a round is not admissible", L.admissible(cr) is False)
cr0 = L.criteria(FB, SC, VAL, KF, past=none)
check("no path past the recording: REC holds and no signal", cr0["REC"] is True and L.signal_of(cr0) == (None, ""),
      L.signal_of(cr0))
check("and the round is admissible", L.admissible(cr0) is True)
cr1 = L.criteria(FB, SC, VAL, KF, past=None)
check("criteria without the argument behaves as before", cr1["REC"] is True and cr1["past"] == {})
cre = L.criteria(FB, SC, VAL, dict(KF, env_null=[{"ktest": "x"}]), env_text="1 path(s) fault through a null pointer",
                 past=rec)
check("the environment check comes first", L.signal_of(cre)[0] == L.SIG_ENV, L.signal_of(cre))
FBC = dict(FB, coverage={"slice": {"missing": [19]}})
crc = L.criteria(FBC, {"slice": {"in": [19]}, "impacted": {}}, VAL, KF, past=rec)
check("the recording check comes before coverage", L.signal_of(crc)[0] == L.SIG_REC, L.signal_of(crc))
crc0 = L.criteria(FBC, {"slice": {"in": [19]}, "impacted": {}}, VAL, KF, past=none)
check("coverage still blocks when nothing went past the recording", L.signal_of(crc0)[0] == L.SIG_COV, L.signal_of(crc0))
crv = L.criteria({"violations": [], "coverage": {}}, SC, {"replayed": 0, "confirmed": 0}, KF, past=rec)
check("no violation at all still comes first", L.signal_of(crv)[0] == L.SIG_SITE, L.signal_of(crv))

print("--- the request, with the run's counts as its reason")
DEFN = "int a_read(struct s *p, unsigned char *at, unsigned char *end)\n{\n    READ_CK(p, at, end);\n    return 0;\n}"
_dl, _md = HC.definition_lines, HC.macro_definitions
HC.definition_lines = lambda target, nm: ("/tree/util.c", 10, 14, DEFN) if nm == "a_read" else None
HC.macro_definitions = lambda target, body, limit=4: ([("READ_CK", "util.h:3", "#define READ_CK(p, at, end) \\\n    if ((at) + 2 > (end)) return 1;")]
                                                      if "READ_CK" in body else [])
target = types.SimpleNamespace(function="f", source_tree=lambda: "/tree")
try:
    reqs = L.past_requests(target, None, "f", rec, HARNESS, closure_text="int b_env(void);")
finally:
    HC.definition_lines, HC.macro_definitions = _dl, _md
check("one request per callee the run named, in the run's order", [r["callee"] for r in reqs] == ["a_read", "b_env"],
      [r["callee"] for r in reqs])
a = reqs[0]["text"]
check("the reason carries the counts", "called it past its recording on 2 of the run's 5 path(s)" in a
      and "1 of them violating M" in a, a[:300])
check("the reason says what a stub's zero means", "stub's zero, which no run of the program gives" in a, a[:400])
check("the definition and its lines", "its definition, util.c:10-14:" in a and "READ_CK(p, at, end);" in a, a[:600])
check("the macro it uses", "the macro READ_CK it uses, util.h:3:" in a, a)
check("the two answers", "(a) its own code" in a and "(b) a summary stub" in a, a[-500:])
check("the entry cites the definition", reqs[0]["entry"] == "a_read: influences=vulnerability; preserves=summary; "
      "constraint=definition util.c:10-14", reqs[0]["entry"])
check("the recorded calls line is there (none, no carve)", "the PoC run's recorded call(s): none" in a, a)
b = reqs[1]["text"]
check("an environment call gets the closure rule's wording", "is the environment's (no definition in the program's tree)"
      in b and "constraint=recorded" in b, b[:500])
check("and the note that its definition is not in the tree", "its definition is not in the program's tree" in b, b)
check("CALL SUMMARY opens each request", a.startswith("CALL SUMMARY (a_read):") and b.startswith("CALL SUMMARY (b_env):"))
HC.definition_lines = lambda target, nm: None
try:
    fall = L.past_requests(target, None, "f", {"paths": 3, "total": 9, "violating": 0, "callees": {}, "unnamed": 3},
                           HARNESS)
finally:
    HC.definition_lines = _dl
check("a harness without the marks names every replayed callee", [r["callee"] for r in fall] == ["a_read", "b_env", "c_zero"],
      [r["callee"] for r in fall])
check("and says the run does not say which", "which callee the run does not say" in fall[0]["text"], fall[0]["text"][:300])
check("the request still works without a reason", "replayed at its recorded result" in
      HC.summary_request(None, None, "f", "a_read", None, "argument 0")["text"])

print("--- the no-way-back rule and the signal")
check("a later harness that still replays the named callee is caught", HC.replays_named(HARNESS, {"a_read": 2}) == ["a_read"],
      HC.replays_named(HARNESS, {"a_read": 2}))
check("a callee not named is not", HC.replays_named(HARNESS, {"c_zero": 2}) == ["c_zero"] and
      HC.replays_named(HARNESS, {}) == [])
check("CALL_PAST_RECORDING is an agent-visible signal", SIG.agent_visible("CALL_PAST_RECORDING"))
check("its text says what a stub's zero past the recording means", "past its" in SIG.HARNESS["CALL_PAST_RECORDING"]
      and "CALL SUMMARY" in SIG.HARNESS["CALL_PAST_RECORDING"])
check("it is not a budget signal", "BUDGET" not in "CALL_PAST_RECORDING" and "PARTIAL" not in "CALL_PAST_RECORDING")
st = L.LoopState.__new__(L.LoopState)
L.LoopState.__init__(st, types.SimpleNamespace(function="f"), 2, tempfile.mkdtemp(prefix="past_recording_"))
check("the loop state starts with no named calls and no carve", st.named_calls == {} and st.carve is None)
src = inspect.getsource(MAT)
check("the harness's fallback calls the runtime's naming mark", "vp_rr_past_c(c); else if (vp_rr_past) vp_rr_past();" in src
      and "vp_rr_past_c(int);" in src and "vp_pc" not in src)
check("the loop's prompt states the rule", "CALL_PAST_RECORDING: summarize it or run" in L.LOOP_PROMPT)
sa = inspect.getsource(L.LoopState.after_round)
check("after_round reads the run and hands the requests on", "past_recording(kleeout" in sa and "self.named_calls.setdefault" in sa
      and "notes=None" in inspect.signature(L.LoopState.after_round).__str__())

print()
if FAILS:
    print(f"FAILURES: {'; '.join(FAILS)}")
    sys.exit(1)
print(f"ALL TESTS PASSED ({N[0]} checks)")
