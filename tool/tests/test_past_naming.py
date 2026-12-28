#!/usr/bin/env python3
"""The callee a run calls past its recording is named by the runtime's mark, and a callee named by
CALL_PAST_RECORDING is refused only while the harness still returns the stub's zero past the recording. Host only."""
import inspect, os, struct, sys, tempfile, types

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis")]
import loop as L                                                                 # noqa: E402
import harness_check as HC                                                       # noqa: E402
import materialize as MAT                                                        # noqa: E402

FAILS = []
N = [0]


def check(name, cond, note=""):
    N[0] += 1
    print(("  ok:   " if cond else "  FAIL: ") + name + (("   " + str(note)[:300]) if (note and not cond) else ""))
    if not cond:
        FAILS.append(name)


def ktest(path, objs):
    b = b"KTEST" + struct.pack(">I", 3) + struct.pack(">I", 0) + struct.pack(">II", 0, 0) + struct.pack(">I", len(objs))
    for nm, data in objs:
        b += struct.pack(">I", len(nm)) + nm.encode() + struct.pack(">I", len(data)) + data
    with open(path, "wb") as fh:
        fh.write(b)


TABLE = '''
unsigned long long vp_rr_ret(int c)
{
    unsigned k = vp_rr_seq[c]++;
    switch (c) {
    case 0: switch (k) {  /* sc_do_log */
        case 0: return 0x0ULL;
        } break;
    case 1: switch (k) {  /* sc_list_files */
        case 0: return 0x2ULL;
        } break;
    case 2: switch (k) {  /* sc_pkcs15init_authenticate */
        case 0: return 0x0ULL;
        } break;
    case 3: switch (k) {  /* sc_print_path */
        case 0: return 0x19a74a0ULL;
        } break;
    }
%s
}
'''
HEAD = '''int sc_pkcs15init_rmdir(void *p, void *d);
__attribute__((weak)) void vp_rr_past(void);
__attribute__((weak)) void vp_rr_past_c(int);
const char vp_rr_names[] = "sc_do_log,sc_list_files,sc_pkcs15init_authenticate,sc_print_path";
static unsigned vp_rr_seq[4];
void vp_harness_call(void) { sc_pkcs15init_rmdir(0, 0); }
'''
# the draft's fallback (the template), ROUND1 (the mark kept, the zero kept), ROUND2 (a symbolic
# result past the recording), a fallback that drops the mark, and one that runs a summary function of its own
DRAFT = HEAD + TABLE % "    if (vp_rr_past_c) vp_rr_past_c(c); else if (vp_rr_past) vp_rr_past();   /* counted and named */\n    return 0;   /* past the recording: a stub's zero */"
ROUND1 = HEAD + TABLE % "    if (vp_rr_past) vp_rr_past();   /* counted (engine: past_recording) */\n    return 0;   /* past the recording: a stub's zero (influences=none, see VP_STUB_PLAN) */"
ROUND2 = HEAD + TABLE % '''    if (vp_rr_past) vp_rr_past();   /* counted (engine: past_recording) */
#ifdef VP_UNDER_KLEE
    { unsigned long long vp_summary;
      klee_make_symbolic(&vp_summary, sizeof vp_summary, "vp_rr_past_summary");
      return vp_summary; }
#else
    return 0;   /* native: kept deterministic */
#endif'''
DROPPED = HEAD + TABLE % "    return 0;"
OWNSUM = HEAD + "static unsigned long long vp_sum_sc_do_log(void) { return 1; }\n" + TABLE % '''    if (vp_rr_past_c) vp_rr_past_c(c);
    if (c == 0) return vp_sum_sc_do_log();
    return 0;'''
NOREPLAY = HEAD.replace('"sc_do_log,sc_list_files,sc_pkcs15init_authenticate,sc_print_path"', '"sc_list_files,sc_pkcs15init_authenticate,sc_print_path"') + TABLE % "    if (vp_rr_past_c) vp_rr_past_c(c);\n    return 0;"

print("[the runtime's mark names the callee]")
d = tempfile.mkdtemp(prefix="past_naming_")
ktest(os.path.join(d, "test000001.ktest"), [("vp_input", b"\x00" * 4), ("vp_past", b"\x03")])          # callee 1
ktest(os.path.join(d, "test000002.ktest"), [("vp_input", b"\x01" * 4), ("vp_past", b"\x01"), ("vp_mfail", b"\x01")])  # unnamed, violating
ktest(os.path.join(d, "test000003.ktest"), [("vp_input", b"\x02" * 4)])                                # no call past the recording
ktest(os.path.join(d, "test000004.ktest"), [("vp_input", b"\x03" * 4), ("vp_past", b"\x02"), ("vp_past", b"\x05")])  # callees 0 and 3
rec = L.past_recording(d, ROUND1)
check("paths past the recording are counted", rec["paths"] == 3 and rec["total"] == 4, rec)
check("a mark of c + 2 names the callee", rec["callees"].get("sc_list_files") == 1 and rec["callees"].get("sc_do_log") == 1
      and rec["callees"].get("sc_print_path") == 1, rec["callees"])
check("a mark of 1 (the runtime's unnamed mark) counts as unnamed", rec["unnamed"] == 1, rec)
check("the violating path is counted", rec["violating"] == 1, rec)

print("[the request names only the callees the run went past]")
target = types.SimpleNamespace(function="f", source_tree=lambda: "/tree")
reqs = L.past_requests(target, None, "f", {"paths": 2, "total": 9, "violating": 0, "callees": {"sc_list_files": 2}, "unnamed": 0}, ROUND1)
check("one request, for the named callee", [r["callee"] for r in reqs] == ["sc_list_files"], [r["callee"] for r in reqs])
reqs = L.past_requests(target, None, "f", {"paths": 2, "total": 9, "violating": 0, "callees": {}, "unnamed": 2}, ROUND1)
check("an unnamed run still names every replayed callee (the old runtime's mark)", len(reqs) == 4, len(reqs))

print("[the runtime and the template]")
rt = open(os.path.join(SRC, "runtime", "vp_probes.c")).read()
check("the runtime defines vp_rr_past_c, one mark per callee per path", "void vp_rr_past_c(int c)" in rt
      and "vp__past_named" in rt and '(unsigned char)(c + 2)' in rt)
src = inspect.getsource(MAT)
check("the template's fallback calls it and declares it weak", "vp_rr_past_c(c); else if (vp_rr_past) vp_rr_past();" in src
      and "void vp_rr_past_c(int);" in src and "vp_pc" not in src)

print("[the no-way-back rule by the rule that named the callee]")
REC = {"sc_do_log": {"round": 1, "by": "CALL_PAST_RECORDING"}}
C2 = {"sc_do_log": 1}
check("named_round and named_by read both forms", HC.named_round(REC["sc_do_log"]) == 1 and HC.named_by(REC["sc_do_log"]) == "CALL_PAST_RECORDING"
      and HC.named_round(1) == 1 and HC.named_by(1) == "C2")
check("round 1's fallback returns the stub's zero", HC.past_fallback_zero(ROUND1) is True)
check("round 2's fallback gives a symbolic result", HC.past_fallback_zero(ROUND2) is False)
check("a fallback calling a summary function of the harness is modelled", HC.past_fallback_zero(OWNSUM) is False)
check("a fallback with nothing after the switch is the stub's zero", HC.past_fallback_zero(DROPPED) is True)
check("round 1 is a way back for a CALL_PAST_RECORDING-named callee", HC.ways_back(ROUND1, REC) == [("sc_do_log", "past")], HC.ways_back(ROUND1, REC))
check("round 2 is not: the recorded calls replayed, the calls past the recording summarized", HC.ways_back(ROUND2, REC) == [], HC.ways_back(ROUND2, REC))
check("a summary function reached from the fallback is not a way back either", HC.ways_back(OWNSUM, REC) == [])
check("a callee no longer replayed is not a way back", HC.ways_back(NOREPLAY, REC) == [])
check("a C2-named callee replayed at its recorded value is still refused", HC.ways_back(ROUND2, C2) == [("sc_do_log", "recorded")], HC.ways_back(ROUND2, C2))
check("replays_named keeps the meaning", HC.replays_named(ROUND2, C2) == ["sc_do_log"] and HC.replays_named(ROUND2, REC) == [])
both = {"sc_do_log": {"round": 1, "by": "CALL_PAST_RECORDING"}, "sc_print_path": 2}
check("mixed names: each callee by its own rule", HC.ways_back(ROUND2, both) == [("sc_print_path", "recorded")], HC.ways_back(ROUND2, both))

print("[the C3 lock keeps the mark]")
out = HC.locked_check(DRAFT, DROPPED, "sc_pkcs15init_rmdir")
check("dropping vp_rr_past from vp_rr_ret is a C3 failure", any("past-recording mark" in x for x in out), out)
out = HC.locked_check(DRAFT, ROUND2, "sc_pkcs15init_rmdir")
check("round 2 keeps the mark: no such failure", not any("past-recording mark" in x for x in out), out)
out = HC.locked_check(DRAFT, OWNSUM, "sc_pkcs15init_rmdir")
check("the named mark alone satisfies the lock", not any("past-recording mark" in x for x in out), out)

print("[the loop names with the reason]")
sa = inspect.getsource(L.LoopState.after_round)
check("after_round names a callee with CALL_PAST_RECORDING as the reason", '{"round": rnd + 1, "by": SIG_REC}' in sa)
ck = inspect.getsource(HC.check)
check("the check refuses a way back by its kind", "ways_back(agent_text, named or {}" in ck and 'how == "past"' in ck
      and "still returns the stub's zero past the recording" in ck)

print()
if FAILS:
    print("FAILURES: " + "; ".join(FAILS))
    sys.exit(1)
print(f"ALL TESTS PASSED ({N[0]} checks)")
