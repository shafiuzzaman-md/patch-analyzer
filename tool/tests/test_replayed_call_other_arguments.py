"""test_replayed_call_other_arguments.py -- a replayed call given other arguments: its check is the tool's, and such a path is unexplored.

A replayed call answers with the result recorded for the PoC run's arguments. vp_rr_arg compares each recorded
integer argument and marks a path where one differs (vp_rr_mismatch). C2 refuses an edit that removes or changes
the check of a call H still replays, and a path that carries vp_mismatch is unexplored (REPLAY_ARG_MISMATCH,
uncounted), as a replayed write past its recorded object is. Ends with ALL TESTS PASSED."""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"),
                os.path.join(SRC, "differential_analysis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import harness_check as hc                                                        # noqa: E402
import engine                                                                     # noqa: E402
import classify                                                                   # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:400]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


ARM0 = ("    case 0: switch (vp_s) {  /* calloc */\n        case 0: switch (k) {\n"
        "            case 0: vp_r = 0x1ULL; vp_rn = 8; break;\n            default: return;\n            } break;\n"
        "        default: return;\n        } break;\n")
ARM1 = ("    case 1: switch (vp_s) {  /* f_len */\n        case 0: switch (k) {\n"
        "            case 1: vp_r = 0x4ULL; vp_rn = 8; break;\n            default: return;\n            } break;\n"
        "        default: return;\n        } break;\n")
TAIL = ("    if (n > vp_rn) n = vp_rn;\n    vp_m = n >= 8 ? ~0ULL : ((1ULL << (8 * n)) - 1);\n"
        "    if ((v & vp_m) == (vp_r & vp_m)) return;\n    if (vp_rr_mismatch) vp_rr_mismatch();\n")


def h(names="calloc,f_len", arms=ARM0 + ARM1, tail=TAIL, extra=""):
    return ('const char vp_rr_names[] = "%s";\nstatic unsigned vp_rr_seq[2];\n'
            "__attribute__((weak)) void vp_rr_mismatch(void);\n" % names + extra +
            "void vp_rr_arg(int c, int k, unsigned long long v, int n)\n{\n    unsigned vp_s = vp_rr_seq[c];\n"
            "    unsigned long long vp_r = 0, vp_m;\n    int vp_rn = 0;\n    switch (c) {\n" + arms +
            "    default: return;\n    }\n" + tail + "}\n")


D = h()
check("the draft against itself passes", hc.replay_arg_check(D, D) == [])
r = hc.replay_arg_check(D, h(arms=ARM0 + "    case 1: return;   /* f_len: the setup fills its object */\n"))
check("an arm that returns before the comparison is refused, naming the callee",
      len(r) == 1 and "f_len" in r[0] and "vp_rr_names" in r[0] and "unexplored" in r[0], r)
check("so is a changed recorded argument", len(hc.replay_arg_check(D, h(arms=ARM0 + ARM1.replace("0x4ULL", "0x5ULL")))) == 1)
check("and an arm left out while the call is still replayed", len(hc.replay_arg_check(D, h(arms=ARM0))) == 1)
check("a callee dropped from vp_rr_names with its arm is not refused (F runs it)",
      hc.replay_arg_check(D, h(names="calloc", arms=ARM0)) == [])
r = hc.replay_arg_check(D, h(tail=TAIL.replace("(v & vp_m) == (vp_r & vp_m)", "1")))
check("a changed comparison is refused", len(r) == 1 and "comparison" in r[0], r)
r = hc.replay_arg_check(D, h(extra="void vp_rr_mismatch(void) { }\n"))
check("a harness that defines vp_rr_mismatch is refused", any("vp_rr_mismatch" in x for x in r), r)
check("an H that replays nothing may leave vp_rr_arg empty",
      hc.replay_arg_check(D, h(names="", arms="", tail="    (void)c; (void)k; (void)v; (void)n;\n")) == [])
check("nothing is checked where the draft has no vp_rr_arg", hc.replay_arg_check("int x;\n", h(arms="")) == [])

notes = {"unattributed": 0, "unattributed_kinds": {}}
check("a path that carries vp_mismatch is unexplored", engine.replay_mismatched([("vp_mismatch", b"\x01")], notes, "t1"))
check("counted as a mismatch and as unattributed, under its own kind",
      notes["replay_mismatch"] == 1 and notes["unattributed"] == 1 and notes["unattributed_kinds"] == {"rrmismatch": 1}
      and notes["mismatch_ktests"] == ["t1"], notes)
check("a path without one is not", not engine.replay_mismatched([("vp_rec", b"\x00")], notes, "t2")
      and notes["unattributed"] == 1)

info = {"calls_added": [], "escapes_c": []}
notes2 = dict(notes, pinned=None, unsound=False)
try:
    sig = [b[0] for b in engine.blocking_signals(info, notes2, False)]
except KeyError as e:
    sig = [f"KeyError {e}"]
check("the run names the cause", "REPLAY_ARG_MISMATCH" in sig, sig)

removed = classify.Path(hit=True, viol_v=True, viol_p=False, eq=False)
v = classify.decide([removed], violation_present=True, exploration_completed=True,
                    blocked=[("REPLAY_ARG_MISMATCH", "on 3 path(s) ...")])
check("its paths are uncounted and the other paths decide", type(v).__name__ == "Verdict", v)
v2 = classify.decide([removed], violation_present=True, exploration_completed=True,
                     blocked=[("CALL_NOT_OBSERVED", "x")])
check("unlike a cause that blocks the comparison", type(v2).__name__ != "Verdict", v2)

agree = classify.Path(hit=True, viol_v=False, viol_p=False, eq=True)
v3 = classify.decide([agree], violation_present=True, exploration_completed=True,
                     blocked=[("REPLAY_ARG_MISMATCH", "on 99 path(s) ...")])
check("where the only violating paths were unexplored, the run names that cause, not a lost violation",
      type(v3).__name__ == "Feedback" and v3.signal == "REPLAY_ARG_MISMATCH", v3)
v4 = classify.decide([agree], violation_present=True, exploration_completed=True)
check("without uncounted paths the absence is still a lost violation",
      type(v4).__name__ == "Feedback" and v4.signal == "VIOLATION_LOST", v4)
sig2 = [b[0] for b in engine.blocking_signals(info, dict(notes2), True)]
check("the engine does not claim a lost violation while paths went uncounted", "VIOLATION_LOST" not in sig2, sig2)
sig3 = [b[0] for b in engine.blocking_signals(info, {"pinned": None, "unattributed": 0, "unattributed_kinds": {},
                                                     "unsound": False}, True)]
check("and still does when none did", "VIOLATION_LOST" in sig3, sig3)

print("ALL TESTS PASSED" if not fails else f"FAILED: {fails}")
sys.exit(1 if fails else 0)
