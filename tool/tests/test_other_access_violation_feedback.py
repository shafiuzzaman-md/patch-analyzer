#!/usr/bin/env python3
"""A violation of M at an access other than the reported one is fed back, and the agent may bound an input
location on cited program source.

Checked: other_access lists the located violations away from the reported access per site (none for an unlocated
violation or the stand-in); VIOLATION_AT_OTHER_ACCESS is raised after V, VAL and COVERAGE_REDUCED and before
ENVIRONMENT_INCOMPLETE and COVERAGE_INCOMPLETE; a /* VP_OTHER_ACCESS: <site> <why> */ marker for that site settles
it; the best round prefers a settled one; a VP_RANGE_PLAN bound on an input location is accepted only after such a
violation, over the stated input bytes and constants, with every cited line naming the field; the domain lock lets
its klee_assume through and no other. Ends with ALL TESTS PASSED.
"""
import os, shutil, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import evidence as EV                                                        # noqa: E402
import harness_check as hc                                                   # noqa: E402
import loop as LP                                                            # noqa: E402
import signals as SIG                                                        # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:700]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


def viol(i, at, site="cram_encode.c:2779", fn="cram_encode_aux"):
    return {"ktest": f"test{i:06d}", "kind": "ptr", "site": site, "function": fn, "line": int(site.split(":")[1]) if site else None,
            "at_reported_access": at, "input": f"{0x24 + i:02x}000000", "message": ""}


FB = {"violations": [viol(0, False), viol(1, False), viol(2, False), viol(3, False),
                     viol(7, True, "cram_encode.c:3104")],
      "coverage": {"slice": {"covered": 30, "missing": []}, "impacted": {}}}
SC = {"slice": {"in": []}, "impacted": {}}
VAL = {"replayed": 5, "confirmed": 5}
KF = {"exploration_completed": True}

print("[the accesses other than the reported one]")
oth = LP.other_access(FB)
check("one site, 4 paths, its witness inputs, no reason", len(oth) == 1 and oth[0]["site"] == "cram_encode.c:2779"
      and oth[0]["paths"] == 4 and oth[0]["inputs"] == ["24000000", "25000000", "26000000", "27000000"]
      and oth[0]["why"] is None, oth)
check("an unlocated violation is not one", not LP.other_access({"violations": [viol(0, None), viol(1, None, None)]}))
check("a violation away from the access with no site is not one", not LP.other_access({"violations": [viol(0, False, None)]}))
check("the stand-in knows no site", not LP.other_access(dict(FB, standin=True)))
two = LP.other_access({"violations": [viol(0, False), viol(1, False, "cram_io.c:12", "g"), viol(2, True, "cram_encode.c:3104")]})
check("each site is listed once", [o["site"] for o in two] == ["cram_encode.c:2779", "cram_io.c:12"], two)

print("[the signal]")
check("the signal is a loop signal with a text", LP.SIG_OTHER == "VIOLATION_AT_OTHER_ACCESS" and LP.SIG_OTHER in LP.LOOP_SIGNALS
      and LP.SIG_OTHER in SIG.HARNESS and LP.SIG_OTHER in SIG.AGENT_VISIBLE and "VP_OTHER_ACCESS" in SIG.text(LP.SIG_OTHER))
cr = LP.criteria(FB, SC, VAL, KF)
sig, det = LP.signal_of(cr)
check("V, VAL and COV hold and the other access is signalled", cr["V"] and cr["VAL"] and cr["COV"] and sig == LP.SIG_OTHER, (sig, det))
check("the detail names the site, its paths and inputs", "cram_encode.c:2779 in cram_encode_aux on 4 path(s)" in det
      and "24000000" in det, det)
check("the criteria line shows it", "other access cram_encode.c:2779 x4" in LP.criteria_line(cr), LP.criteria_line(cr))
MARK = "/* VP_OTHER_ACCESS: cram_encode.c:2779 cram_encode_container passes any b->l_data the BAM record holds */\n"
cr2 = LP.criteria(FB, SC, VAL, KF, harness_text=MARK)
check("a stated reason for that site settles it", cr2["other"][0]["why"] and LP.signal_of(cr2) == (None, ""), LP.signal_of(cr2))
check("and the criteria line says so", "x4 (stated reachable)" in LP.criteria_line(cr2), LP.criteria_line(cr2))
check("a path before the file name is accepted", LP.other_access(FB, "/* VP_OTHER_ACCESS: cram/cram_encode.c:2779 reachable: no check */")[0]["why"])
for name, text in (("a marker for another line", "/* VP_OTHER_ACCESS: cram_encode.c:27790 reachable */"),
                   ("a marker for another file", "/* VP_OTHER_ACCESS: cram_io.c:2779 reachable */"),
                   ("a marker with no reason", "/* VP_OTHER_ACCESS: cram_encode.c:2779 */"),
                   ("the coverage marker", "/* VP_COVERAGE_REDUCED: cram_encode.c:2779 reachable */")):
    check(f"{name} does not", LP.signal_of(LP.criteria(FB, SC, VAL, KF, harness_text=text))[0] == LP.SIG_OTHER)
none_at = {"violations": [viol(0, False)], "coverage": FB["coverage"]}
check("V comes first", LP.signal_of(LP.criteria(none_at, SC, VAL, KF))[0] == LP.SIG_SITE)
check("then VAL", LP.signal_of(LP.criteria(FB, SC, {"replayed": 5, "confirmed": 4}, KF))[0] == LP.SIG_VAL)
check("then COVERAGE_REDUCED", LP.signal_of(LP.criteria(FB, SC, VAL, KF, reduced={"blocked": True, "lost": [3], "ref_round": 1}))[0] == LP.SIG_RED)
check("it precedes ENVIRONMENT_INCOMPLETE", LP.signal_of(LP.criteria(FB, SC, VAL, dict(KF, env_null=["p"])))[0] == LP.SIG_OTHER)
gap = dict(FB, coverage={"slice": {"covered": 29, "missing": [3101]}, "impacted": {}})
check("and COVERAGE_INCOMPLETE", LP.signal_of(LP.criteria(gap, SC, VAL, KF))[0] == LP.SIG_OTHER)
check("which returns once it is settled", LP.signal_of(LP.criteria(gap, SC, VAL, KF, harness_text=MARK))[0] == LP.SIG_COV)
only = {"violations": [viol(7, True, "cram_encode.c:3104")], "coverage": FB["coverage"]}
check("no other access, no signal", LP.signal_of(LP.criteria(only, SC, VAL, KF)) == (None, ""))

print("[the best round]")
check("a settled round is preferred to an unsettled one that covers more",
      LP.held_rank(LP.criteria(gap, SC, VAL, KF, harness_text=MARK)) < LP.held_rank(cr))
check("a round with none is preferred too", LP.held_rank(LP.criteria(only, SC, VAL, KF)) < LP.held_rank(cr))
check("a record from an earlier version ranks as settled", LP.held_rank({"env": 0, "covered": 30}) == (False, 0, -30))
root = tempfile.mkdtemp(prefix="vp_test_other_access_violation_feedback_", dir=os.environ.get("TMPDIR"))
st = LP.LoopState(None, 4, root)
st.rounds = [{"round": 1, "other": []}, {"round": 2}]
check("no round listed one: a bound on an input location is not admitted", not st.other_seen())
st.rounds.append({"round": 3, "other": ["cram_encode.c:2779"]})
check("a round listed one: it is", st.other_seen())
st.rounds, st.held = [], {"criteria": cr}
check("so does the held round of a resumed run", st.other_seen())

print("[a bound on an input location]")
os.makedirs(os.path.join(root, "cram"))
open(os.path.join(root, "cram", "enc.c"), "w").write(
    "int put(struct bam *b, char *out)\n{\n"                           # 1-2
    "    if (b->l_data > 35) return -1;\n"                             # 3 names the field
    "    return out[b->core.n] = 0;\n}\n")                              # 4


class T:
    function = "cram_encode_aux"
    source_file = "cram/enc.c"
    cflags = []

    def source_tree(self):
        return root


EXPR = "((unsigned)vp_in[0] | (unsigned)vp_in[1] << 8 | (unsigned)vp_in[2] << 16 | (unsigned)vp_in[3] << 24) <= 35"


def plan(expr=EXPR, src="enc.c:3", rng="0-3", name="b->l_data"):
    return f"/* VP_RANGE_PLAN\n * {name} (input bytes {rng}): assume={expr}; source={src}\n */\n"


sp = EV.state_plan(plan())
check("the line is read", len(sp) == 1 and sp[0]["name"] == "b->l_data" and sp[0]["bytes"] == (0, 3)
      and sp[0]["assume"] == EXPR and sp[0]["source"] == [("enc.c", "3")], sp)
check("it is no plan over a parameter", EV.check_range_plan(T(), "cram_encode_aux", plan()) == ([], [], {}))
f_, recs, ok = EV.check_state_plan(T(), plan(), 4, True)
check("accepted after a violation away from the reported access", not f_ and ok == [EXPR], f_)
check("its record carries the field, the bytes and the citation", recs and recs[0]["name"] == "b->l_data"
      and recs[0]["input_bytes"] == [0, 3] and recs[0]["ok"] and recs[0]["cited_only"] == ["cram/enc.c:3"], recs)
f_, recs, ok = EV.check_state_plan(T(), plan(), 4, False)
check("refused before one", f_ and "not at the reported access" in f_[0] and not ok and not recs[0]["ok"], f_)
for name, text, want in (
        ("a byte outside the stated ones", plan("vp_in[5] <= 35", rng="0-3"), "outside the stated bytes"),
        ("a byte past the input", plan("vp_in[6] <= 35", rng="0-7"), "outside the stated bytes"),
        ("another location of the harness", plan("vp_in[0] <= vp_r1"), "reads vp_r1"),
        ("a call", plan("vp_in[0] <= strlen(0)"), "reads strlen"),
        ("no input byte", plan("35 <= 36"), "states no assume"),
        ("a cited line that does not name the field", plan(src="enc.c:4"), "does not name l_data"),
        ("a cited line that does not resolve", plan(src="enc.c:40"), "does not resolve"),
        ("no citation", plan(src="the caller"), "no file:line is cited")):
    f_, recs, ok = EV.check_state_plan(T(), text, 4, True)
    check(f"refused: {name}", f_ and all(m.startswith("EVIDENCE: ") for m in f_) and any(want in m for m in f_) and not ok, f_)
f_, recs, ok = EV.check_state_plan(T(), plan("vp_in[0] <= 35", rng="0", name="len"), 4, True)
check("the field's leaf must be on the cited line", f_ and "does not name len" in f_[0], f_)
check("a harness with no such line has nothing to check", EV.check_state_plan(T(), "int x;\n", 4, True) == ([], [], []))

print("[the domain lock]")
draft = "void vp_harness_setup(void) { unsigned char *vp_in = vp_input(); vp_len = vp_in[0]; }\n"
agent = plan() + draft.replace("vp_len = vp_in[0]; }", "vp_len = vp_in[0];\n    klee_assume(" + EXPR.replace(" | ", "\n        | ") + "); }")
allow = hc.evidence_allows({}, set(), [EXPR])
lock = hc.locked_check(draft, agent, "F", allowed_assume=allow)
check("the accepted bound's klee_assume passes", not [m for m in lock if m.startswith("DOMAIN")], lock)
lock = hc.locked_check(draft, agent, "F", allowed_assume=hc.evidence_allows({}, set()))
check("and is refused without the plan", any(m.startswith("DOMAIN") for m in lock), lock)
check("the refusal names the form", any("input location" in m for m in lock if m.startswith("DOMAIN")), lock)
check("another expression over the same bytes is refused", not allow("klee_assume(vp_in[0] <= 34)"))
check("the earlier forms are unchanged", hc.evidence_allows({1: ("set", {101})}, set())("klee_assume(vp_a1 == 'e')")
      and not hc.evidence_allows({}, set())("klee_assume(vp_a1 == 'e')"))

shutil.rmtree(root, ignore_errors=True)
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
