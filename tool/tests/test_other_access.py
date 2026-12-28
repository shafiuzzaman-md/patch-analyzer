#!/usr/bin/env python3
"""A violation of M at another access to the target object is part of V.
M is the bound on the object at every dereference, so the loop asks the agent
once per site (bound the input on cited source, or state the state reachable) and admits the round when the question
is left unsettled; the sites go into the contract's record and its admitted summary.

Checked: signal_of raises VIOLATION_AT_OTHER_ACCESS for a site no round has listed, and not for one already asked;
the next criterion then decides (ENVIRONMENT_INCOMPLETE, CALL_PAST_RECORDING, COVERAGE_INCOMPLETE, or admitted); a
fault off the target object (ENV) and an unconfirmed input (VAL) are refused; other_asked reads the rounds;
the record carries other_access and other_access_line states it; the signal and prompt texts say the question is
asked once. Ends with ALL TESTS PASSED.
"""
import os, shutil, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import loop as LP                                                            # noqa: E402
import signals as SIG                                                        # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:600]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


def viol(i, at, site="card-setcos.c:877", fn="parse_sec_attr_44"):
    return {"ktest": f"test{i:06d}", "kind": "redzone", "site": site, "function": fn,
            "line": int(site.split(":")[1]) if site else None, "at_reported_access": at,
            "input": f"{3 + i:02x}002c2c2c2c2c2c0300000000000000", "message": ""}


REP = "card-setcos.c:791"
FB = {"violations": [viol(i, False) for i in range(11)] + [viol(20, False, "card-setcos.c:803"), viol(30, True, REP)],
      "coverage": {"slice": {"covered": 14, "missing": []}, "impacted": {}}}
SC = {"slice": {"in": []}, "impacted": {}}
VAL = {"replayed": 13, "confirmed": 13}
KF = {"exploration_completed": False}
SITES = {"card-setcos.c:877", "card-setcos.c:803"}

print("[asked once]")
cr = LP.criteria(FB, SC, VAL, KF)
sig, det = LP.signal_of(cr)
check("a site no round listed is put to the agent", sig == LP.SIG_OTHER and "card-setcos.c:877 in parse_sec_attr_44 on 11 path(s)" in det, (sig, det))
check("the round is admissible all the same (V, VAL hold)", LP.admissible(cr), cr)
check("once asked, the same criteria admit the round", LP.signal_of(cr, SITES) == (None, ""), LP.signal_of(cr, SITES))
check("asking about one site leaves the other to ask", LP.signal_of(cr, {"card-setcos.c:877"})[0] == LP.SIG_OTHER
      and "card-setcos.c:803" in LP.signal_of(cr, {"card-setcos.c:877"})[1]
      and "card-setcos.c:877" not in LP.signal_of(cr, {"card-setcos.c:877"})[1], LP.signal_of(cr, {"card-setcos.c:877"}))
check("the criteria line still shows the sites", "other access card-setcos.c:877 x11; card-setcos.c:803 x1" in LP.criteria_line(cr), LP.criteria_line(cr))

print("[the next criterion decides after the question]")
env = LP.criteria(FB, SC, VAL, dict(KF, env_null=["p"]))
check("a fault off the target object through a null pointer is still refused", LP.signal_of(env, SITES)[0] == LP.SIG_ENV)
check("and the question comes first the first time", LP.signal_of(env)[0] == LP.SIG_OTHER)
past = LP.criteria(FB, SC, VAL, KF, past={"paths": 31357, "total": 46940, "callees": {"sc_log": 31357}})
check("a path past the recording is still refused (CALL_PAST_RECORDING), and blocks admission",
      LP.signal_of(past, SITES)[0] == LP.SIG_REC and not LP.admissible(past), LP.signal_of(past, SITES))
gap = dict(FB, coverage={"slice": {"covered": 13, "missing": [913]}, "impacted": {}})
check("a missing slice line still asks for coverage", LP.signal_of(LP.criteria(gap, SC, VAL, KF), SITES)[0] == LP.SIG_COV)
check("an unconfirmed violating input is still REPLAY_NOT_CONFIRMED",
      LP.signal_of(LP.criteria(FB, SC, {"replayed": 13, "confirmed": 12}, KF), SITES)[0] == LP.SIG_VAL)
none_at = {"violations": [viol(0, False)], "coverage": FB["coverage"]}
check("no violation at the reported access is still VIOLATION_NOT_AT_ACCESS", LP.signal_of(LP.criteria(none_at, SC, VAL, KF), SITES)[0] == LP.SIG_SITE)
MARK = "/* VP_OTHER_ACCESS: card-setcos.c:877 the attribute length byte is read from the card as it is */\n"
cr2 = LP.criteria(FB, SC, VAL, KF, harness_text=MARK)
check("a stated reason still settles a site without the question", LP.signal_of(cr2)[0] == LP.SIG_OTHER and "card-setcos.c:803" in LP.signal_of(cr2)[1]
      and "877" not in LP.signal_of(cr2)[1], LP.signal_of(cr2))
check("the best round still prefers a settled site", LP.held_rank(LP.criteria(FB, SC, VAL, KF, harness_text=MARK + "/* VP_OTHER_ACCESS: card-setcos.c:803 reachable: the loop reads every byte */"))
      < LP.held_rank(cr))

print("[the loop's rounds]")
root = tempfile.mkdtemp(prefix="vp_test_other_access_", dir=os.environ.get("TMPDIR"))
st = LP.LoopState(None, 16, root)
st.rounds = [{"round": 1, "other": []}, {"round": 2}]
check("no round listed a site: nothing asked", st.other_asked() == set())
st.rounds.append({"round": 3, "other": ["card-setcos.c:877", "card-setcos.c:803"], "signal": LP.SIG_OTHER})
check("a round that listed the sites asked about them", st.other_asked() == SITES, st.other_asked())
check("so the next identical round is admitted", LP.signal_of(cr, st.other_asked()) == (None, ""))
check("a new site in a later round is asked once more", LP.signal_of(LP.criteria(
    dict(FB, violations=FB["violations"] + [viol(40, False, "card-setcos.c:913")]), SC, VAL, KF), st.other_asked())[0] == LP.SIG_OTHER)

print("[the record]")
st.held = {"criteria": cr, "t": None}
rec = st.record()
check("the record carries the other accesses", [o["site"] for o in rec.get("other_access") or []] == ["card-setcos.c:877", "card-setcos.c:803"]
      and rec["other_access"][0]["paths"] == 11 and rec["other_access"][0]["function"] == "parse_sec_attr_44"
      and rec["other_access"][0]["why"] is None and len(rec["other_access"][0]["inputs"]) == 4, rec.get("other_access"))
line = LP.other_access_line(rec)
check("and the admitted summary states them", line == "V includes violations of M at other accesses to the target object: "
      "card-setcos.c:877 in parse_sec_attr_44 (11 path(s), not settled by the agent); card-setcos.c:803 in parse_sec_attr_44 (1 path(s), not settled by the agent)", line)
st.held = {"criteria": LP.criteria({"violations": [viol(30, True, REP)], "coverage": FB["coverage"]}, SC, VAL, KF), "t": None}
check("a contract with none has no such line", "other_access" not in st.record() and LP.other_access_line(st.record()) is None)
check("a record from an earlier version has none", LP.other_access_line({"label": "partial"}) is None)
st.held = {"criteria": cr2, "t": None}
check("a stated reason is recorded as such", "stated reachable" in LP.other_access_line(st.record()) and "not settled" in LP.other_access_line(st.record()))

print("[the texts]")
check("the signal text says the question is asked once", "asked once" in SIG.text(LP.SIG_OTHER) and "stays in V" in SIG.text(LP.SIG_OTHER))
import inspect                                                               # noqa: E402
src = inspect.getsource(LP)
check("the prompt says so too", "It is asked once: left\n  unsettled, the violation stays in V" in src)
check("the signal stays a loop signal", LP.SIG_OTHER in LP.LOOP_SIGNALS and LP.SIG_OTHER in SIG.AGENT_VISIBLE)

shutil.rmtree(root, ignore_errors=True)
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
