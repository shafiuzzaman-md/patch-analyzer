"""test_agent_validator.py -- the agent validates with the tool's own validator; the tool validates again after it
submits. (a) the candidate side's admission checks are one function, own_edit.validate_edit,
that edit() runs after submission and the agent's check_harness runs before it (VP_G2_CTX); (b) it refuses a
narrowing and reports an unchanged draft as such; (c) the agent's check_harness in synthesis also runs the loop's
NO-TOUCH, no-invented-value and BOUND checks (VP_L_HELD), and says when it has no loop state."""
import inspect, os, sys, tempfile
SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), os.path.join(SRC, "agent"),
                os.path.join(SRC, "differential_analysis")]
import own_edit, phase1_tools, synthesize                             # noqa: E402

FAILS = []


def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  {detail}"))
    if not cond:
        FAILS.append(name)


esrc = inspect.getsource(own_edit.edit)
check("(a) edit() validates every submitted harness with validate_edit", "validate_edit(target, ctx, agent, rd, cw)" in esrc)
check("(a) edit() hands the agent's tools the same context", 'os.environ["VP_G2_CTX"] = ctx_path' in esrc)
csrc = inspect.getsource(phase1_tools.Instruments.check_harness) + inspect.getsource(phase1_tools.Instruments._check_own)
check("(a) the agent's check_harness runs validate_edit on the candidate side", "own_edit.validate_edit(tgt, ctx, harness, d)" in csrc
      and 'own_phase() and os.environ.get("VP_G2_CTX")' in csrc)
check("(a) the agent is told to validate before submitting", "Validate before you submit" in own_edit.PROMPT)

draft = "void vp_harness_setup(void)\n{\n    int x = 0;\n}\n"
ctx = {"cand": "c", "N": 2, "d_alone": draft, "allowed": [], "recs": {}, "extent_free": False, "reach_on": True,
       "cand_text": "", "vcarve": None, "pcarve": None, "poc": [0, 0], "cand_c": "/nonexistent.c", "ppoc": {}}
v = own_edit.validate_edit(None, ctx, draft, tempfile.mkdtemp())
check("(b) the draft unchanged with nothing to widen is reported unchanged", v["unchanged"] and not v["fails"], v)
narrow = draft.replace("int x = 0;", "int x = 0;\n    klee_assume(x == 0);")
v = own_edit.validate_edit(None, ctx, narrow, tempfile.mkdtemp())
check("(b) an added klee_assume is refused", any(f.startswith("DOMAIN") for f in v["fails"]) and not v["unchanged"], v)

ssrc = inspect.getsource(synthesize.CarveProposer.agent_edit)
check("(c) synthesis writes the loop state the agent's validator reads", 'os.environ["VP_L_HELD"] = held_p' in ssrc)
lsrc = inspect.getsource(phase1_tools.Instruments._loop_extra)
check("(c) the agent's validator runs NO-TOUCH, no invented value and BOUND",
      "LOOP.no_touch(" in lsrc and "LOOP.invented(" in lsrc and "LOOP.bound_rules(" in lsrc)
os.environ.pop("VP_L_HELD", None)
got = phase1_tools.Instruments._loop_extra(None, {}, "", "", "", "", "", None, tempfile.mkdtemp())
check("(c) without loop state it says the tool checks them after submission", "the tool checks them after you submit" in got, got)
print("ALL TESTS PASSED" if not FAILS else f"{len(FAILS)} FAILED")
sys.exit(1 if FAILS else 0)
