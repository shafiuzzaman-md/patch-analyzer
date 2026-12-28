"""test_edit_reuse.py -- the patches of one vulnerability reuse each other's accepted harness edits:
(a) an accepted edit is kept per task and H, and another candidate reads it, not its own; (b) it is applied to
another candidate's draft with fuzz and offered as the starting harness; (c) one that does not apply is still shown;
(d) edit() records each accepted edit and gives the prompt the reuse text."""
import inspect, os, sys, tempfile
SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), os.path.join(SRC, "differential_analysis")]
import own_edit                                                       # noqa: E402

FAILS = []


def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  {detail}"))
    if not cond:
        FAILS.append(name)


class T:
    name = "arvo1"


root = tempfile.mkdtemp()
os.environ["VP_SHARED_EDITS_ROOT"] = os.path.join(root, "edits")
sd = own_edit.shared_dir(T(), "the harness H")
check("(a) the store is per task and H", sd and os.path.basename(sd).startswith("arvo1_")
      and sd != own_edit.shared_dir(T(), "another H"), sd)
draft_a = "/* pre-state of a: 1 */\nint vp_harness_setup(void)\n{\n    return 0;\n}\n/* tail */\n"
agent_a = draft_a.replace("/* tail */\n", "long added_call(long x)\n{\n    return x;\n}\n/* tail */\n")
import difflib
diff = "".join(difflib.unified_diff(draft_a.splitlines(True), agent_a.splitlines(True), "harness_own_draft.c", "harness.c"))
own_edit.record_shared(sd, "gemini", {"cand": "gemini", "signal": "REVIEW", "time": 1.0, "additions": [{"stub": "added_call"}],
                                      "flags": ["AGENT_STUB_HAVOC"], "agent_diff": diff})
got = own_edit.shared_edits(sd, "gpt")
check("(a) another candidate reads the edit", [e["cand"] for e in got] == ["gemini"], got)
check("(a) a candidate does not read its own", own_edit.shared_edits(sd, "gemini") == [])
draft_b = draft_a.replace("pre-state of a: 1", "pre-state of b: 7")
text, start = own_edit.reuse_text(got, draft_b, tempfile.mkdtemp())
check("(b) the edit applies to another candidate's draft, its own pre-state kept",
      start is not None and "long added_call(long x)" in start and "pre-state of b: 7" in start, start)
check("(b) the prompt offers it as the start", "gemini's edit, applied to your draft" in text and "it applies" in text, text)
text2, start2 = own_edit.reuse_text(got, "completely different\n", tempfile.mkdtemp())
check("(c) an edit that does not apply is still shown", start2 is None and "does not apply" in text2 and "added_call" in text2)
src = inspect.getsource(own_edit.edit)
check("(d) edit() records the accepted edit and passes the reuse text",
      "record_shared(sd, cand" in src and "reuse=reuse" in src and "{reuse}" in own_edit.PROMPT)
os.environ.pop("VP_SHARED_EDITS_ROOT", None)
print("ALL TESTS PASSED" if not FAILS else f"{len(FAILS)} FAILED")
sys.exit(1 if FAILS else 0)
