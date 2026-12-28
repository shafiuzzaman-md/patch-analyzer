"""test_agent_drafts.py -- the division of labour: the tools give facts, feedback and validation; the
agent drafts and repairs. (a) synthesis hands the analysis's draft to the agent as a fact in round 1 and never returns it
for admission alone; VP_AGENT_DRAFTS=0 turns this off. (b) the candidate side reviews every verdict (REVIEW), except the
unchanged program's, and an unchanged harness keeps the verdict."""
import inspect, os, re, sys
SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), os.path.join(SRC, "differential_analysis")]
import synthesize, own_edit                                           # noqa: E402

FAILS = []


def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  {detail}"))
    if not cond:
        FAILS.append(name)


os.environ.pop("VP_AGENT_DRAFTS", None)
check("(a) the agent drafts by default", synthesize.agent_drafts())
os.environ["VP_AGENT_DRAFTS"] = "0"
check("(a) VP_AGENT_DRAFTS=0 turns it off", not synthesize.agent_drafts())
os.environ.pop("VP_AGENT_DRAFTS", None)
check("(a) the agent is told the draft is a fact, not an admitted harness",
      "a fact you are given, not an admitted harness" in synthesize.SIGNALS[synthesize.AGENT_DRAFTS])
src = inspect.getsource(synthesize.CarveProposer.propose)
i = src.find("self.g_drafts.append([harness_c")
tail = src[i:]
check("(a) after the analysis's draft is recorded, an agent-on round goes to the agent before any return",
      i > 0 and tail.find("return self.agent_edit(rnd, AGENT_DRAFTS") != -1
      and tail.find("return self.agent_edit(rnd, AGENT_DRAFTS") < tail.find("return dst"), tail[:400])
check("(a) the agent round picks the analysis's draft (its round has no signal yet, so it is not a failed PoC draft)",
      None not in synthesize.G_POC_FAILED)
check("(b) the review is on by default", own_edit.review_on({}))
check("(b) VP_G2_REVIEW=0 turns it off", not own_edit.review_on({"VP_G2_REVIEW": "0"}))
esrc = inspect.getsource(own_edit.edit)
check("(b) a review may widen with a VP_REACH_PLAN", 'reach_on = signal in ("CANDIDATE_DELTA_NOT_REACHED", REVIEW)' in esrc)
check("(b) a review whose harness is unchanged keeps the verdict", 'rec["reviewed"] = True' in esrc
      and "the verdict stands" in esrc)
check("(b) the review is never skipped for lack of an allowed edit",
      "not reach_on and signal != REVIEW" in esrc)
rsrc = open(os.path.join(SRC, "differential_analysis", "run.py")).read()
m = re.search(r"if own_edit\.review_on\(\)(.*?)\nprint\(f\"\\nVERDICT", rsrc, re.S)
check("(b) run.py reviews before it prints a verdict, and not the unchanged program",
      m is not None and "g2_try(own_edit.REVIEW" in m.group(1) and "the program's own" in m.group(1))
check("(b) the review text names the verdict", "{verdict}" in own_edit.REVIEW_DETAIL)
print("ALL TESTS PASSED" if not FAILS else f"{len(FAILS)} FAILED")
sys.exit(1 if FAILS else 0)
