#!/usr/bin/env python3
"""test_one_question_conversation.py -- contract synthesis's one agent works one question at a time, in a continued conversation.

The questions of contract synthesis go to one agent in one continued conversation: claude_argv passes --resume with
the session id that record_usage captures (`claude -p --output-format json` returns a session_id, and
`claude -p --resume <id>` continues it). This is safe because synthesis prompts carry no candidate's diff, so a
resumed session carries no fix from one question into the next.

1. the gate: continued by default, off under VP_SESSION=0.
2. the argv: no flag without an id, the flag at the tail with one, in both branches, and never bare.
3. the proposer: no session at first, the id passed on the next call and read back from the usage record, and None
   passed while the gate is off.
4. a session that cannot be continued is detected without catching a transport error.
5. such an error gets one fresh start, recorded; a non-session error gets none; no session, no retry.
6. the record says whether the questions were one conversation, and names each reset.
7. the other backend takes the parameter so the two calls keep one shape.
8. the candidate side builds its own proposer, so no conversation crosses into patch-blind synthesis.
Ends with ALL TESTS PASSED.
"""
import inspect, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import synthesize as SY                                                        # noqa: E402
from agent import claude_cli as CC, openai_agent                               # noqa: E402
fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:400]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

print("[1. the gate]")
check("continued by default", SY.session_on({}))
check("off under VP_SESSION=0", not SY.session_on({"VP_SESSION": "0"}))
check("and any other value leaves it on", SY.session_on({"VP_SESSION": "1"}))

print("[2. the argv]")
a0, a1 = CC.claude_argv("p"), CC.claude_argv("p", resume="sess-1")
check("no id, no flag", "--resume" not in a0, a0)
check("an id puts the flag at the tail", a1[-2:] == ["--resume", "sess-1"], a1)
check("the mcp branch carries it too",
      CC.claude_argv("p", mcp_config="/x", instruments=True, resume="s2")[-2:] == ["--resume", "s2"])
check("it is never bare, since a bare --resume opens the CLI's picker",
      all(not (x == "--resume" and (i + 1 >= len(a1) or not a1[i + 1])) for i, x in enumerate(a1)), a1)
check("run_claude takes it", "resume" in inspect.signature(CC.run_claude).parameters)
check("and hands it to claude_argv", "resume=resume" in inspect.getsource(CC.run_claude))

print("[3. the proposer carries the session]")
class FakeTarget:
    name = "t"
    def source_tree(self):
        return None
    def path(self, p):
        return p
seen = {}
def fake_run_claude(prompt, **kw):
    seen.clear(); seen.update(kw)
    seen["_called"] = True
    u = kw.get("usage")           # an empty list is falsy, so `or []` would append to a throwaway
    if u is not None:
        u.append({"session_id": "from-reply", "cost_usd": 0.0})
    return "ok"
p = SY.ClaudeProposer(FakeTarget(), 2, "report")
check("no session at first", p.session_id is None)
check("and no resets", p.session_resets == [])
old = CC.run_claude
try:
    CC.run_claude = fake_run_claude
    r = p.ask("q1", "/tmp")
    check("the call went through the transport", seen.get("_called") is True, seen)
    check("the first call resumes nothing", "resume" in seen and seen["resume"] is None, seen.get("resume"))
    check("and the reply's session is kept", p.session_id == "from-reply", p.session_id)
    p.ask("q2", "/tmp")
    check("the next question continues it", seen.get("resume") == "from-reply", seen.get("resume"))
    check("and the usage list it appended to is the proposer's own", len(p.usage) == 2, p.usage)
    os.environ["VP_SESSION"] = "0"
    p.ask("q3", "/tmp")
    check("with the gate off nothing is resumed",
          "resume" in seen and seen["resume"] is None, seen.get("resume"))
finally:
    CC.run_claude = old
    os.environ.pop("VP_SESSION", None)

print("[4. a session that cannot be continued]")
for t in ("[agent error] No conversation found with session ID abc",
          "[agent error] session not found", "[agent error] Invalid session id",
          "[agent error] Unknown session"):
    check("detected: %s" % t[14:44], SY._stale_session(t), t)
for t in ("[agent error] connection reset by peer", "[agent error] 500 internal server error",
          "[agent error] killed"):
    check("not a session error: %s" % t[14:40], not SY._stale_session(t), t)

print("[5. one fresh start, recorded]")
class Stale(SY.ClaudeProposer):
    def __init__(self):
        super().__init__(FakeTarget(), 2, "r")
        self.calls = []
    def ask(self, prompt, workdir):
        self.calls.append(self.session_id)
        return ("[agent error] No conversation found with session ID zz" if len(self.calls) == 1
                else "the second answer")
s = Stale(); s.session_id = "zz"
out = s.answer("q", "/tmp")
check("the question is asked again as a new session", out == "the second answer", out)
check("the second call carried no session", s.calls == ["zz", None], s.calls)
check("and the reset is recorded with its reason",
      len(s.session_resets) == 1 and "No conversation found" in s.session_resets[0]["why"], s.session_resets)
class StaleNoSession(Stale):
    pass
s2 = StaleNoSession()
check("with no session there is no retry", s2.answer("q", "/tmp") is None and s2.calls == [None], s2.calls)
class OtherError(SY.ClaudeProposer):
    def __init__(self):
        super().__init__(FakeTarget(), 2, "r"); self.calls = []
    def ask(self, prompt, workdir):
        self.calls.append(1); return "[agent error] connection reset by peer"
o = OtherError(); o.session_id = "zz"
check("a transport error is not retried as a session", o.answer("q", "/tmp") is None and len(o.calls) == 1, o.calls)
check("and it is still reported unavailable", "connection reset" in (o.unavailable or ""), o.unavailable)

print("[6. the record]")
rec = SY._record(s, [], 3, 60, [])
check("it says whether the questions were one conversation", rec["session"]["continued"] is True, rec["session"])
check("and names each reset", len(rec["session"]["resets"]) == 1, rec["session"])

print("[7. the other backend keeps one shape]")
check("run_agent takes resume", "resume" in inspect.signature(openai_agent.run_agent).parameters)
check("and says it carries no session of its own",
      "carries no session of its own" in (openai_agent.run_agent.__doc__ or ""), openai_agent.run_agent.__doc__)

print("[8. no conversation crosses into synthesis]")
oe = open(os.path.join(os.path.dirname(L.CONTRACT_SYNTHESIS), "differential_analysis", "own_edit.py")).read()
check("the candidate side builds its own proposer", "synthesize.agent_proposer(" in oe,
      [l.strip() for l in oe.splitlines() if "agent_proposer(" in l][:2])
ssrc = inspect.getsource(SY.ClaudeProposer.__init__)
check("the session is per instance, not a module global or a file",
      "self.session_id = None" in ssrc and "session_id" not in inspect.getsource(SY.agent_proposer), ssrc[-300:])
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
