#!/usr/bin/env python3
"""An agent reply that is an API error (an expired login, a limit) stops synthesis with
AGENT_UNAVAILABLE and the error's text, without spending the round budget.
"""
import json, os, re, shutil, stat, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")     # the target these checks are written against
os.environ.setdefault("VP_HARNESS", "reference")   # never spend agent rounds in a test

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

print("[a fake claude CLI that is logged in but answers every prompt with an API error]")
tmp = tempfile.mkdtemp(prefix="vp_agenterr_")
try:
    fake = os.path.join(tmp, "bin"); os.makedirs(fake)
    status = json.dumps({"loggedIn": True, "authMethod": "claude.ai"})
    reply = json.dumps({"is_error": True, "result": "Failed to authenticate: OAuth session expired and could not be refreshed",
                        "usage": {"input_tokens": 0, "output_tokens": 0}, "total_cost_usd": 0, "duration_api_ms": 0})
    with open(os.path.join(fake, "claude"), "w") as fh:
        fh.write("#!/bin/sh\ncase \"$1 $2\" in \"auth status\") echo \x27%s\x27;; *) echo \x27%s\x27;; esac\n" % (status, reply))
    os.chmod(os.path.join(fake, "claude"), 0o755)
    env = dict(os.environ, PATH=fake + os.pathsep + os.environ["PATH"], VP_TARGET="strntol",
               VP_WORK_ROOT=tmp, VP_HARNESS="agent")
    env.pop("VP_AGENT", None)
    r = subprocess.run([sys.executable, L.script("synthesize.py"), "2", "--rounds", "3"],
                       capture_output=True, text=True, env=env)
    out = r.stdout + r.stderr
    check("the run stops at the first reply", len(re.findall(r"^\s*round \d+:", out, re.M)) == 1, out[-500:])
    check("it reports AGENT_UNAVAILABLE with the error's text",
          re.search(r"^AGENT_UNAVAILABLE: Failed to authenticate", out, re.M) is not None, out[-400:])
    check("and not an exhausted budget", "SYNTHESIS_BUDGET_EXHAUSTED" not in out)
    check("exit status 1", r.returncode == 1, str(r.returncode))
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print("\n[the agent's own call budget, and a timeout asked once more]")
import synthesize as _S, tempfile as _tf, targetspec as _ts
check("the default budget allows a round that reads the program, not just one that writes",
      _S.agent_timeout() == 1800, str(_S.agent_timeout()))
os.environ["VP_AGENT_TIMEOUT"] = "2400"
check("the caller may set its own", _S.agent_timeout() == 2400)
os.environ["VP_AGENT_TIMEOUT"] = "nonsense"
check("a value that is not a number falls back rather than crashing a run", _S.agent_timeout() == 1800)
del os.environ["VP_AGENT_TIMEOUT"]


class _Once(_S.ClaudeProposer):
    """First call times out, second answers."""
    def __init__(self, *a, **k):
        super().__init__(*a, **k); self.calls = 0

    def ask(self, prompt, workdir):
        self.calls += 1
        return ("[agent timed out]" if self.calls == 1 else
                "```c\n/* harness.c */\nvoid vp_harness_setup(void){}\nint vp_harness_call(void){return 0;}\n```")


_d = _tf.mkdtemp(prefix="vp_to_")
_p = _Once(_ts.TARGETS[_ts.default_target()], 2, "a report")
_got = _p.propose(0, None, "", _d)
check("a timed-out call is asked once more before the run is abandoned", _p.calls == 2)
check("and the second answer is used, so the rounds already paid for are not discarded",
      os.path.exists(_got) and _p.unavailable is None)

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
