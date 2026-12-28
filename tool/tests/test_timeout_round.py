#!/usr/bin/env python3
"""A timed-out agent call: the tool budget stays below the call's timeout; a call that times out again is a
failed round, not the end;
its usage is recorded with the cost flagged unknown. Host only. Ends with ALL TESTS PASSED."""
import contextlib, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import synthesize as SY                                                        # noqa: E402
from agent import claude_cli                                                   # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:400]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


os.environ.pop("VP_TOOL_BUDGET", None)
check("the tool budget is two thirds of an 1800 s call (1200 s)", SY.tool_budget(1800) == 1200, SY.tool_budget(1800))
os.environ["VP_TOOL_BUDGET"] = "600"
check("a smaller VP_TOOL_BUDGET is kept", SY.tool_budget(1800) == 600, SY.tool_budget(1800))
os.environ["VP_TOOL_BUDGET"] = "5000"
check("a larger VP_TOOL_BUDGET is capped below the timeout", SY.tool_budget(3600) == 2400, SY.tool_budget(3600))
os.environ.pop("VP_TOOL_BUDGET", None)


class Fake(SY.ClaudeProposer):
    def __init__(self, replies):
        self.replies, self.retried_timeout, self.unavailable = list(replies), 0, None
        self.refused = self.rate_limited = None
        self.limit_waits, self.usage = [], []

    def ask(self, prompt, workdir):
        return self.replies.pop(0)


p = Fake(["[agent timed out]", "[agent timed out]"])
r = p.answer("q", ".")
check("a call that times out again comes back as its marker, not None, and does not end the loop",
      r == "[agent timed out]" and p.unavailable is None, (r, p.unavailable))
p = Fake(["[agent error] boom"])
check("an agent error still ends it (unavailable)", p.answer("q", ".") is None and p.unavailable, p.unavailable)

usage = []
orig_argv, orig_slot = claude_cli.claude_argv, claude_cli.claude_semaphore.claude_slot
claude_cli.claude_argv = lambda *a, **k: ["sleep", "5"]
claude_cli.claude_semaphore.claude_slot = contextlib.nullcontext
try:
    out = claude_cli.run_claude("q", timeout=1, usage=usage, label="t")
finally:
    claude_cli.claude_argv, claude_cli.claude_semaphore.claude_slot = orig_argv, orig_slot
check("a killed call returns the marker and records a usage entry with its cost flagged unknown",
      out == "[agent timed out]" and usage and usage[0].get("timed_out") and usage[0].get("cost_unknown"), (out, usage))
tot = SY.usage_totals(usage) if hasattr(SY, "usage_totals") else None
if tot is not None:
    check("the usage summary counts the call with unknown cost", tot.get("cost_unknown_calls") == 1, tot)
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
