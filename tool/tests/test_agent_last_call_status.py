#!/usr/bin/env python3
"""The agent's `unavailable`, `refused` and `rate_limited` name its last call. A call that got no reply
(one question of the relaxation, under a usage cap) does not end a later round whose call was answered.
Host only (no agent is called: ask is scripted, sleep recorded). Ends with ALL TESTS PASSED."""
import datetime, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import synthesize as S                                                    # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


class Scripted(S.ClaudeProposer):
    """ask answers from a list, its last entry again once the list is spent."""

    def __init__(self, replies):
        super().__init__(None, 1, "toy report")
        self.replies, self.asked = list(replies), []

    def ask(self, prompt, workdir):
        self.asked.append(prompt)
        return self.replies.pop(0) if len(self.replies) > 1 else self.replies[0]


slept = []
S.time.sleep = lambda s: slept.append(s)
S._utcnow = lambda: datetime.datetime(2026, 11, 25, 6, 37, tzinfo=datetime.timezone.utc)
CAP = "[agent rate limited] You've hit your weekly limit · resets Nov 28, 1am (UTC)"
REPLY = "```c\n/* harness.c */\n```"

print("[a usage cap on one call, the next call answered]")
p = Scripted([CAP] * (1 + S.RATE_LIMIT_TRIES) + [REPLY, REPLY])
r = p.answer("a question of the relaxation", "/nonexistent")
check("the capped call has no reply and says why", r is None and p.rate_limited == CAP and p.unavailable == CAP,
      (r, p.rate_limited))
r = p.answer("the round's prompt", "/nonexistent")
check("the next call is answered", r == REPLY, r)
check("and nothing of the earlier call is left", p.unavailable is None and p.rate_limited is None and p.refused is None,
      (p.unavailable, p.rate_limited, p.refused))

print("\n[each kind of missed call]")
for kind, text, field in (("a refusal", "[agent refused] the classifier declined", "refused"),
                          ("an agent error", "[agent error] connection reset", "unavailable")):
    p = Scripted([text, REPLY])
    r = p.answer("q1", "/nonexistent")
    check(f"{kind} is named", r is None and getattr(p, field) == text and p.unavailable == text, (r, getattr(p, field)))
    r = p.answer("q2", "/nonexistent")
    check(f"and cleared by the answered call after it", r == REPLY and p.unavailable is None and p.refused is None,
          (r, p.unavailable, p.refused))

print("\n[the last call missed: it is still named]")
p = Scripted([REPLY, "[agent error] connection reset"])
p.answer("q1", "/nonexistent")
r = p.answer("q2", "/nonexistent")
check("an error after an answer ends the round as before", r is None and p.unavailable == "[agent error] connection reset",
      (r, p.unavailable))

print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
