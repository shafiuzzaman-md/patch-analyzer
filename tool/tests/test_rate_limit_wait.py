#!/usr/bin/env python3
"""A usage cap whose message gives its reset time ("You've hit your session limit · resets 4:30am (UTC)") is waited
out in place, to that time plus 10 minutes, and the same question asked again (a cap hit
otherwise ends every task in flight, which the runner restarts from scratch). No round is spent on it, and the
wait is recorded. A message with no time this reads, or a reset past VP_RATE_LIMIT_MAX_WAIT, keeps the bounded
tries. Host only (no agent is called: ask is scripted, sleep recorded). Ends with ALL TESTS PASSED."""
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


UTC = datetime.timezone.utc
NOW = datetime.datetime(2026, 10, 15, 2, 57, 48, tzinfo=UTC)
CAP = "[agent rate limited] You've hit your session limit · resets 4:30am (UTC)"

print("[the reset time]")
check("'resets 4:30am (UTC)' at 02:57 is 04:30 that day",
      S.reset_at(CAP, NOW) == datetime.datetime(2026, 10, 15, 4, 30, tzinfo=UTC), S.reset_at(CAP, NOW))
check("'resets 1am (UTC)' at 02:57 is 01:00 the next day",
      S.reset_at("resets 1am (UTC)", NOW) == datetime.datetime(2026, 10, 16, 1, 0, tzinfo=UTC))
check("'resets 2:55am (UTC)' at 02:57, just past: that time, so the question is asked again at once",
      S.reset_at("resets 2:55am (UTC)", NOW) == datetime.datetime(2026, 10, 15, 2, 55, tzinfo=UTC))
check("a date: 'resets Oct 17, 9am (UTC)'",
      S.reset_at("weekly limit · resets Oct 17, 9am (UTC)", NOW) == datetime.datetime(2026, 10, 17, 9, 0, tzinfo=UTC))
try:
    import zoneinfo
    zoneinfo.ZoneInfo("America/Los_Angeles")
    _zones = True
except Exception:                                    # no zone database here (the image): the zone reads as unknown
    _zones = False
check("a zone: 'resets 9:30pm (America/Los_Angeles)' is 04:30 UTC (None where no zone database is installed)",
      S.reset_at("resets 9:30pm (America/Los_Angeles)", NOW)
      == (datetime.datetime(2026, 10, 15, 4, 30, tzinfo=UTC) if _zones else None))
check("no time: None", S.reset_at("[agent rate limited] HTTP 429: slow down", NOW) is None
      and S.reset_at("resets 4:30am (Mars/Base)", NOW) is None)

N2 = datetime.datetime(2026, 10, 16, 2, 40, tzinfo=UTC)
WK = "[agent rate limited] You've hit your weekly limit · resets 1am (UTC)"
check("'resets 1am (UTC)' at 01:20, passed 20 minutes ago: that time (within 30 minutes)",
      S.reset_at("resets 1am (UTC)", datetime.datetime(2026, 10, 16, 1, 20, tzinfo=UTC))
      == datetime.datetime(2026, 10, 16, 1, 0, tzinfo=UTC))
check("'resets 11:55pm (UTC)' at 00:10: the previous day's 23:55, not tomorrow's",
      S.reset_at("resets 11:55pm (UTC)", datetime.datetime(2026, 10, 16, 0, 10, tzinfo=UTC))
      == datetime.datetime(2026, 10, 15, 23, 55, tzinfo=UTC))
check("a dateless weekly cap ('resets 1am (UTC)' at 02:40) resets a day from now at least",
      (S.reset_at(WK, N2) or N2) >= N2 + datetime.timedelta(hours=24), S.reset_at(WK, N2))

class Scripted(S.ClaudeProposer):
    """ask answers from a list; the prompts are kept."""

    def __init__(self, replies):
        super().__init__(None, 1, "toy report")
        self.replies, self.asked = list(replies), []

    def ask(self, prompt, workdir):
        self.asked.append(prompt)
        return self.replies.pop(0) if len(self.replies) > 1 else self.replies[0]


slept = []
S.time.sleep = lambda s: slept.append(s)
S._utcnow = lambda: NOW

print("\n[a cap with a reset time: waited out in place, the same question again]")
p = Scripted([CAP, "```c\n/* harness.c */\n```"])
r = p.answer("the round's prompt", "/nonexistent")
check("the reply after the wait is the answer", r == "```c\n/* harness.c */\n```", r)
check("one wait, to 04:30 plus 10 minutes", slept == [(datetime.datetime(2026, 10, 15, 4, 40, tzinfo=UTC) - NOW)
                                                     .total_seconds()], slept)
check("the same question asked again", p.asked == ["the round's prompt", "the round's prompt"], p.asked)
check("the wait is recorded, and the call is not lost", p.limit_waits and p.limit_waits[0]["until"]
      == "2026-10-15T04:40:00+00:00" and p.rate_limited is None and p.unavailable is None, p.limit_waits)
rec = S._record(p, [], 11, 900, p.usage)
check("the synthesis record carries the wait", rec.get("limit_waits") == p.limit_waits, rec.get("limit_waits"))

print("\n[no time in the message: the bounded tries, as before]")
slept.clear()
p = Scripted(["[agent rate limited] HTTP 429: slow down"])
r = p.answer("q", "/nonexistent")
check("no reply, rate_limited set, RATE_LIMIT_TRIES waits of RATE_LIMIT_WAIT", r is None and p.rate_limited
      and slept == [S.RATE_LIMIT_WAIT] * S.RATE_LIMIT_TRIES and not p.limit_waits, (slept, p.rate_limited))

print("\n[a reset past the longest wait: the bounded tries]")
slept.clear()
p = Scripted(["[agent rate limited] weekly limit · resets Oct 20, 9am (UTC)"])
r = p.answer("q", "/nonexistent")
check("no wait in place; rate_limited set for the runner's requeue", r is None and p.rate_limited
      and slept == [S.RATE_LIMIT_WAIT] * S.RATE_LIMIT_TRIES and not p.limit_waits, slept)

print("\n[a dateless weekly cap: no wait in place, no zero wait, rate_limited for the runner]")
slept.clear()
S._utcnow = lambda: N2
p = Scripted([WK])
r = p.answer("q", "/nonexistent")
check("no in-place wait, only the bounded tries, rate_limited set", r is None and p.rate_limited
      and not p.limit_waits and slept == [S.RATE_LIMIT_WAIT] * S.RATE_LIMIT_TRIES and 0 not in slept, (slept, p.limit_waits))
S._utcnow = lambda: NOW

print("\n[still capped after the wait: the bounded tries, then rate_limited]")
slept.clear()
p = Scripted([CAP])
r = p.answer("q", "/nonexistent")
check("one wait in place, then the bounded tries", r is None and len(slept) == 1 + S.RATE_LIMIT_TRIES
      and len(p.limit_waits) == 1 and p.rate_limited, slept)

print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
