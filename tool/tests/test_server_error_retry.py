#!/usr/bin/env python3
"""An API 500 is waited out as transient; a terminal agent error still ends the run."""
import os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
for p in ("..", "../common", "../contract_synthesis"):
    sys.path.insert(0, os.path.join(HERE, p))
from agent import claude_cli  # noqa: E402

FIVE_HUNDRED = ("[agent error] API Error: 500 Internal server error. This is a "
                "server-side issue, usually temporary - try again in a moment.")


def check(label, got, want, fails):
    ok = got == want
    print("  %-5s %s" % ("ok:" if ok else "FAIL:", label))
    if not ok:
        fails.append("%s: got %r, wanted %r" % (label, got, want))


def main():
    fails = []

    print("[the server's own failures are recognised]")
    for text in (FIVE_HUNDRED,
                 "API Error: 502 Bad gateway",
                 "API Error: 503 Service unavailable",
                 "API Error: 529 overloaded",
                 '{"api_error_status": "500", "is_error": true}'):
        check("transient: %s" % text[:42], claude_cli.is_transient(text), True, fails)

    print("\n[what is not the server is left alone]")
    for text in ("API Error: 401 Unauthorized",
                 "Invalid API key",
                 "the harness did not build",
                 "API Error: 400 invalid request"):
        check("not transient: %s" % text[:42], claude_cli.is_transient(text), False, fails)

    print("\n[a classifier refusing the prompt is told apart from the account failing]")
    FLAG = ("API Error: Sonnet 5's safeguards flagged this message. Our intentionally broad "
            "safeguards allow us to deliver more capabilities faster, but can sometimes flag "
            "legitimate cybersecurity work. Apply to the Cyber Verification Program.")
    check("the safeguard message is recognised", claude_cli.is_flagged(FLAG), True, fails)
    check("and is not read as a server error", claude_cli.is_transient(FLAG), False, fails)
    check("a quota message is not a refusal",
          claude_cli.is_flagged("You've hit your session limit"), False, fails)
    check("a 500 is not a refusal", claude_cli.is_flagged("API Error: 500 Internal server error"),
          False, fails)
    csrc0 = open(os.path.join(HERE, "..", "agent", "claude_cli.py")).read()
    check("a refusal is checked before a rate limit",
          csrc0.index("is_flagged(out") < csrc0.index("is_rate_limited(out"), True, fails)
    ssrc = open(os.path.join(HERE, "..", "contract_synthesis", "synthesize.py")).read()
    check("and is not retried, since the prompt would not change",
          "for _ in range" not in ssrc.split('reply.startswith("[agent refused]")')[1][:400],
          True, fails)
    check("it is reported as its own signal", "AGENT_REFUSED:" in ssrc, True, fails)
    rsrc = open(os.path.join(HERE, "..", "record_run.py")).read()
    check("and filed as itself, not as unavailable", "AGENT_REFUSED" in rsrc, True, fails)

    print("\n[a cap is still a cap, not a server error]")
    check("a usage limit is rate limited", claude_cli.is_rate_limited("usage limit reached"), True, fails)

    print("\n[the retry is bounded and the waits grow]")
    import synthesize  # noqa: E402
    check("tries is a bounded number", 1 <= synthesize.SERVER_ERROR_TRIES <= 20, True, fails)
    check("the wait is shorter than a cap's",
          synthesize.SERVER_ERROR_WAIT < synthesize.RATE_LIMIT_WAIT, True, fails)
    src = open(os.path.join(HERE, "..", "contract_synthesis", "synthesize.py")).read()
    check("a server error is retried before it is called unavailable",
          src.index('reply.startswith("[agent server error]")')
          < src.index('if reply.startswith("[agent error]"):'), True, fails)
    check("the wait backs off", "SERVER_ERROR_WAIT * (i + 1)" in src, True, fails)

    print("\n[the marker the retry reads is the one the CLI emits]")
    csrc = open(os.path.join(HERE, "..", "agent", "claude_cli.py")).read()
    check("CLI emits the marker", '"[agent server error] "' in csrc, True, fails)
    check("rate limiting is checked first",
          csrc.index("is_rate_limited(out") < csrc.index("is_transient(out"), True, fails)

    print()
    if fails:
        for f in fails:
            print("FAILED: %s" % f)
        return 1
    print("ALL TESTS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
