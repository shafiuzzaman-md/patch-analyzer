#!/usr/bin/env python3
"""A candidate-side edit whose agent call met a usage cap ends the cell NO VERDICT: AGENT_RATE_LIMITED
(own_edit.edit records it, run.py's g2_try stops on it); a call lost another way is "not accepted".
The toy target is test_own_edit.py's. No agent is called. Ends with ALL TESTS PASSED."""
import contextlib, io, json, os, re, sys
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
_p = os.path.join(HERE, "test_own_edit.py")
_head = open(_p).read().split('print("\\n[reject:', 1)[0]
G = {"__file__": _p, "__name__": "test_own_edit_setup"}
exec(compile(_head, _p, "exec"), G)
check, fails, OE, materialize = G["check"], G["fails"], G["own_edit"], G["materialize"]
target, htext, OWN, vc, d, tmp = (G[k] for k in ("target", "htext", "OWN", "vc", "d", "tmp"))
sys.path.insert(0, SRC)
import signals as SIG, classify as C, record_run                               # noqa: E402

CAP = "[agent rate limited] You've hit your weekly limit · resets Nov 28, 1am (UTC)"


class Lost:
    """Every call without a reply, the proposer's fields as synthesize.ClaudeProposer.answer leaves them."""

    def __init__(self, unavailable, rate_limited=None):
        self.left, self.usage = (unavailable, rate_limited), []
        self.unavailable = self.rate_limited = None

    def answer(self, prompt, workdir):
        self.unavailable, self.rate_limited = self.left
        return None


def edit(agent, work):
    return OE.edit(target, "added", 1, htext, OWN, vc, materialize.Carve.load(os.path.join(d, "own_added")), 4,
                   target.path("added.c"), [4], {"status": "ok", "reproduced": False}, "CALL_NOT_OBSERVED",
                   "the candidate calls limit, which the vulnerable version does not",
                   os.path.join(tmp, work), proposer=agent, crash_witness=lambda *a, **k: {})


print("\n[own_edit.edit: the call lost to a cap is recorded]")
rec = edit(Lost(CAP, CAP), "capped")
check("not accepted, and the cap is named", not rec.get("accepted") and rec.get("rate_limited") == CAP
      and CAP in (rec.get("why") or ""), json.dumps(rec, default=str)[:400])
rec = edit(Lost("[agent error] connection reset"), "lost")
check("a call lost another way is not a cap", not rec.get("accepted") and not rec.get("rate_limited")
      and "connection reset" in (rec.get("why") or ""), json.dumps(rec, default=str)[:400])

print("\n[run.py: the run ends with no verdict]")
run = open(os.path.join(SRC, "differential_analysis", "run.py")).read()
m = re.search(r"^def edit_rate_limited\(reply\):\n.*?(?=^\S)", run, re.M | re.S)
check("run.py defines edit_rate_limited", bool(m))
g2 = run[run.index("def g2_try("):run.index("def edit_rate_limited(")]
check("g2_try stops on it before an accepted edit is judged and before any verdict is printed",
      'edit_rate_limited(rec["rate_limited"])' in g2
      and g2.index('edit_rate_limited(rec["rate_limited"])') < g2.index('if rec["accepted"]:'))
ns = {"C": C, "SIG": SIG, "OWN": {"harness": "own"}, "WORK": tmp, "os": os, "json": json, "sys": sys,
      "g2_line": lambda: print("CANDIDATE_PROVENANCE: analysis")}
out, code = io.StringIO(), None
if m:
    exec(m.group(0), ns)
    with contextlib.redirect_stdout(out):
        try:
            ns["edit_rate_limited"](CAP)
        except SystemExit as e:
            code = e.code
text = out.getvalue()
check("exit status 2, as every no-verdict run", code == 2, code)
check("the transcript line verify.py reads", re.search(r"^NO VERDICT: (\w+)", text, re.M)
      and re.search(r"^NO VERDICT: (\w+)", text, re.M).group(1) == "AGENT_RATE_LIMITED", text[:300])
check("no VERDICT line", not re.search(r"^VERDICT: ", text, re.M))
check("the cap's own words are in the transcript", "weekly limit" in text and "[agent rate limited]" not in text, text[:300])
res = record_run.verdict_line("[2] candidate-side edit on REVIEW: not accepted (x)\n" + text)
check("record_run files a status and no verdict", res == dict(res or {}, status="AGENT_RATE_LIMITED")
      and "verdict" not in (res or {"verdict": 1}), str(res))
h = json.load(open(os.path.join(tmp, "handoff.json")))
check("the handoff carries the status and no verdict", h["feedback"]["signal"] == "AGENT_RATE_LIMITED"
      and "verdict" not in h and h["paths"] == [], str(h)[:300])
check("AGENT_RATE_LIMITED is an operator status, not a signal the agent sees",
      "AGENT_RATE_LIMITED" in SIG.STATUS and "AGENT_RATE_LIMITED" not in SIG.ALL)

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
