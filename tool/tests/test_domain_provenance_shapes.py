"""test_domain_provenance_shapes.py -- domain provenance tolerates every shape domain_rec is assigned, and can never be
the reason an admitted contract goes unwritten.

Each shape below is one synthesize.py assigns to self.domain_rec, among them a summary whose "steps" is
already a count.
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
for d in (SRC, os.path.join(SRC, "contract_synthesis"), os.path.join(SRC, "common")):
    if d not in sys.path:
        sys.path.insert(0, d)

fails = []


def check(name, ok, detail=""):
    print(("PASS  " if ok else "FAIL  ") + name + ("" if ok else "\n        " + str(detail)[:400]))
    if not ok:
        fails.append(name)


import synthesize as SYN                                                 # noqa: E402

DP = SYN.domain_provenance

print("\n[1.] the shape that crashed: the summary, steps already a count")

S833 = {"ok": True, "locs": [[0, 0]], "source": "path relaxation from the PoC",
        "held": [[0, i] for i in range(1, 16)], "assumes": [], "closure": None,
        "steps": 2, "last": {"violating": 1, "paths": 14},
        "assumptions": [], "checks": {"relaxation": "the PoC's values fail M natively"}}
try:
    r = DP(S833)
    ok = True
except Exception as e:
    r, ok = {}, False
    check("it does not raise", False, e)
if ok:
    check("it does not raise", True)
    check("steps is carried through as the count it already was", r.get("steps") == 2, r)
    check("held counts the 15 held locations", r.get("held") == 15, r)
    check("released is 0 rather than an error", r.get("released") == 0, r)
    check("the source is reported", "relaxation" in str(r.get("source")), r)

print("\n[2.] every other real assignment of domain_rec")

SHAPES = {
    "990 agent-widen rec": {"ok": False, "rounds": [{"round": 1, "free": [0]}],
                            "source": "path widening, updated by the agent"},
    "1097 relaxation rec": {"ok": True, "rule": "relaxation", "steps": [{"label": "a"}, {"label": "b"}],
                            "agent_rounds": [{"round": 1}], "held": [[0, 1]], "released": [[0, 0]],
                            "separates": True},
    "857 error dict": {"ok": False, "rounds": [], "error": "RuntimeError: x"},
    "824 loaded record": {"ok": True, "locs": [[0, 0]], "held": 7, "steps": 3, "separates": True},
    "1350 summary on the agent's harness": {"ok": True, "locs": [[0, 0]], "source": "relaxation (on the "
                                            "agent's harness)", "held": [[0, 1]], "steps": 1},
    "1099 rerun_failed": {"ok": True, "steps": 1, "rerun_failed": [{"round": 1}]},
}
for name, rec in SHAPES.items():
    try:
        r = DP(rec)
        check(f"{name}: no exception, and a dict comes back", isinstance(r, dict), r)
    except Exception as e:
        check(f"{name}: no exception, and a dict comes back", False, e)

print("\n[3.] a count field may be a collection or a number, and nothing else counts")

check("held given as a number is that number", DP({"held": 592}).get("held") == 592, DP({"held": 592}))
check("held given as a list is its length", DP({"held": [1, 2, 3]}).get("held") == 3)
check("held absent is 0", DP({}).get("held") == 0)
check("held None is 0", DP({"held": None}).get("held") == 0)
check("a bool is not a count", DP({"steps": True}).get("steps") == 0, DP({"steps": True}))
check("a string is not a count", DP({"steps": "many"}).get("steps") == 0, DP({"steps": "many"}))
check("a negative number cannot make a negative count", DP({"held": -4}).get("held") == 0)

print("\n[4.] who chose the domain is said only from evidence")

check("the agent's domain having failed validation is named, and flagged",
      DP({"submit_failed": ["M fails on EVERY path, so the domain does not separate"]})
      .get("flags") == ["DOMAIN_NARROWED_BY_TOOL"])
check("with the reason carried",
      "does not separate" in " ".join(DP({"submit_failed": ["M fails on EVERY path, so the domain "
                                                            "does not separate"]})["agent_domain_failed"]))
check("one reason given as a bare string is still carried",
      DP({"submit_failed": "it did not separate"}).get("agent_domain_failed") == ["it did not separate"],
      DP({"submit_failed": "it did not separate"}))
check("a submitted domain is named as the agent's",
      DP({"assumes_kept": ["vp_in[0] < 8"]})["by"].startswith("the agent's submitted"))
check("accepted agent rounds are named with their count",
      "accepted after 2" in DP({"agent_rounds": [{}, {}]})["by"], DP({"agent_rounds": [{}, {}]})["by"])
check("with no evidence at all it says not recorded, rather than blaming the tool",
      DP(S833)["by"] == "not recorded", DP(S833)["by"])
check("and no flag is raised where nothing failed", "flags" not in DP(S833), DP(S833))

print("\n[5.] the summary's missing fields are read from the fuller record beside it")

EXTRA = {"released": [[0, 0]], "agent_rounds": [{"round": 1}, {"round": 2}],
         "submit_failed": ["the widened run does not separate"]}
r = DP(S833, EXTRA)
check("released comes from the fuller record", r.get("released") == 1, r)
check("the agent's rounds come from it too", r.get("agent_rounds") == 2, r)
check("and so does the failure, which the summary drops",
      r.get("flags") == ["DOMAIN_NARROWED_BY_TOOL"], r)
check("rec still wins over extra where both hold a field",
      DP({"held": [1, 2, 3]}, {"held": [1]}).get("held") == 3)
check("a non-dict extra is ignored", DP(S833, "nonsense").get("steps") == 2)

print("\n[6.] it cannot raise, whatever it is handed")

class Hostile(dict):
    def get(self, *a, **k):
        raise RuntimeError("hostile record")

for name, arg in (("None", None), ("a string", "x"), ("a list", [1, 2]), ("an int", 3),
                  ("a hostile dict", Hostile())):
    try:
        r = DP(arg)
        check(f"{name}: returns a dict instead of raising", isinstance(r, dict), r)
    except Exception as e:
        check(f"{name}: returns a dict instead of raising", False, e)
check("a hostile record still reports that nothing was recorded",
      DP(Hostile()).get("by") == "not recorded", DP(Hostile()))

print("\n[7.] the call site is guarded too, so this can never cost a contract again")

lines = open(os.path.join(SRC, "contract_synthesis", "synthesize.py")).read().splitlines()
src = "\n".join(lines)
call = [i for i, L in enumerate(lines) if "dp = domain_provenance(" in L]
guarded = []
for i in call:
    before = [L.strip() for L in lines[max(0, i - 3):i] if L.strip()]
    after = [L.strip() for L in lines[i:i + 16]]   # five lines inside the same try
    guarded.append(bool(before) and before[-1] == "try:"
                   and any(L.startswith("except Exception") for L in after))
check("the call to domain_provenance in _admit was found", len(call) == 1, call)
check("and it sits inside a try/except", all(guarded) and bool(guarded),
      "the guard around domain_provenance in _admit is not as expected")
check("and it passes the fuller record as well as the summary",
      'getattr(proposer, "domain_widen", None)' in src)

print("\n%s" % ("ALL CHECKS PASSED" if not fails else "%d FAILED: %s" % (len(fails), fails)))
sys.exit(1 if fails else 0)
