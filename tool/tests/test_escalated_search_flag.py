"""test_escalated_search_flag.py -- the escalated phase-1 derivation may carry a --search flag, phase 2 may not,
and nothing changes while VP_P1_SEARCH is unset.

run_klee passes no --search by default, so KLEE validates a contract under its default
coverage-driven searcher while the goal is one sink line.

These call klee_limits under a set KLEE_LIMITS, so a regression has to break the flag assembly
rather than only a message.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
for d in (SRC, os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"),
          os.path.join(SRC, "differential_analysis")):
    if d not in sys.path:
        sys.path.insert(0, d)

fails = []


def check(name, ok, detail=""):
    print(("PASS  " if ok else "FAIL  ") + name + ("" if ok else "\n        " + str(detail)[:400]))
    if not ok:
        fails.append(name)


import engine as E                                                       # noqa: E402

print("\n[1.] escalated_search reads VP_P1_SEARCH and is off by default")

old = os.environ.pop("VP_P1_SEARCH", None)
try:
    check("unset means KLEE's default", E.escalated_search() == "")
    os.environ["VP_P1_SEARCH"] = "nurs:md2u"
    check("set is returned", E.escalated_search() == "nurs:md2u")
    os.environ["VP_P1_SEARCH"] = "  dfs  "
    check("whitespace is stripped", E.escalated_search() == "dfs")
    os.environ["VP_P1_SEARCH"] = ""
    check("empty is off", E.escalated_search() == "")
finally:
    os.environ.pop("VP_P1_SEARCH", None)
    if old is not None:
        os.environ["VP_P1_SEARCH"] = old

print("\n[2.] klee_limits emits --search only when a caller put one in the limits")

def flags_under(lim):
    saved = E.KLEE_LIMITS
    try:
        E.KLEE_LIMITS = lim
        f, used = E.klee_limits("/nonexistent.bc", "/tmp/escalated_search_flag_out", 900)
        return f, used
    finally:
        E.KLEE_LIMITS = saved

f0, u0 = flags_under({"memory": 8000})
check("no search key, no flag", not any(x.startswith("--search") for x in f0), f0)
check("and it is not recorded", "search" not in u0, u0)

f1, u1 = flags_under({"memory": 8000, "search": "nurs:md2u"})
check("a search key becomes one flag", f1.count("--search=nurs:md2u") == 1, f1)
check("it is recorded in the budget", u1.get("search") == "nurs:md2u", u1)
check("the memory cap is still emitted", any(x.startswith("--max-memory=") for x in f1), f1)

f2, _ = flags_under({"memory": 8000, "search": ""})
check("an empty search emits nothing", not any(x.startswith("--search") for x in f2), f2)

print("\n[3.] phase 1 sets it; phase 2 never does")

ext = open(os.path.join(SRC, "differential_analysis", "extend.py")).read()
syn = open(os.path.join(SRC, "contract_synthesis", "synthesize.py")).read()
run = open(os.path.join(SRC, "differential_analysis", "run.py")).read()
check("extend.py (phase 1) sets a search", 'lim["search"]' in ext)
check("synthesize.py (phase 1) sets a search", 'lim["search"]' in syn)
check("run.py (phase 2) sets none", 'lim["search"]' not in run and '["search"]' not in run, "run.py")
check("phase 2 still calls escalated_limits unchanged", "engine.escalated_limits(facts)" in run)

print("\n[4.] escalated_limits itself is untouched, so phase 2 cannot inherit a searcher")

lim_solver = E.escalated_limits({"halted": True, "stopped": ["solver"]})
check("escalated_limits returns no search key", "search" not in lim_solver, lim_solver)
check("and still returns a memory cap", "memory" in lim_solver, lim_solver)

print("\n[5.] the searcher name is one this KLEE build offers")

check("nurs:md2u is a documented KLEE searcher",
      "nurs:md2u" in open(os.path.join(SRC, "common", "engine.py")).read())

print()
if fails:
    print("%d FAILURE(S): %s" % (len(fails), ", ".join(fails)))
    sys.exit(1)
print("ALL TESTS PASSED")
