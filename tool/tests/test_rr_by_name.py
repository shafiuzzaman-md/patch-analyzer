#!/usr/bin/env python3
"""The replay table check matches arms by callee name through the agent's own vp_rr_names, so a callee dropped
from the replay (the requested answer to a CALL SUMMARY) does not make the arms after it read as short; a true drop
is still refused, and where the missing results stand behind the prompt's S1 marker the item names the marker."""
import os, sys
SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(SRC, "contract_synthesis"))
sys.path.insert(0, os.path.join(SRC, "common"))
import loop as LP
import harness_check as HC

fails = []
def check(name, ok, info=""):
    print(("ok:   " if ok else "FAIL: ") + name + ("" if ok else f"  {str(info)[:300]}"))
    if not ok:
        fails.append(name)

def table(names, arms, tail=""):
    s = 'const char vp_rr_names[] = "%s";\nunsigned long long vp_rr_ret(int c)\n{\n    unsigned k = vp_rr_seq[c]++;\n    switch (c) {\n' % ",".join(names)
    for i, (nm, n) in enumerate(arms):
        s += "    case %d: switch (k) {  /* %s */\n" % (i, nm) + "".join(f"        case {k}: return 0x0ULL;\n" for k in range(n)) + "        } break;\n"
    return s + "    }\n    return 0;\n}\n" + tail

DRAFT = table(["wrap", "malloc", "mism", "rd"], [("wrap", 1), ("malloc", 3), ("mism", 1), ("rd", 724)])
check("the draft against itself has no short arm", HC.dropped_rr_cases(DRAFT, DRAFT) == [])
# two callees dropped, the arms renumbered, the dropped arms kept as dead text past the names
R8 = table(["malloc", "mism"], [("malloc", 3), ("mism", 1), ("dead wrap", 1), ("dead rd", 101)])
check("a callee dropped from vp_rr_names renumbers the arms and nothing reads as short", HC.dropped_rr_cases(DRAFT, R8) == [],
      HC.dropped_rr_cases(DRAFT, R8))
check("the lock check carries no replay-table item for it",
      not any("replay table of" in x for x in HC.locked_check(DRAFT, R8, "F")), HC.locked_check(DRAFT, R8, "F"))
# a true drop under the new index is still refused, by the callee's name
R8S = table(["malloc", "mism"], [("malloc", 1), ("mism", 1)])
d = HC.dropped_rr_cases(DRAFT, R8S)
check("a renumbered arm that is short is refused by name", d == [("malloc", 1, 3, "1-2")], d)
# the same names, an arm cut short keeps its item
CUT = table(["wrap", "malloc", "mism", "rd"], [("wrap", 1), ("malloc", 3), ("mism", 1), ("rd", 101)])
d = HC.dropped_rr_cases(DRAFT, CUT)
check("with the draft's names a short arm is refused as before", d == [("rd", 101, 724, "101-723")], d)
check("a callee dropped with its arm removed is not this check's matter",
      HC.dropped_rr_cases(DRAFT, table(["wrap", "malloc", "mism"], [("wrap", 1), ("malloc", 3), ("mism", 1)])) == [])
check("a harness with no vp_rr_names declaration is read in the draft's order",
      HC.dropped_rr_cases(DRAFT, CUT.split("\n", 1)[1]) == [("rd", 101, 724, "101-723")])
check("reordered names are followed", HC.dropped_rr_cases(DRAFT, table(["malloc", "wrap", "mism", "rd"],
      [("malloc", 3), ("wrap", 1), ("mism", 1), ("rd", 724)])) == [])
# B: the missing results behind the S1 marker are named with the marker
BIG = ('#include "vp_harness.h"\nint F(void);\nstatic unsigned vp_rr_seq[2];\n'
       + table(["a", "w"], [("a", 2), ("w", 4000)], "int vp_harness_call(void)\n{\n    return F();\n}\n"))
view, kept, marks, note = LP.draft_view(BIG)
check("the long draft is shown with an S1 marker inside w's arm", "S1" in kept and LP.SHOWN in kept)
shown = kept[LP.SHOWN]
n_shown = len(HC._rr_arm_indices(shown, 1) or ())
check("the shown part holds some of w's results", 100 < n_shown < 4000, n_shown)
agent = view.replace(marks["S1"], "        } break;\n    }\n    return 0;\n}\nint vp_harness_call(void)\n{\n    return F();\n}\n")
b = HC.rr_cases_behind(BIG, agent, shown)
check("the results past the shown part are the ones behind the marker", b == {"w": f"{n_shown}-3999"}, b)
items = [x for x in HC.locked_check(BIG, agent, "F", shown=shown) if "replay table of w" in x]
check("the item names the S1 marker to keep", len(items) == 1 and "/* vp_elided S1 ... */" in items[0]
      and f"calls {n_shown}-3999 lie in the part" in items[0], items)
items = [x for x in HC.locked_check(BIG, agent, "F") if "replay table of w" in x]
check("without the shown lines the item is the plain one", len(items) == 1 and "vp_elided" not in items[0], items)
# a shown result left out (not behind the marker) gets no marker note
part = BIG.replace("        case 5: return 0x0ULL;\n", "", 1)
check("a shown result left out is not blamed on the marker", HC.rr_cases_behind(BIG, part, shown) == {}
      and HC.dropped_rr_cases(BIG, part) == [("w", 3999, 4000, "5")], HC.dropped_rr_cases(BIG, part)[:1])
check("kept marker restores the table and nothing is short", HC.dropped_rr_cases(BIG, LP.restore(view, kept)) == [])
import inspect
check("check() takes the shown lines and synthesize passes them",
      "shown" in inspect.signature(HC.check).parameters and "shown" in inspect.signature(HC.locked_check).parameters
      and "LOOP.SHOWN" in open(os.path.join(SRC, "contract_synthesis", "synthesize.py")).read().split("res = hc.check(")[1][:600])
print("ALL TESTS PASSED" if not fails else f"{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
