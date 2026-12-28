#!/usr/bin/env python3
"""A shown line of recorded data the agent leaves out before its S1 marker is put back by the restore, the
agent's vp_rr_ret must keep every recorded result of the draft's, and the prompt's note says so."""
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

# ---- a draft too long for the prompt: a replay table of 4000 recorded results, shown up to the limit
HEAD = ('#include "vp_harness.h"\nint F(struct S * a_s);\nconst char vp_rr_names[] = "w";\n'
        'static unsigned vp_rr_seq[1];\n')
TABLE = ("unsigned long long vp_rr_ret(int c)\n{\n    unsigned k = vp_rr_seq[c]++;\n    switch (c) {\n"
         "    case 0: switch (k) {  /* w */\n" + "".join(f"        case {k}: return 0x1ULL;\n" for k in range(4000))
         + "        } break;\n    }\n    if (vp_rr_past_c) vp_rr_past_c(c); else if (vp_rr_past) vp_rr_past();\n"
         "    return 0;\n}\n")
TAIL = ("void vp_harness_setup(void)\n{\n    vp_a0 = (void *)0;\n}\nint vp_harness_call(void)\n{\n"
        "    return F(vp_a0);\n}\n")
DRAFT = HEAD + TABLE + TAIL
view, kept, marks, note = LP.draft_view(DRAFT)
check("the long draft is shown up to the limit with an S1 marker, and the shown part is kept beside the tail",
      "S1" in kept and LP.SHOWN in kept and view.rstrip().endswith("*/") and "/* vp_elided S1" in view
      and kept[LP.SHOWN] + "\n" + kept["S1"] == DRAFT, (list(kept), view[-200:]))
check("the note says a shown line left out is a line removed", "a shown line left out is a line removed" in note, note)
shown = kept[LP.SHOWN].split("\n")
n_shown_cases = sum(1 for l in shown if l.strip().startswith("case ") and "return" in l)
check("the shown part ends inside the replay table (the case the agent cut after is shown)", 100 < n_shown_cases < 4000,
      n_shown_cases)
# the agent keeps case 0 and the marker, leaving the other shown cases out
cut = view.split("\n")
first_case = next(i for i, l in enumerate(cut) if l.strip() == "case 0: return 0x1ULL;")
agent = "\n".join(cut[:first_case + 1] + [marks["S1"]])
left = LP.shown_left_out(agent, kept)
check("shown_left_out names the left-out recorded lines and the line they follow",
      left is not None and len(left[0]) == n_shown_cases - 1 and left[1].strip() == "case 0: return 0x1ULL;",
      (len(left[0]) if left else None, n_shown_cases))
check("restore puts the left-out recorded lines back: the harness is the draft byte for byte",
      LP.restore(agent, kept) == DRAFT)
check("restore of the full view is unchanged", LP.restore(view, kept) == DRAFT)
# a code line left out is a removal the agent made: not put back
view2 = view.replace("    unsigned k = vp_rr_seq[c]++;\n", "")
check("a left-out code line before the marker stays out (nothing is put back for it)",
      LP.shown_left_out(view2, kept) is None and "unsigned k = vp_rr_seq[c]++;" not in LP.restore(view2, kept))
# the agent's last line is not unique in the draft: nothing is guessed
agent3 = "\n".join(cut[:first_case + 1] + ["        } break;", marks["S1"]])
check("an anchor line the shown part does not hold restores the tail only (nothing is guessed)",
      LP.shown_left_out(agent3, kept) is None)
lv = LP.last_view(LP.restore(agent, kept), kept, marks)
check("last_view with the shown part kept beside the tail does not fail and stays within its limit",
      isinstance(lv, str) and len(lv) <= LP.LAST_LIMIT + 200 and "vp_rr_ret" in lv, len(lv))
small_kept = {"S1": "int vp_harness_call(void)\n{\n    return F(vp_a0);\n}\n", LP.SHOWN: "int F(void);\nvoid vp_harness_setup(void)\n{\n}\n"}
small_marks = {"S1": "/* vp_elided S1: the rest of the draft, 4 lines, not shown here */"}
small_prev = small_kept[LP.SHOWN] + "\n" + small_kept["S1"]
check("last_view shows a kept tail by the S1 marker and never looks the shown part up as a marker",
      LP.last_view(small_prev, small_kept, small_marks) == small_kept[LP.SHOWN] + "\n" + small_marks["S1"],
      LP.last_view(small_prev, small_kept, small_marks))
# the agent's check tool restores from the json the loop writes: the shown key travels with it
import json
check("the kept markers serialise with the shown part", LP.SHOWN in json.loads(json.dumps(kept)))

# ---- C3: the replay table keeps every recorded result
D = ('int F(struct S * a_s);\nconst char vp_rr_names[] = "w,x";\n'
     "unsigned long long vp_rr_ret(int c)\n{\n    unsigned k = vp_rr_seq[c]++;\n    switch (c) {\n"
     "    case 0: switch (k) {  /* w */\n" + "".join(f"        case {k}: return 0x1ULL;\n" for k in range(10))
     + "        } break;\n    case 1: switch (k) {  /* x */\n" + "".join(f"        case {k}: return 0x2ULL;\n" for k in range(3))
     + "        } break;\n    }\n    if (vp_rr_past_c) vp_rr_past_c(c); else if (vp_rr_past) vp_rr_past();\n    return 0;\n}\n"
     "void vp_harness_setup(void)\n{\n}\nint vp_harness_call(void)\n{\n    return F(vp_a0);\n}\n")
def rr_msgs(agent):
    return [m for m in HC.locked_check(D, agent, "F") if "replay table" in m]
A1 = D.replace("".join(f"        case {k}: return 0x1ULL;\n" for k in range(1, 5)), "")
m1 = rr_msgs(A1)
check("an arm with recorded results missing is refused, naming the callee, the counts and the calls",
      len(m1) == 1 and "replay table of w holds 6 of the draft's 10" in m1[0] and "calls 1-4 missing" in m1[0], m1)
check("the complete draft passes", rr_msgs(D) == [])
A2 = D.replace("".join(f"        case {k}: return 0x1ULL;\n" for k in range(1, 5)), "        case 1 ... 4: return 0x1ULL;\n")
check("a case range stands for every call in it", rr_msgs(A2) == [], rr_msgs(A2))
A3 = D.replace("    case 0: switch (k) {  /* w */\n" + "".join(f"        case {k}: return 0x1ULL;\n" for k in range(10)) + "        } break;\n", "")
check("an arm removed whole is a replay replaced: judged elsewhere, not here", rr_msgs(A3) == [], rr_msgs(A3))
A4 = D.replace("        case 2: return 0x2ULL;\n", "")
m4 = rr_msgs(A4)
check("the second callee's arm is checked by its own index", len(m4) == 1 and "replay table of x holds 2 of the draft's 3" in m4[0] and "calls 2 missing" in m4[0], m4)
check("_ranges spells runs and singles", HC._ranges({1, 2, 3, 7, 9, 10}) == "1-3, 7, 9-10")

print("FAILURES: " + "; ".join(fails) if fails else "ALL TESTS PASSED")
sys.exit(1 if fails else 0)
