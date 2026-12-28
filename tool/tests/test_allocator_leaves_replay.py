#!/usr/bin/env python3
"""The allocator may leave the replay.

F calls malloc(8 + count) with count in the domain, so the agent drops malloc from vp_rr_names.

1. compare_calls: a dropped malloc is accepted, a dropped callee of the program is still refused.
2. the guidance says when a drop is accepted.

Ends with ALL TESTS PASSED.
"""
import os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, d) for d in ("common", "contract_synthesis")] + [SRC]
import harness_check as H                                               # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("PASS  " if ok else "FAIL  ") + name + ("" if ok else "\n        " + str(detail)[:400]))
    if not ok:
        fails.append(name)


class Carve:
    d = {"calls": {"records": {"malloc": [{"seq": 0, "ret": "80600000a0610000"}],
                               "calloc": [{"seq": 0, "ret": "80600000a0610000"}],
                               "sc_check_sw": [{"seq": 0, "ret": "0000000000000000"}]}}}


print("[1. compare_calls]")
r = H.compare_calls(Carve, None, [], ["malloc"])
check("the harness drops malloc: accepted", r["ok"] and not r["failures"], r)
r = H.compare_calls(Carve, None, ["sc_check_sw"], ["malloc", "calloc", "sc_check_sw"])
check("calloc too", r["ok"], r)
r = H.compare_calls(Carve, None, [], ["malloc", "sc_check_sw"])
check("a dropped callee of the program is still refused",
      len(r["failures"]) == 1
      and r["failures"][0].startswith("C2: the recorded callee sc_check_sw is no longer replayed (vp_rr_names drops it)"), r)
check("and the refusal names the summary that is admitted in its place",
      "preserves=summary" in r["failures"][0] and "admitted in its place" in r["failures"][0], r)
r = H.compare_calls(Carve, None, [], ["my_malloc"])
check("a name that only contains the allocator's is not it", r["ok"], r)      # not recorded: nothing to require
Carve.d["calls"]["records"]["my_malloc"] = [{"seq": 0, "ret": "80600000a0610000"}]
r = H.compare_calls(Carve, None, [], ["my_malloc"])
check("and where recorded it is refused", not r["ok"], r)

print("[2. the guidance]")
DRAFT = '''const char vp_rr_names[] = "sc_check_sw";
void vp_rr_arg(int c, int k, unsigned long long v, int n)
{
    unsigned vp_s = vp_rr_seq[c];
    unsigned long long vp_r = 0, vp_m;
    int vp_rn = 0;
    switch (c) {
    case 0: switch (vp_s) {  /* sc_check_sw */
        case 0: switch (k) {
            case 0: vp_r = 0x4d8ULL; vp_rn = 8; break;
            default: return;
            } break;
        default: return;
        } break;
    default: return;
    }
}
'''
msgs = H.replay_arg_check(DRAFT, DRAFT.replace("vp_r = 0x4d8ULL", "vp_r = 0x4d9ULL"))
check("an edited argument check is refused", len(msgs) == 1 and msgs[0].startswith("C2: "), msgs)
m = msgs[0] if msgs else ""
check("the drop is offered for the module's callee and the allocator",
      "where the module defines sc_check_sw or it is the allocator, drop sc_check_sw from vp_rr_names" in m, m)
check("and a stub under VP_STUB_PLAN otherwise", "otherwise keep it in vp_rr_names and make its replay a stub" in m, m)

print()
if fails:
    print("%d FAILURE(S): %s" % (len(fails), ", ".join(fails)))
    sys.exit(1)
print("ALL TESTS PASSED")
