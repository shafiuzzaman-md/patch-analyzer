#!/usr/bin/env python3
"""A summary offered before the tool asks for one is admitted on the terms of a requested one, and the
request stands from the first round. The case is a callee outside F's module, summarized with a VP_STUB_PLAN
entry preserves=summary and left out of vp_rr_names. summary_stubs reads such stubs, compare_calls exempts them
and names the exemption, the (b) texts say that the PoC check runs concretely and reads a symbolic object other
than the input as unvalued (a klee_assume over it is false, POC_OUTSIDE_DOMAIN), draft_requests issues the
request from the draft's own runs before round 1, and named_at says so. Host only. Ends with ALL TESTS PASSED."""
import os, sys, tempfile, types

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"),
                os.path.join(SRC, "differential_analysis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import harness_check as HC                                                      # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:700]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


carve = types.SimpleNamespace(d={"function": "F", "calls": {"records": {
    "rd": [{"seq": 0, "line": 21, "ret": "0000000000000001", "args": {"0": "10", "1": "0008010000000000"}, "writes": []}],
    "malloc": [{"seq": 0, "line": 30, "ret": "0000000000000000", "args": {"0": "40"}, "writes": []}],
    "rd2": [{"seq": 0, "line": 33, "ret": "0000000000000002", "args": {"0": "11"}, "writes": []}]}}}, regions={})
INF = {"class": "vulnerability", "decides": True, "out_params": [], "address": [1020],
       "evidence": ["its result decides the address line 1020 accesses"]}
WHERE = "its argument 1 is computed from input bytes at region 1 offset 56"

PLAN = "/* VP_STUB_PLAN\n * rd: influences=vulnerability; preserves=summary; constraint=source rd.c:1348,1383\n */\n"
STUB = ("const void *rd(struct a *a, unsigned long min, long *avail)\n{\n    (void)a; (void)avail;\n"
        "    if (min <= 68096ULL)\n        return (const void *)(vp_rr_reg[4] + 63488);\n    return 0;\n}\n")
RR_DROP = ('const char vp_rr_names[] = "malloc";\n'
           "unsigned long long vp_rr_ret(int c)\n{\n    unsigned k = vp_rr_seq[c]++;\n    switch (c) {\n"
           "    case 0: switch (k) {  /* malloc */\n        case 0: return 0x0ULL;\n        } break;\n    }\n    return 0;\n}\n")

print("[summary_stubs: a summary offered unprompted]")
s = HC.summary_stubs(PLAN + STUB + RR_DROP)
check("the stub under the callee's name with a summary entry is read", list(s) == ["rd"] and s["rd"]["preserves"] == "summary", s)
check("not without an entry", HC.summary_stubs(STUB + RR_DROP) == {})
check("not with another kind of entry", HC.summary_stubs(PLAN.replace("preserves=summary", "preserves=recorded") + STUB) == {})
check("not an entry without a stub", HC.summary_stubs(PLAN + RR_DROP) == {})
check("the stub may be in closure.h, the entry in the harness", list(HC.summary_stubs(PLAN + RR_DROP, STUB)) == ["rd"])
check("a plan passed in is used as given", list(HC.summary_stubs(STUB, "", HC.stub_plan(PLAN))) == ["rd"])

print("\n[compare_calls: the dropped callee]")
r = HC.compare_calls(carve, None, ["malloc"], checked=["rd", "malloc"])
check("without the exemption the drop is refused", not r["ok"] and len(r["failures"]) == 1 and "rd is no longer replayed" in r["failures"][0], r)
check("the refusal names the exemption", "preserves=summary" in r["failures"][0] and "admitted in its place" in r["failures"][0], r["failures"][0])
r = HC.compare_calls(carve, None, ["malloc"], checked=["rd", "malloc"], summarized={"rd"})
check("a summarized callee's drop is no failure", r["ok"] and r["failures"] == [], r)
r = HC.compare_calls(carve, None, [], checked=["rd", "rd2"], summarized={"rd"})
check("another dropped callee is still refused", not r["ok"] and len(r["failures"]) == 1 and "rd2 is no longer replayed" in r["failures"][0], r)
r = HC.compare_calls(carve, None, [], checked=["rd", "malloc"], summarized={"rd"})
check("the allocator's drop is accepted as before", r["ok"], r)

print("\n[the request texts]")
req = HC.summary_request(None, carve, "F", "rd", INF, WHERE)["text"]
check("the external (b) answer carries the PoC-path note",
      "on the PoC's path the summary makes nothing symbolic and asserts nothing" in req
      and "POC_OUTSIDE_DOMAIN" in req and "make the result symbolic only on the other calls" in req, req[-900:])
check("the note sits in answer (b)", req.index("(b) a summary stub") < req.index("makes nothing symbolic"))
check("the plain request opens as before", req.startswith("CALL SUMMARY (rd): F's call to rd is replayed at its recorded result, but that result decides the address line 1020 accesses, and the call reads the domain (its argument 1"), req[:200])
dr = HC.summary_request(None, carve, "F", "rd", INF, WHERE, draft=True)["text"]
check("a draft-issued request says the draft replays the call and stands from round 1",
      dr.startswith("CALL SUMMARY (rd): the analysis's draft replays F's call to rd at its recorded result, but that result decides")
      and "from your first harness on" in dr and "refused before any other check" in dr, dr[:400])
check("the draft form keeps both answers and the note", "(a) its own code" in dr and "(b) a summary stub" in dr and "makes nothing symbolic" in dr)

root = tempfile.mkdtemp(prefix="vp_summary_first_")
FC = ("struct br { unsigned *buf; unsigned words; };\n"
      "int rd(struct br *b, unsigned *val)\n{\n    *val = b->buf[0];\n    return 1;\n}\n"
      "int F(struct br *b, int n)\n{\n    unsigned v;\n    if (!rd(b, &v))\n        return -1;\n    return b->buf[v];\n}\n")
os.makedirs(os.path.join(root, "src/lib"), exist_ok=True)
open(os.path.join(root, "src/lib/f.c"), "w").write(FC)


class T:
    name = "toy"
    function = "F"
    source_file = "src/lib/f.c"
    cflags = []
    directory = None

    def source_tree(self):
        return root


leaf = HC.summary_request(T(), carve, "F", "rd", INF, WHERE)["text"]
check("the leaf answer carries the note too", "vprr__rd" in leaf and "makes nothing symbolic and asserts nothing" in leaf, leaf[-700:])

print("\n[named_at and draft_requests]")
check("a round is named as before", HC.named_at(6) == "round 6")
check("the draft's check is round 0", HC.named_at(0) == "the draft's check")
check("draft_requests is empty without a target", HC.draft_requests(None, carve, RR_DROP, [{"reached_F": True}, None], root) == [])
check("empty without the draft's entry runs", HC.draft_requests(T(), carve, RR_DROP, None, root) == []
      and HC.draft_requests(T(), carve, RR_DROP, [None, None], root) == [])
check("empty where the draft's run did not reach F", HC.draft_requests(T(), carve, RR_DROP, [{"reached_F": False}, None], root) == [])
check("replay_requests takes draft=", "draft=False" in HC.replay_requests.__code__.co_varnames or HC.replay_requests.__defaults__ == (False,),
      HC.replay_requests.__defaults__)

print("\n[the way-back message names the draft's check]")
RR = ('const char vp_rr_names[] = "rd,malloc";\n'
      "unsigned long long vp_rr_ret(int c)\n{\n    unsigned k = vp_rr_seq[c]++;\n    switch (c) {\n"
      "    case 0: switch (k) {  /* rd */\n        case 0: return 0x1ULL;\n        } break;\n"
      "    case 1: switch (k) {  /* malloc */\n        case 0: return 0x0ULL;\n        } break;\n    }\n    return 0;\n}\n")
check("a callee the draft's check named is a way back when replayed at its recorded value", HC.ways_back(RR, {"rd": 0}) == [("rd", "recorded")])
check("not when the harness summarizes it unprompted (it is out of vp_rr_names)", HC.ways_back(PLAN + STUB + RR_DROP, {"rd": 0}) == [])
src_hc = open(os.path.join(SRC, "contract_synthesis", "harness_check.py")).read()
check("check() prints the named round through named_at", 'at = named_at(named_round(named[nm]))' in src_hc and 'in round {at}' not in src_hc)
check("check() passes the summarized callees to compare_calls", "summarized=summarized" in src_hc and "summary_stubs(agent_text, agent_closure" in src_hc)

print("\n[the prompt and the proposer]")
sy = open(os.path.join(SRC, "contract_synthesis", "synthesize.py")).read()
check("the proposer asks the draft's requests before the first prompt",
      "hc.draft_requests(self.target, carve, self.g_draft, self.g_ref, self.g_dir)" in sy
      and sy.index("hc.draft_requests(") < sy.index("prompt = LOOP.prompt(self.target, self.loop, self.g_draft"))
check("a draft-named callee is round 0", 'self.g_named.setdefault(r["callee"], 0)' in sy)
check("the C2 rule admits an unprompted summary and states the PoC-path rule",
      "a summary you offer before it asks" in sy and "On the PoC's path a summary makes nothing symbolic" in sy)
lp = open(os.path.join(SRC, "contract_synthesis", "loop.py")).read()
check("the loop's prompt says so too", "a summary offered unprompted is admitted on the same terms" in lp)

print()
print("ALL TESTS PASSED" if not fails else f"{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
