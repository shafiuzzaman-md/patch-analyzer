#!/usr/bin/env python3
"""test_delta_summary.py -- the call summary round on REPLAY_ARG_MISMATCH (own_edit.REPLAY_ARG_MISMATCH).

A replayed callee answers only the call its result was recorded for; where a candidate's F calls it with other
arguments the path is unexplored. A candidate's callee needs are its delta's. The
mismatching calls are named natively (mismatch_calls, the driver's VP_RR_MM_OUT records), the agent gets the CALL
SUMMARY request for the callee and summarizes it for this candidate; the tool takes the callee out of the replay and
checks the summary against the cited definition lines and the candidate's own PoC run. Checked, host only:
  trigger  REPLAY_ARG_MISMATCH is a candidate-side trigger; the driver's records parse to named calls;
  request  the request carries the mismatching call, the definition, the entry and both recordings;
  summary  a summary from the cited lines is admitted, one with a literal the lines do not give, without an entry,
           with preserves=real, with a cite outside the definition, with vp_g2_assume, or with vp_hv_word before
           vp_hv_begin is refused; the program's definition copied unchanged is admitted;
  loop     a canned agent's summary is accepted: provenance agent-edited, trigger REPLAY_ARG_MISMATCH, flag
           CALL_SUMMARY, the callee renamed out of vp_rr_names in the alone and product texts, the summary in both;
  refuse   a literal the lines do not give, a reply with no summary, a reply that also narrows the domain;
  quiet    no named call, no agent call; a havoc stub for a callee the patch does not add is still refused.
Ends with ALL TESTS PASSED.
"""
import json, os, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
for sub in ("contract_synthesis", "differential_analysis"):
    sys.path.insert(0, os.path.join(SRC, sub))
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
os.environ["VP_SINK_OBJECT"] = "1"
import targetspec, materialize   # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:600]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


import own_edit, own_harness, harness_check as HC  # noqa: E402

if not hasattr(own_edit, "REPLAY_ARG_MISMATCH"):
    check("own_edit has the REPLAY_ARG_MISMATCH trigger", False, "the call summary round is not in this tree")
    print(f"\nFAILURES: {'; '.join(fails)}")
    sys.exit(1)

# ---- the toy target of test_own_edit.py, with a recorded callee lookup(n) that F's result depends on ----
VUL = r'''int lookup(int n);
int put(unsigned char *buf, int n, unsigned char *cfg)
{
	int k = lookup(n);
	if (k > 7)
		return 0;
	buf[k] = 1;
	return 1;
}
'''
CAND = VUL.replace("int k = lookup(n);", "int k = lookup(n + 1);")      # the patch hands lookup another argument
UTIL = "int lookup(int n)\n{\n    if (n > 7)\n        return 0;\n    return n + 1;\n}\n"


def region(rid, role, base, raw, name):
    return {"id": rid, "role": role, "base_addr": str(base), "size": len(raw), "alloc_size": len(raw),
            "alloc_kind": "heap", "ownership": True, "shadow_span": len(raw), "truncated": False,
            "global_name": name, "bytes_inline": raw.hex(), "bytes_file": None, "pointers": [],
            "unresolved_pointers": [], "functions": []}


def rec(n, ret):
    return {"seq": 0, "line": 4, "ret": ret.to_bytes(8, "little").hex(), "writes": [],
            "args": {"0": n.to_bytes(8, "little").hex()}}


def carve(buf, cfg, lookup_rec):
    return {"format": "carve/v1", "target": "g2h", "function": "put", "pointer_bytes": 8,
            "calls_before_fault": 1, "crash": {"kind": "heap-buffer-overflow", "object_size": 4},
            "regions": [region(0, "target", 0x10000000, buf, "buf"), region(1, "arg", 0x20000000, cfg, "cfg")],
            "args": [{"index": 0, "name": "buf", "kind": "ptr", "to_region": 0, "to_off": 0},
                     {"index": 1, "name": "n", "kind": "int", "value": 4},
                     {"index": 2, "name": "cfg", "kind": "ptr", "to_region": 1, "to_off": 0}],
            "target_region": 0, "faulting": {"fault_addr": str(0x10000004), "in_region": 0, "in_region_off": 4},
            "calls": {"ids": {"lookup": 0}, "records": {"lookup": [lookup_rec]}}}


tmp = tempfile.mkdtemp(prefix="vp_delta_summary_")                 # the work stays (nothing is deleted)
d = os.path.join(tmp, "g2h")
os.makedirs(os.path.join(d, "src", "toy", "lib"))
for name, text in {"vul.c": VUL, "added.c": CAND}.items():
    with open(os.path.join(d, name), "w") as fh:
        fh.write(text)
with open(os.path.join(d, "src", "toy", "lib", "util.c"), "w") as fh:
    fh.write(UTIL)
with open(os.path.join(d, "src", "toy", "lib", "f.c"), "w") as fh:
    fh.write(VUL)
with open(os.path.join(d, "carve.json"), "w") as fh:
    json.dump(carve(bytes(4), bytes([8, 0, 0, 0]), rec(4, 5)), fh)
os.makedirs(os.path.join(d, "own_added"))
with open(os.path.join(d, "own_added", "carve.json"), "w") as fh:
    json.dump(carve(bytes(4), bytes([8, 0, 0, 0]), rec(5, 6)), fh)     # its own run: lookup(5) returned 6
with open(os.path.join(tmp, "g2h.json"), "w") as fh:
    json.dump({"name": "g2h", "function": "put", "ret": "int",
               "params": [["unsigned char *", "a_buf"], ["int", "a_n"], ["unsigned char *", "a_cfg"]],
               "sink_arg": 0, "dir": "g2h", "source": "src", "source_file": "toy/lib/f.c",
               "environment": {"sink": {"size": 4}}}, fh)
target = targetspec.load_targets(tmp)["g2h"]
vc = materialize.Carve.load(d)
pc = materialize.Carve.load(os.path.join(d, "own_added"))
plan = {"n": 1, "parts": [{"kind": "arg", "index": 1, "byte": 0}], "reason": "leaves: n", "rz": 8}
H = os.path.join(d, "harness.c")
with open(H, "w") as fh:
    fh.write(materialize.emit_harness(vc, plan, "", {"ret": "int", "params": [list(p) for p in target.params],
                                                    "tags": []}))
htext = open(H).read()
check("the toy harness replays lookup with an argument check", HC.replay_names(htext) == ["lookup"]
      and "lookup" in HC.arg_check_cases(htext)[0], str(HC.replay_names(htext)))
OWN = own_harness.build(target, "added", H, 1, "C_vul", os.path.join(tmp, "own_w"))
check("the candidate's own harness is admitted (its own call results)", OWN.get("harness") == own_harness.OWN
      and not OWN.get("equal"), str({k: str(v)[:60] for k, v in OWN.items()}))

print("[trigger and the driver's records]")
check("REPLAY_ARG_MISMATCH is a candidate-side trigger", own_edit.REPLAY_ARG_MISMATCH in own_edit.TRIGGERS)
MM = own_edit.parse_mismatches("1 0 0 0 5 4\n2 0 0 0 6 4\nnot a record\n3 0 0 0 5 4 7\n", ["lookup"])
check("two records parse, by the callee's index in vp_rr_names",
      [(m["line"], m["callee"], m["arg"], m["seq"], m["seen"], m["recorded"]) for m in MM]
      == [(1, "lookup", 0, 0, 5, 4), (2, "lookup", 0, 0, 6, 4)], str(MM))
for m, inp in zip(MM, ["05", "06"]):
    m["input"] = inp
check("the text names each call once", own_edit.mismatch_text(MM).strip()
      == "call 0 of lookup got argument 0 = 0x5 where its result was recorded for 0x4; call 0 of lookup got argument 0 = 0x6 "
         "where its result was recorded for 0x4", own_edit.mismatch_text(MM))
check("no record, no text", own_edit.mismatch_text([]) == "")

print("\n[the request]")
reqs = own_edit.summary_requests(target, vc, pc, "put", MM)
check("one request for lookup", len(reqs) == 1 and reqs[0]["callee"] == "lookup", str(reqs)[:200])
rt = reqs[0]["text"] if reqs else ""
check("it opens with this candidate's call and the arguments seen and recorded",
      rt.startswith("CALL SUMMARY (lookup): this candidate's put calls lookup with arguments the PoC run's recording never saw (")
      and "argument 0 = 0x5, recorded for 0x4, witness input 05" in rt, rt[:300])
check("it carries the definition with its file and lines", "util.c:1-6" in rt and "int lookup(int n)" in rt
      and "return n + 1;" in rt, rt)
check("it carries both recordings", "the PoC run's recorded call(s):" in rt and "this candidate's own PoC run's recorded call(s):" in rt
      and "returned 0500000000000000" in rt and "returned 0600000000000000" in rt, rt)
check("it names the two answers and the entry", "answer one of:" in rt and "(a) its own code" in rt
      and reqs[0]["entry"] == "lookup: influences=vulnerability; preserves=summary; constraint=definition util.c:1-6", rt)
check("the prompt block wraps it", HC.summary_block(reqs).startswith("\nA CALL TO SUMMARIZE\n"))

print("\n[the summary check]")
recs = own_edit.records_of(pc)
d_alone, d_product = own_edit.drafts(htext, OWN, vc, 4, ["lookup"], recs)
check("the draft carries a havoc key for the summarized callee", "VP_G2_K_lookup = 3800" in d_alone)
ENTRY = "/* VP_STUB_PLAN: lookup: influences=vulnerability; preserves=summary; constraint=definition util.c:1-6 */\n"
GOOD = ENTRY + "int lookup(int n)\n{\n    if (n > 7)\n        return 0;\n    return n + 1;\n}\n"
OPEN = ENTRY + ("int lookup(int n)\n{\n    vp_hv_begin(VP_G2_K_lookup);\n    int r = (int)vp_hv_word(0);\n"
                "    if (n > 7)\n        return 0;\n    return r;\n}\n")
BAD_LIT = GOOD.replace("return n + 1;", "return n + 2;")
# a summary that is not the definition copied (the early return left out): the entry rules apply to it
SUMM = ENTRY + "int lookup(int n)\n{\n    return n + 1;\n}\n"
NO_ENTRY = SUMM.replace(ENTRY, "")
REAL = SUMM.replace("preserves=summary", "preserves=real")
OUTSIDE = SUMM.replace("util.c:1-6", "util.c:1-9")
ASSUME = GOOD.replace("    return n + 1;", "    vp_g2_assume(n < 9);\n    return n + 1;")
LATE = OPEN.replace("    vp_hv_begin(VP_G2_K_lookup);\n    int r = (int)vp_hv_word(0);\n",
                    "    int r = (int)vp_hv_word(0);\n    vp_hv_begin(VP_G2_K_lookup);\n")


def with_summary_text(text, body):
    i = text.index(own_edit.TOOL_END) + len(own_edit.TOOL_END) + 1
    return text[:i] + body + text[i:]


def problems(body):
    agent = with_summary_text(d_alone, body)
    return own_edit.summary_problems("lookup", own_edit.function_text(agent, "lookup"), agent, target)


check("a summary from the cited lines is admitted", problems(GOOD) == [], str(problems(GOOD)))
check("a shorter summary from the cited lines is admitted under its entry", problems(SUMM) == [], str(problems(SUMM)))
check("an open value from vp_hv_word after vp_hv_begin is admitted", problems(OPEN) == [], str(problems(OPEN)))
p = problems(BAD_LIT)
check("a literal the cited lines do not give is refused, naming it", len(p) == 1 and "uses 2" in p[0]
      and "cited definition lines do not give" in p[0], str(p))
p = problems(NO_ENTRY)
check("no entry: refused with the entry to add", len(p) == 1 and "has no VP_STUB_PLAN entry" in p[0]
      and "preserves=summary; constraint=definition util.c:1-6" in p[0], str(p))
p = problems(REAL)
check("an entry without preserves=summary is refused", len(p) == 1 and "must say preserves=summary" in p[0], str(p))
p = problems(OUTSIDE)
check("a cite outside the definition is refused", len(p) == 1 and "must cite lines inside" in p[0], str(p))
p = problems(ASSUME)
check("vp_g2_assume inside a summary is refused", len(p) == 1 and "narrows with klee_* or vp_g2_assume" in p[0], str(p))
p = problems(LATE)
check("vp_hv_word before vp_hv_begin is refused", len(p) == 1 and "must be its first statement" in p[0], str(p))
p = problems(UTIL)
check("the program's definition copied unchanged is admitted without an entry", p == [], str(p))
f, a = own_edit.static_check(d_alone, with_summary_text(d_alone, GOOD), [], recs, False, os.path.join(tmp, "st"),
                             target, summarize=["lookup"])
check("static_check records the summary as an addition", f == [] and a == [{"summary": "lookup"}], str((f, a)))
f, a = own_edit.static_check(d_alone, with_summary_text(d_alone, "struct sc_card;\n" + GOOD), [], recs, False,
                             os.path.join(tmp, "st2"), target, summarize=["lookup"])
check("a forward declaration beside the summary is no edit", f == [], str(f))
f, a = own_edit.static_check(d_alone, with_summary_text(d_alone, GOOD), [], recs, False, os.path.join(tmp, "st3"), target)
check("without the summary round the same definition is a stub for a call the patch does not add (C2, unchanged rule)",
      any(x.startswith("C2") and "not a call this candidate's patch adds" in x for x in f), str(f))
renamed = own_edit.with_summary(d_alone, ["lookup"])
check("with_summary renames the callee's vp_rr_names entry in place",
      HC.replay_names(renamed) == ["vp_summarized_lookup"] and renamed.count("vp_summarized_lookup") == 1, HC.replay_names(renamed))
check("and leaves a text without it alone", own_edit.with_summary("int x;\n", ["lookup"]) == "int x;\n")


class Canned:
    def __init__(self, replies):
        self.replies, self.usage, self.prompts = list(replies), [], []

    def answer(self, prompt, workdir):
        self.prompts.append(prompt)
        self.usage.append({"label": "canned", "cost_usd": 0.01})
        return self.replies.pop(0) if self.replies else None


seen_c4 = []


def fake_witness(target_, cand_c, N, w, harness_c, poc=None):
    seen_c4.append(open(harness_c).read())
    return {"built": True, "ran": True, "declared": False, "faulted": False, "excluded": False}


ppoc = {"status": "ok", "reproduced": False}
os.environ["VP_G2_ROUNDS"] = "2"
KLEE = os.path.exists(L.klee())
_g = own_edit.g_check
if not KLEE:
    own_edit.g_check = lambda *a, **k: {"ran": False, "ok": None, "message": "host: the native check not run"}


def summary_edit(replies, work, mm=MM):
    agent = Canned(replies)
    rec_ = own_edit.edit(target, "added", 1, htext, OWN, vc, pc, 4, target.path("added.c"), [4], ppoc,
                         own_edit.REPLAY_ARG_MISMATCH, "on 2 path(s) a replayed call got arguments other than the ones "
                         "its result was recorded with, so the environment cannot continue them: unexplored",
                         os.path.join(tmp, work), proposer=agent, crash_witness=fake_witness, mismatch=mm)
    return rec_, agent


def reply(text):
    return "```c\n" + text + "```"


print("\n[the loop: the canned agent's summary is accepted]")
rec0, agent0 = summary_edit([reply(with_summary_text(d_alone, OPEN))], "loop_ok")
prov = rec0.get("provenance") or {}
check("accepted in round 1", rec0.get("accepted") and prov.get("rounds") == 1, json.dumps(rec0, default=str)[:500])
pr = agent0.prompts[0] if agent0.prompts else ""
check("the prompt carried the mismatching call, the rule and the request block",
      "call 0 of lookup got argument 0 = 0x5" in pr and "A CALL TO SUMMARIZE" in pr
      and "VP_STUB_PLAN: lookup: influences=vulnerability; preserves=summary; constraint=definition util.c:1-6" in pr
      and "int lookup(int n)" in pr, pr[-2500:])
check("the draft the agent saw carries the callee's havoc key", "VP_G2_K_lookup" in pr)
check("provenance: agent-edited, trigger REPLAY_ARG_MISMATCH, flag CALL_SUMMARY, the summary and the mismatch recorded",
      prov.get("kind") == own_edit.AGENT and prov.get("trigger") == own_edit.REPLAY_ARG_MISMATCH
      and "CALL_SUMMARY" in prov.get("flags", []) and prov.get("additions") == [{"summary": "lookup"}]
      and (prov.get("mismatch") or [{}])[0].get("callee") == "lookup", str(prov)[:500])
check("checks: static ok, C4 agrees", prov.get("checks", {}).get("static") == "ok" and prov.get("checks", {}).get("C4") == "agrees",
      str(prov.get("checks")))
at = open(rec0["alone"]).read() if rec0.get("alone") else ""
pt = open(rec0["product"]).read() if rec0.get("product") else ""
check("the alone text carries the summary and the callee renamed out of the replay",
      "int lookup(int n)" in at and "vp_hv_begin(VP_G2_K_lookup);" in at and HC.replay_names(at) == ["vp_summarized_lookup"], at[-800:])
check("the product text too, in the candidate's view", "int lookup(int n)" in pt and "void vp_own_enter(void)" in pt
      and HC.replay_names(pt) == ["vp_summarized_lookup"], pt[-600:])
check("C4 ran on the renamed text", seen_c4 and HC.replay_names(seen_c4[-1]) == ["vp_summarized_lookup"])
check("the report line names the trigger and the flag", "trigger=REPLAY_ARG_MISMATCH" in own_edit.provenance_line(prov)
      and "CALL_SUMMARY" in own_edit.provenance_line(prov), own_edit.provenance_line(prov))
check("the diff saved adds the summary", os.path.exists(prov.get("diff") or "") and "+int lookup(int n)" in open(prov["diff"]).read())

print("\n[refuse: a literal the lines do not give, no summary, a narrowing]")
rec1, agent1 = summary_edit([reply(with_summary_text(d_alone, BAD_LIT)), reply(with_summary_text(d_alone, BAD_LIT))], "loop_lit")
check("the literal is refused each round and reported back", not rec1.get("accepted") and len(agent1.prompts) == 2
      and "uses 2, which the cited definition lines do not give" in agent1.prompts[1], str(rec1.get("provenance"))[:300])
rec2, agent2 = summary_edit([reply(d_alone), reply(d_alone)], "loop_none")
check("a reply that defines no summary is refused with the request", not rec2.get("accepted")
      and "the reply defines none" in agent2.prompts[1], agent2.prompts[1][-500:] if len(agent2.prompts) > 1 else str(rec2)[:300])
narrowed = with_summary_text(d_alone, GOOD).replace(own_harness.ANCHOR, own_harness.ANCHOR + "\n    klee_assume(vp_input_size() > 0);", 1)
rec3, agent3 = summary_edit([reply(narrowed), reply(narrowed)], "loop_narrow")
check("a summary beside a narrowing of the domain is refused (DOMAIN)", not rec3.get("accepted")
      and any("DOMAIN" in p for p in agent3.prompts[1:]), str(rec3.get("provenance"))[:300])
check("the record after refusals says no edit passed", "no edit passed the checks" in (rec3.get("why") or ""), rec3.get("why"))

print("\n[quiet: no named call]")
rec4, agent4 = summary_edit([reply(with_summary_text(d_alone, GOOD))], "loop_noname", mm=[])
check("no named call: no agent call, the reason stated", not rec4.get("accepted") and not agent4.prompts
      and "could not be named" in (rec4.get("why") or ""), str(rec4)[:300])
own_edit.g_check = _g

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
