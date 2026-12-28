#!/usr/bin/env python3
"""test_notown_trigger.py -- the candidate-side layout round (own_edit.OWN_HARNESS_NOT_LAID).

When H's setup lays a region down in a shape own_harness does not read (neither a template name nor a blob fill
the own harness reads), build() returns no own harness and keeps the view it built; the candidate-side agent is then asked to
state the layout (VP_LAYOUT_PLAN) and the tool writes it into the setup, emits the own view and checks it. Checked:
  trigger  a for-loop copy of a region's blob into a variable of another name: build() refuses with the view kept;
  accept   a canned agent's plan naming the setup's variable: the own harness emits, provenance agent-edited,
           trigger OWN_HARNESS_NOT_LAID, flag LAYOUT_PLAN, the alone text lays the region from that variable;
  refuse   a plan naming a variable the setup does not hold, a plan that leaves the region out, a reply that also
           changes the setup's code;
  quiet    a readable harness never reaches the trigger (build() gives the own harness, no view kept).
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
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


import own_edit, own_harness  # noqa: E402

if not hasattr(own_edit, "OWN_HARNESS_NOT_LAID"):
    check("own_edit has the OWN_HARNESS_NOT_LAID trigger", False, "the layout round is not in this tree")
    print(f"\nFAILURES: {'; '.join(fails)}")
    sys.exit(1)

# ---- the toy target of test_own_edit.py: F writes buf[n] into a 4-byte object; cfg is a second carved region ----
VUL = r'''int limit(void);
int put(unsigned char *buf, int n, unsigned char *cfg)
{
	if (n > 7)
		return 0;
	buf[n] = 1;
	return 1;
}
'''
CANDS = {"added.c": VUL.replace("if (n > 7)", "if (n > 7 || (limit() && n > 3))"), "noop.c": VUL}


def region(rid, role, base, raw, name):
    return {"id": rid, "role": role, "base_addr": str(base), "size": len(raw), "alloc_size": len(raw),
            "alloc_kind": "heap", "ownership": True, "shadow_span": len(raw), "truncated": False,
            "global_name": name, "bytes_inline": raw.hex(), "bytes_file": None, "pointers": [],
            "unresolved_pointers": [], "functions": []}


def carve(buf, cfg):
    return {"format": "carve/v1", "target": "g2h", "function": "put", "pointer_bytes": 8,
            "calls_before_fault": 1, "crash": {"kind": "heap-buffer-overflow", "object_size": 4},
            "regions": [region(0, "target", 0x10000000, buf, "buf"), region(1, "arg", 0x20000000, cfg, "cfg")],
            "args": [{"index": 0, "name": "buf", "kind": "ptr", "to_region": 0, "to_off": 0},
                     {"index": 1, "name": "n", "kind": "int", "value": 4},
                     {"index": 2, "name": "cfg", "kind": "ptr", "to_region": 1, "to_off": 0}],
            "target_region": 0, "faulting": {"fault_addr": str(0x10000004), "in_region": 0, "in_region_off": 4},
            "calls": {"ids": {}, "records": {}}}


tmp = tempfile.mkdtemp(prefix="vp_notown_trigger_")                 # the work stays (nothing is deleted)
d = os.path.join(tmp, "g2h")
os.makedirs(d)
for name, text in dict(CANDS, **{"vul.c": VUL}).items():
    with open(os.path.join(d, name), "w") as fh:
        fh.write(text)
with open(os.path.join(d, "carve.json"), "w") as fh:
    json.dump(carve(bytes(4), bytes([8, 0, 0, 0])), fh)
# the fix's own PoC run differs in region 1 (cfg[0] = 9), so its own view writes that region
os.makedirs(os.path.join(d, "own_added"))
with open(os.path.join(d, "own_added", "carve.json"), "w") as fh:
    json.dump(carve(bytes(4), bytes([9, 0, 0, 0])), fh)
with open(os.path.join(tmp, "g2h.json"), "w") as fh:
    json.dump({"name": "g2h", "function": "put", "ret": "int",
               "params": [["unsigned char *", "a_buf"], ["int", "a_n"], ["unsigned char *", "a_cfg"]],
               "sink_arg": 0, "dir": "g2h", "environment": {"sink": {"size": 4}}}, fh)
target = targetspec.load_targets(tmp)["g2h"]
vc = materialize.Carve.load(d)
pc = materialize.Carve.load(os.path.join(d, "own_added"))
plan = {"n": 1, "parts": [{"kind": "arg", "index": 1, "byte": 0}], "reason": "leaves: n", "rz": 8}
H = os.path.join(d, "harness.c")
with open(H, "w") as fh:
    fh.write(materialize.emit_harness(vc, plan, "", {"ret": "int", "params": [list(p) for p in target.params],
                                                    "tags": []}))
htext = open(H).read()
TEMPLATE = ("    unsigned char *vp_r1 = (unsigned char *)malloc(4);\n    vp_track(vp_r1, 4);\n"
            "    memcpy(vp_r1, vp_r1_bytes, 4);\n")
LOOP = ("    unsigned char *cfgbuf = (unsigned char *)malloc(4);\n    vp_track(cfgbuf, 4);\n"
        "    for (int i = 0; i < 4; i++) cfgbuf[i] = vp_r1_bytes[i];\n")
check("the toy harness lays region 1 down under the template name", TEMPLATE in htext)
loop = htext.replace(TEMPLATE, LOOP).replace("(char *)vp_r1 + 0", "(char *)cfgbuf + 0")
HL = os.path.join(d, "harness_loop.c")
with open(HL, "w") as fh:
    fh.write(loop)

print("[quiet: the template-named harness gives the own harness, no view kept]")
own0 = own_harness.build(target, "added", H, 1, "C_vul", os.path.join(tmp, "own_tpl"))
check("build() gives the own harness", own0.get("harness") == own_harness.OWN and not own0.get("equal"), str(own0)[:200])
check("and keeps no view (the trigger is not reached)", "view" not in own0)

print("\n[trigger: a for-loop copy into a variable of another name]")
own1 = own_harness.build(target, "added", HL, 1, "C_vul", os.path.join(tmp, "own_loop"))
check("build() refuses: region 1 is not laid down", own1.get("harness") == own_harness.SHARED
      and "region 1 is not laid down" in (own1.get("why") or ""), str({k: v for k, v in own1.items() if k != "view"}))
check("the cause is CANDIDATE_HARNESS_NOT_ADMITTED", own1.get("cause") == own_harness.NOT_ADMITTED)
view = own1.get("view")
check("the view is kept for the layout round", isinstance(view, dict) and view.get("regions") == [0, 1]
      and view.get("delta") == [(1, 0, 9)], str(view)[:200] if view else "no view")
check("the trigger is one of the candidate-side triggers", own_edit.OWN_HARNESS_NOT_LAID in own_edit.TRIGGERS)

print("\n[the plan: parsing and the written layout lines]")
plan_text = "/* VP_LAYOUT_PLAN\n * region 1: cfgbuf (the loop above fills it from vp_r1_bytes)\n * region 0: vp_obj + 8\n */"
entries, bad = own_edit.layout_plan(plan_text)
check("two entries, notes in parentheses dropped, an offset read",
      [(e["region"], e["var"], e["off"]) for e in entries] == [(1, "cfgbuf", 0), (0, "vp_obj", 8)] and not bad,
      str((entries, bad)))
_, bad2 = own_edit.layout_plan("/* VP_LAYOUT_PLAN\n * region one: cfgbuf\n */")
check("a line that does not parse is reported", bad2 == ["region one: cfgbuf"], str(bad2))
h2 = own_edit.with_layout(loop, entries[:1])
check("the layout line sits at the top of the setup and own_harness reads it",
      own_harness._plan_vars(h2) == {1: "cfgbuf"} and (own_harness.setup_text(h2) or "").lstrip().startswith("/* vp_layout: region 1 = cfgbuf */"),
      str(own_harness._plan_vars(h2)))
try:
    alone = own_harness.emit(h2, view, "alone")
    check("with the plan written, the own view emits and lays region 1 from cfgbuf",
          "vp_ro_reg[1] = (unsigned char *)cfgbuf;" in alone)
except own_harness.NotOwn as e:
    check("with the plan written, the own view emits", False, str(e))
probs = own_edit.layout_problems([{"region": 1, "var": "nosuch", "off": 0, "raw": ""},
                                  {"region": 7, "var": "cfgbuf", "off": 0, "raw": ""}], [], loop, view)
check("a variable the setup does not hold and a region not of the view are refused",
      any("nosuch is not a variable" in p for p in probs) and any("region 7 is not a region" in p for p in probs), str(probs))


class Canned:
    def __init__(self, replies):
        self.replies, self.usage, self.prompts = list(replies), [], []

    def answer(self, prompt, workdir):
        self.prompts.append(prompt)
        self.usage.append({"label": "canned", "cost_usd": 0.01})
        return self.replies.pop(0) if self.replies else None


def fake_witness(target_, cand_c, N, w, harness_c, poc=None):
    return {"built": True, "ran": True, "declared": False, "faulted": False, "excluded": False}


ppoc = {"status": "ok", "reproduced": False}
os.environ["VP_G2_ROUNDS"] = "2"


def layout_edit(replies, work):
    agent = Canned(replies)
    rec = own_edit.edit(target, "added", 1, loop, own1, vc, pc, 4, target.path("added.c"), [4], ppoc,
                        own_edit.OWN_HARNESS_NOT_LAID, own1["why"], os.path.join(tmp, work), proposer=agent,
                        crash_witness=fake_witness, layout_view=view)
    return rec, agent


def reply(text):
    return "```c\n" + text + "```"


print("\n[accept: the canned agent states the layout; the own harness emits over it]")
draft_with_tool = own_edit.with_tool(loop, own_edit.tool_block([], {}, False))
good = draft_with_tool.replace(own_harness._SETUP_HEAD,
                               own_harness._SETUP_HEAD + "    /* VP_LAYOUT_PLAN\n     * region 1: cfgbuf\n     */\n", 1)
rec, agent = layout_edit([reply(good)], "layout_ok")
prov = rec.get("provenance") or {}
check("accepted in round 1", rec.get("accepted") and prov.get("rounds") == 1, json.dumps(rec, default=str)[:400])
check("the prompt carried the failure, the layout rule and the regions with their blob symbols",
      len(agent.prompts) == 1 and "VP_LAYOUT_PLAN" in agent.prompts[0] and "region 1: vp_r1_bytes, 4 byte(s)" in agent.prompts[0]
      and "region 1 is not laid down" in agent.prompts[0], agent.prompts[0][-1500:] if agent.prompts else "no prompt")
check("the draft the agent saw is H with the tool text, not an own harness",
      "/* own_edit.py: the candidate's stubs" in agent.prompts[0] and "vp_ro_apply" not in agent.prompts[0].split("What failed")[0])
check("provenance: agent-edited, trigger OWN_HARNESS_NOT_LAID, flag LAYOUT_PLAN, the plan recorded",
      prov.get("kind") == own_edit.AGENT and prov.get("trigger") == own_edit.OWN_HARNESS_NOT_LAID
      and "LAYOUT_PLAN" in prov.get("flags", []) and prov.get("additions") == [{"layout": [{"region": 1, "var": "cfgbuf", "off": 0, "raw": "region 1: cfgbuf"}]}],
      str(prov)[:400])
check("checks: static ok, layout ok, C4 agrees", prov.get("checks", {}).get("layout") == "ok" and prov.get("checks", {}).get("C4") == "agrees", str(prov.get("checks")))
at = open(rec["alone"]).read() if rec.get("alone") else ""
pt = open(rec["product"]).read() if rec.get("product") else ""
check("the alone text lays region 1 from cfgbuf and carries the tool text",
      "vp_ro_reg[1] = (unsigned char *)cfgbuf;" in at and own_edit.TOOL_BEGIN in at and "vp_ro_apply();" in at, at[-600:])
check("the product text enters the candidate's view", "void vp_own_enter(void)" in pt and "vp_ro_reg[1] = (unsigned char *)cfgbuf;" in pt)
check("extent and shared extent are the view's", rec.get("extent") == 4 and rec.get("shared_extent") == 4)
check("the report line names the trigger", "trigger=OWN_HARNESS_NOT_LAID" in own_edit.provenance_line(prov), own_edit.provenance_line(prov))
check("the diff saved is H against H with the layout line", os.path.exists(prov.get("diff") or "")
      and "+    /* vp_layout: region 1 = cfgbuf */" in open(prov["diff"]).read())

print("\n[refuse: a plan the setup does not bear out, a plan leaving the region out, a code change]")
wrong = draft_with_tool.replace(own_harness._SETUP_HEAD, own_harness._SETUP_HEAD + "    /* VP_LAYOUT_PLAN\n     * region 1: nosuch\n     */\n", 1)
rec2, agent2 = layout_edit([reply(wrong), reply(wrong)], "layout_wrong")
check("a variable the setup does not hold: refused twice, no acceptance", not rec2.get("accepted")
      and len(agent2.prompts) == 2 and "LAYOUT: nosuch is not a variable of vp_harness_setup" in agent2.prompts[1],
      json.dumps(rec2, default=str)[:300])
omit = draft_with_tool.replace(own_harness._SETUP_HEAD, own_harness._SETUP_HEAD + "    /* VP_LAYOUT_PLAN\n     * region 0: vp_obj\n     */\n", 1)
rec3, agent3 = layout_edit([reply(omit), reply(omit)], "layout_omit")
check("a plan that leaves region 1 out: the own view still cannot be laid, refused with the detail",
      not rec3.get("accepted") and "LAYOUT: with the plan written, region 1 is not laid down" in agent3.prompts[1],
      agent3.prompts[1][-400:] if len(agent3.prompts) > 1 else str(rec3)[:300])
code = good.replace(own_harness.ANCHOR, own_harness.ANCHOR + "\n    klee_assume(vp_input_size() > 0);", 1)
rec4, agent4 = layout_edit([reply(code), reply(code)], "layout_code")
check("a reply that also narrows the domain is refused by the static rules (DOMAIN)",
      not rec4.get("accepted") and any("DOMAIN" in p for p in agent4.prompts[1:]), str(rec4.get("provenance"))[:300])
check("the record after refusals says no edit passed", "no edit passed the checks" in (rec4.get("why") or ""), rec4.get("why"))

print("\n[the layout signal without the view: no agent call]")
rec5 = own_edit.edit(target, "added", 1, loop, own1, vc, pc, 4, target.path("added.c"), [4], ppoc,
                     own_edit.OWN_HARNESS_NOT_LAID, own1["why"], os.path.join(tmp, "noview"), proposer=Canned([]),
                     crash_witness=fake_witness)
check("the layout trigger with no view given: no agent call, the reason stated", not rec5.get("accepted")
      and "needs the own view" in (rec5.get("why") or "") and rec5["provenance"]["calls"] == 0, str(rec5)[:200])

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
