#!/usr/bin/env python3
"""The allocator answer "custom_allocator": false is checked against the carve and against its evidence.

  (A) allocator.contradiction: a pointer argument of F inside the reported block before the indexed array refutes a
      "no"; step and CarveProposer ask once more with the contradiction stated; a second "no" stands and is recorded.
  (B) allocator.citation_fault: an answer whose evidence names no file:line, or one the tree does not resolve, is
      returned (EXTENT_REJECTED, "cite the allocation site").
The CarveProposer part uses test_allocator.py's allocator_block_array-shaped fixture (clang-14 and opt-14; skipped without them).
Ends with ALL TESTS PASSED.
"""
import contextlib, io, json, os, shutil, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import allocator                                                     # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name + ("" if ok else f"   {str(detail)[:600]}"))
    if not ok:
        fails.append(name)


class C:                       # the two fields of a carve the rule reads
    def __init__(self, args, size=65584, kind="heap", extent=False):
        self.target_region = 0
        self.regions = {0: {"size": size, "alloc_kind": kind}}
        self.d = {"args": args}
        if extent:
            self.d["object_extent"] = {}


ARGS = [{"index": 0, "name": "ctx", "kind": "ptr", "to_region": 0, "to_off": 88},
        {"index": 3, "name": "object", "kind": "ptr", "to_region": 1, "to_off": 0},
        {"index": 4, "name": "entry", "kind": "ptr", "to_region": 0, "to_off": 48608},
        {"index": 1, "name": "obj", "kind": "int", "value": 25}]
PLAN = {"index": {"array_base_off": 47608, "stride": 40}}

print("[A: the carve against a no]")
why = allocator.contradiction(C(ARGS), PLAN)
check("ctx 88 bytes into the block, the array 47608 bytes into it: a contradiction", bool(why), why)
check("the text names the argument, both offsets and the block's size",
      why and all(x in why for x in ("argument ctx", "points 88 bytes", "65584-byte block", "starts 47608 bytes")), why)
check("the text says what a single object would have to cite", why and "field of that object's type" in why, why)
check("only an argument inside the array (entry): none",
      allocator.contradiction(C([a for a in ARGS if a["name"] != "ctx"]), PLAN) is None)
check("the array at the block's start: none", allocator.contradiction(C(ARGS), {"index": {"array_base_off": 0}}) is None)
check("no index in the plan: none", allocator.contradiction(C(ARGS), {"decide_region": 0}) is None)
check("an argument in another region: none",
      allocator.contradiction(C([dict(ARGS[0], to_region=2)]), PLAN) is None)
d = tempfile.mkdtemp(prefix="vp_allocator_no_")
allocator.save(d, {"custom_allocator": False, "evidence": "pdf/ghostpdf.c:1587"})
check("step: a no the carve contradicts is asked once more", allocator.step(C(ARGS), PLAN, d)[0] == "ask")
check("step: a no nothing contradicts keeps the block",
      allocator.step(C([a for a in ARGS if a["name"] != "ctx"]), PLAN, d)[0] == "block")
allocator.save(d, {"custom_allocator": False, "evidence": "pdf/ghostpdf.c:1587",
                   "refuted": {"signal": allocator.CONTRADICTS, "detail": "x"}})
check("step: a no given after the contradiction stands (not asked a third time)",
      allocator.step(C(ARGS), PLAN, d)[0] == "block")
check("the prompt asks a no for file:line evidence too",
      '{"custom_allocator": false, "evidence": "file:line"}' in allocator.PROMPT and "The evidence is checked" in allocator.PROMPT)

print("\n[B: the evidence is a citation]")
check("prose with no file:line: cite the allocation site",
      "cite the allocation site" in (allocator.citation_fault({"evidence": "one malloc per table"}) or ""))
check("no evidence at all: the same", "names no file:line" in (allocator.citation_fault({"custom_allocator": False}) or ""))
check("a file:line passes where no tree is at hand", allocator.citation_fault({"evidence": "pdf/pdf_xref.c:189"}) is None)
check("prose around a file:line passes", allocator.citation_fault({"evidence": "allocated at pdf/ghostpdf.c:1587 (pdfi_create_context)"}) is None)
res_ok = lambda c: (("/t/pdf/pdf_xref.c", 189, "x"), "")
res_no = lambda c: (None, "no file nope.c in the program's tree")
check("a citation the tree resolves passes", allocator.citation_fault({"evidence": "pdf/pdf_xref.c:189"}, res_ok) is None)
w = allocator.citation_fault({"evidence": "nope.c:3"}, res_no)
check("a citation the tree does not resolve is returned with the reason",
      w and "nope.c:3 does not resolve" in w and "no file nope.c" in w and "cite the allocation site" in w, w)

print("\n[A and B through CarveProposer, on test_allocator.py's allocator_block_array-shaped fixture]")
if not (shutil.which("clang-14") and shutil.which("opt-14")):
    print("    (skipped: clang-14 and opt-14 are needed for analyse)")
else:
    src = open(os.path.join(HERE, "test_allocator.py")).read()
    ns = {"__file__": os.path.join(HERE, "test_allocator.py"), "__name__": "fixture"}
    with contextlib.redirect_stdout(io.StringIO()):
        exec(compile(src[:src.index("rz_was = engine.RZ")], "test_allocator.py", "exec"), ns)
    target_dir, proposer, propose, TRUE = ns["target_dir"], ns["proposer"], ns["propose"], ns["TRUE"]
    engine, carve_plan = ns["engine"], ns["carve_plan"]
    rz_was = engine.RZ
    NO = '{"custom_allocator": false, "evidence": "a single struct, toy.c:12"}'
    # a no, then a yes once the contradiction is stated: the capture runs again
    t = target_dir(); prop, agent = proposer(t, [NO, TRUE])
    h, sigl = propose(prop, t)
    rec = allocator.load(t)
    check("a no against the carve: asked a second time in the same round", len(agent.prompts) == 2, len(agent.prompts))
    check("the second question states the contradiction and the refused no",
          "YOUR LAST ANSWER WAS NOT ACCEPTED" in agent.prompts[1] and allocator.CONTRADICTS in agent.prompts[1]
          and "argument ctx" in agent.prompts[1] and "points 88 bytes" in agent.prompts[1]
          and "custom_allocator false (a single struct, toy.c:12)" in agent.prompts[1], agent.prompts[1][-900:])
    check("a yes: CARVE_NEEDS_EXTENT, allocator.json true with the refuted no on record",
          h is None and sigl is not None and sigl.signal == "CARVE_NEEDS_EXTENT" and rec["custom_allocator"] is True
          and rec["refuted"]["signal"] == allocator.CONTRADICTS and rec["rejected"][-1]["custom_allocator"] is False,
          (sigl and sigl.signal, rec))
    # a second no stands: the block is the sink, recorded as given after the contradiction, not asked again
    t = target_dir(); prop, agent = proposer(t, [NO, NO])
    h, sigl = propose(prop, t)
    rec = allocator.load(t)
    check("a second no: the block is the sink, as with no allocator",
          sigl is None and h is not None and "memcpy(vp_obj, vp_obj_bytes, 65584);" in h
          and carve_plan(t).get("split") is False, (sigl and sigl.signal,))
    check("allocator.json records the no as given after the contradiction",
          rec["custom_allocator"] is False and rec["refuted"]["signal"] == allocator.CONTRADICTS
          and "argument ctx" in rec["refuted"]["detail"], rec)
    h, sigl = propose(prop, t)
    check("and the question is not asked a third time", len(agent.prompts) == 2 and h is not None, len(agent.prompts))
    h, sigl = propose(prop, t, "SANITIZER_NOT_REPRODUCED", "SEGV")
    check("nor after a later SANITIZER_NOT_REPRODUCED (asked once more means once)", len(agent.prompts) == 2)
    # B: evidence without a citation is returned, and the next round asks with the reason
    t = target_dir(); prop, agent = proposer(t, ['{"custom_allocator": false, "evidence": "one malloc per table"}', TRUE])
    h, sigl = propose(prop, t)
    check("prose evidence: EXTENT_REJECTED, cite the allocation site, nothing written",
          sigl is not None and sigl.signal == "EXTENT_REJECTED" and "cite the allocation site" in str(sigl.detail)
          and allocator.load(t) is None, (sigl and (sigl.signal, sigl.detail)))
    h, sigl = propose(prop, t, "EXTENT_REJECTED", str(sigl.detail))
    check("the next round asks again with that reason, and a cited yes recaptures",
          len(agent.prompts) == 2 and "cite the allocation site" in agent.prompts[1]
          and sigl is not None and sigl.signal == "CARVE_NEEDS_EXTENT", (len(agent.prompts), sigl and sigl.signal))
    t = target_dir(); prop, agent = proposer(t, ['{"custom_allocator": true, "pointer": "ctx->xref_table->xref", '
                                               '"size": "toy_object_size(ctx->xref_table->xref)", "evidence": "the pool"}'])
    h, sigl = propose(prop, t)
    check("a yes with prose evidence is returned the same way",
          sigl is not None and sigl.signal == "EXTENT_REJECTED" and "cite the allocation site" in str(sigl.detail))
    engine.adopt_rz(rz_was)

print()
if fails:
    print("FAILURES:", "; ".join(fails))
    sys.exit(1)
print("ALL TESTS PASSED")
