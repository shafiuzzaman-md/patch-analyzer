#!/usr/bin/env python3
"""A callee F's own file defines is summarized under its redirect name. The CALL SUMMARY request names
the leaf vprr__<callee> for such a callee, a summary leaf is read as the callee's (plan, influence, evidence by
the callee's name) and is neither a way back nor a replay, and boundary.definition reads a body written
`sig #if 0 {old} #else {live} #endif`. Host only. Ends with ALL TESTS PASSED."""
import os, sys, tempfile, types

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"),
                os.path.join(SRC, "differential_analysis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import boundary                                                                 # noqa: E402
import harness_check as HC                                                      # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:700]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


root = tempfile.mkdtemp(prefix="vp_summary_leaf_")
FC = ("struct br { unsigned *buf; unsigned words; int (*cb)(void *); };\n"
      "int rd(struct br *b, unsigned *val)\n"
      "#if 0 /* slow but readable version */\n"
      "{\n"
      "    *val = 1;\n"
      "    return 1;\n"
      "}\n"
      "#else\n"
      "{\n"
      "    if (b->words == 0 && !b->cb(b))\n"
      "        return 0;\n"
      "    *val = b->buf[0];\n"
      "    return 1;\n"
      "}\n"
      "#endif\n"
      "\n"
      "int F(struct br *b, int n)\n"
      "{\n"
      "    unsigned v;\n"
      "    if (!rd(b, &v))\n"
      "        return -1;\n"
      "    return b->buf[v];\n"
      "}\n")
FILES = {"src/lib/f.c": FC,
         "src/lib/util.c": "int other(unsigned char *p, int n)\n{\n    return p[n];\n}\n"}
for rel, text in FILES.items():
    os.makedirs(os.path.dirname(os.path.join(root, rel)), exist_ok=True)
    open(os.path.join(root, rel), "w").write(text)


class T:
    name = "toy"
    function = "F"
    source_file = "src/lib/f.c"
    cflags = []
    directory = None

    def source_tree(self):
        return root


t = T()
carve = types.SimpleNamespace(d={"function": "F", "calls": {"records": {"rd": [
    {"seq": 0, "line": 21, "ret": 1, "args": {"0": "10", "1": "20"}, "writes": [{"arg": 1, "off": 0, "hex": "07000000"}]}]}}},
    regions={})
INF = {"class": "vulnerability", "decides": True, "out_params": [{"arg": 1, "local": "v"}],
       "evidence": ["its result decides line 21, a branch that decides reaching the vulnerable statement"]}
WHERE = "its argument 0 points into region 0, which holds input bytes"

print("[boundary.definition: a preprocessor line between the signature and the body]")
d = boundary.definition(FC, "rd")
check("the FLAC form is found", d is not None, d)
check("from the return type's line to the live branch's closing brace",
      d is not None and FC[d[0]:d[1]].startswith("int rd(") and FC[d[0]:d[1]].rstrip().endswith("return 1;\n}")
      and "b->cb(b)" in FC[d[0]:d[1]], d and FC[d[0]:d[1]][-80:])
check("F after it is found at its own line", boundary.definition(FC, "F") is not None
      and FC[boundary.definition(FC, "F")[0]:].startswith("int F("))
check("a prototype is still no definition", boundary.definition("int g(int a);\nint h(void) { return g(1); }\n", "g") is None)
IFDEF = "int g(int a)\n#ifdef HAVE_X\n{ return a + 1; }\n#else\n{ return a; }\n#endif\n"
d2 = boundary.definition(IFDEF, "g")
check("one directive line is skipped and the first body taken", d2 is not None and "a + 1" in IFDEF[d2[0]:d2[1]], d2)
ONLY = "int g(int a)\n#if 0\n{ return 9; }\n#endif\n{ return a; }\n"
d3 = boundary.definition(ONLY, "g")
check("a #if 0 block closed by #endif is skipped to the body after it",
      d3 is not None and "return a;" in ONLY[d3[0]:d3[1]] and "return 9" in ONLY[d3[0]:d3[1]], d3)
NEST = "int g(int a)\n#if 0\n#ifdef Y\n{ return 8; }\n#endif\n{ return 9; }\n#else\n{ return a; }\n#endif\n"
d4 = boundary.definition(NEST, "g")
check("a nested #if inside the dead block does not end it", d4 is not None and NEST[d4[0]:d4[1]].rstrip().endswith("{ return a; }"), d4)
PLAIN = "static int g(int a)\n{\n  return a;\n}\n"
check("the plain form is read as before", boundary.definition(PLAIN, "g") == (0, PLAIN.index("}") + 1))

print("\n[definition_lines on the tree]")
dl = HC.definition_lines(t, "rd")
check("rd is found in F's own file at lines 2-14 (the live branch's brace)", dl is not None and os.path.basename(dl[0]) == "f.c" and (dl[1], dl[2]) == (2, 14),
      dl and (dl[0], dl[1], dl[2]))
check("module_defined: rd is F's own file's", HC.module_defined(t, dl))
check("module_defined: other is not", not HC.module_defined(t, HC.definition_lines(t, "other")))

print("\n[the request for a callee F's own file defines]")
req = HC.summary_request(t, carve, "F", "rd", INF, WHERE)["text"]
check("both answers are still there", "(a) its own code" in req and "(b) a summary stub" in req, req[-900:])
check("the definition is quoted", "its definition, src/lib/f.c:2-14" in req and "b->cb(b)" in req, req[:600])
check("(a) removes the callee from vp_rr_names", "remove rd from vp_rr_names" in req, req[-900:])
check("(b) names the leaf with the callee's own parameters",
      "int vprr__rd(struct br *b, unsigned *val) { ... }" in req and "is a redefinition and does not build" in req, req[-900:])
check("the entry is keyed by the callee", "`VP_STUB_PLAN: rd: influences=vulnerability; preserves=summary; "
      "constraint=definition f.c:2-14` (keyed by rd)" in req, req[-900:])
check("no copy into closure.h is asked", "copied unchanged into closure.h" not in req)
oth = HC.summary_request(t, carve, "F", "other", INF, WHERE)["text"]
check("a callee of another file keeps the answers", "copied unchanged into closure.h" in oth and "vprr__" not in oth, oth[-600:])
none = HC.summary_request(t, carve, "F", "nothing_here", INF, WHERE)["text"]
check("an external callee keeps the note", "not in the program's tree" in none and "vprr__" not in none)

print("\n[the summary leaf: plan, way back, replay]")
PLAN = "/* VP_STUB_PLAN\n * rd: influences=vulnerability; preserves=summary; constraint=definition f.c:2-14\n */\n"
LEAF = ("int vprr__rd(struct br *b, unsigned *val)\n{\n    int r;\n    klee_make_symbolic(&r, sizeof r, \"rd_r\");\n"
        "    klee_assume(r == 0 || r == 1);\n    if (b->words == 0)\n        return 0;\n"
        "    klee_make_symbolic(val, sizeof *val, \"rd_val\");\n    return r;\n}\n")
RR = ('const char vp_rr_names[] = "rd,malloc";\n'
      "unsigned long long vp_rr_ret(int c)\n{\n    unsigned k = vp_rr_seq[c]++;\n    switch (c) {\n"
      "    case 0: switch (k) {  /* rd */\n        case 0: return 0x1ULL;\n        } break;\n"
      "    case 1: switch (k) {  /* malloc */\n        case 0: return 0x0ULL;\n        } break;\n    }\n    return 0;\n}\n")
check("callee_of strips the redirect prefix", HC.callee_of("vprr__rd") == "rd" and HC.callee_of("rd") == "rd")
plan = HC.stub_plan(PLAN)
check("plan_entry finds a leaf's entry by its callee", HC.plan_entry(plan, "vprr__rd") is plan["rd"] and HC.plan_entry(plan, "rd") is plan["rd"])
check("a bare callee is not excused by an entry under the leaf's name",
      HC.plan_entry(HC.stub_plan(PLAN.replace(" * rd:", " * vprr__rd:")), "rd") is None)
check("a leaf's own entry under its own name is read", list(HC.summary_leaves(PLAN.replace(" * rd:", " * vprr__rd:") + LEAF)) == ["rd"])
check("summary_leaves: the leaf with its summary entry", list(HC.summary_leaves(PLAN + LEAF)) == ["rd"], HC.summary_leaves(PLAN + LEAF))
check("not without an entry", HC.summary_leaves(LEAF) == {})
check("not with another kind of entry", HC.summary_leaves(PLAN.replace("preserves=summary", "preserves=real") + LEAF) == {})
check("the entry may sit in closure.h", list(HC.summary_leaves(LEAF, PLAN)) == ["rd"])
check("a named callee replayed at its recorded value is a way back", HC.ways_back(RR, {"rd": 2}) == [("rd", "recorded")])
check("not once its summary leaf is defined, whatever vp_rr_ret says", HC.ways_back(PLAN + LEAF + RR, {"rd": 2}) == [],
      HC.ways_back(PLAN + LEAF + RR, {"rd": 2}))
check("a leaf without the entry is still a way back", HC.ways_back(LEAF + RR, {"rd": 2}) == [("rd", "recorded")])
check("the callee removed from vp_rr_names is none either", HC.ways_back(PLAN + LEAF + RR.replace('"rd,malloc"', '",malloc"'), {"rd": 2}) == [])

print("\n[the leaf through C2, as the callee]")
asked = []


def inf_of(nm):
    asked.append(nm)
    return INF


rec = []
f = HC.stub_plan_check(t, "", PLAN + LEAF, inf_of, carve=carve, record=rec)
check("the leaf's plan entry is the callee's", rec and rec[0].get("plan") is not None and rec[0]["callee"] == "vprr__rd", rec)
check("its influence is asked by the callee's name", asked == ["rd"], asked)
check("its constraint is read off the callee's definition", rec and (rec[0].get("constraint_evidence") or {}).get("ok")
      and (rec[0]["constraint_evidence"].get("evidence") or {}).get("cites") == ["f.c:2-14"], rec)
check("no failure", f == [], f)
f = HC.stub_plan_check(t, "", PLAN + LEAF.replace("r == 0 || r == 1", "r == 7"), inf_of, carve=carve)
check("a literal the lines do not give is refused as before", len(f) == 1 and "uses 7" in f[0], f)

print("\n[the rule text names the leaf]")
sy = open(os.path.join(SRC, "contract_synthesis", "synthesize.py")).read()
check("C2 says a callee F's own file defines is summarized as its leaf",
      "summarized as its leaf\n     vprr__<callee> in the harness (defining the callee again is a redefinition)" in sy)
hc = open(os.path.join(SRC, "contract_synthesis", "harness_check.py")).read()
check("ways_back and _replayed read the summary leaves", hc.count("summary_leaves(agent_text") >= 2)

print()
if fails:
    print(f"{len(fails)} FAILED: {fails}")
    sys.exit(1)
print("ALL TESTS PASSED")
