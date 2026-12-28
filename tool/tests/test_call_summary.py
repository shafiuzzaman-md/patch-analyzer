#!/usr/bin/env python3
"""A replayed callee whose call reads the domain and whose result decides reaching the
vulnerable statement is summarized by the main synthesis agent, with the callee's definition as evidence. The tool
composes the request (definition, the project macros it uses, the PoC run's recorded calls, the two answers), reads
the plan entry as the agent writes it, checks a summary's constraints, conditions, returns and writes against the
cited lines, and refuses a return to the replay before any other check.
Host only: a toy tree, a fake target and carve, the IR-level pieces stood in. Ends with ALL TESTS PASSED."""
import os, sys, tempfile, types

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"),
                os.path.join(SRC, "differential_analysis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import harness_check as HC                                                      # noqa: E402
import calleefx as CF                                                           # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:700]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


root = tempfile.mkdtemp(prefix="vp_call_summary_")
FILES = {
    "src/lib/f.c": "int F(unsigned char *s, int n) { return n; }\n",
    "src/lib/util.h": ("#define READ_CK(dest, src, len, endp) \\\n"
                       "    do { \\\n"
                       "        if ((src) + (len) > (endp)) \\\n"
                       "            return -1; \\\n"
                       "        (dest) = (src)[0] | ((src)[1] << 8); \\\n"
                       "    } while (0)\n"),
    "src/lib/util.c": ('#include "util.h"\n'
                       "int read_ck(unsigned char *p, int n, unsigned char *end, unsigned *out)\n"
                       "{\n"
                       "    unsigned v = 0;\n"
                       "    READ_CK(v, p, n, end);\n"
                       "    *out = v;\n"
                       "    return 0;\n"
                       "}\n"),
}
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
carve = types.SimpleNamespace(d={"function": "F", "calls": {"records": {"read_ck": [
    {"seq": 0, "line": 228, "ret": 0, "args": {"1": "02"}, "writes": [{"arg": 3, "off": 0, "hex": "0300"}]}]}}},
    regions={})
INF = {"class": "vulnerability", "decides": True, "out_params": [{"arg": 3, "local": "htmp"}],
       "evidence": ["its result decides line 230, a branch that decides reaching the vulnerable statement"]}
WHERE = "its argument 0 points into region 0, which holds input bytes"

print("[the plan parser reads the entries as the agent wrote them]")
HDR = ("/* harness.c\n"
       " * VP_STUB_PLAN: _dwarf_read_unaligned_ck_wrapper: influences=vulnerability; preserves=real; "
       "constraint=source dwarf_util.c:1516\n"
       " * VP_STUB_PLAN: vp_wrap_compute: influences=vulnerability; preserves=real; constraint=source dwarf_util.c:1516,\n"
       " *   dwarf_util.h:223\n"
       " * VP_STUB_PLAN: read_uword_de: influences=vulnerability; preserves=real; constraint=none; writes=line_ptr\n"
       " */\n")
plan = HC.stub_plan(HDR)
check("three entries, each by its callee", sorted(plan) == ["_dwarf_read_unaligned_ck_wrapper", "read_uword_de",
                                                            "vp_wrap_compute"], sorted(plan))
check("a continued line joins its entry", "dwarf_util.h:223" in (plan.get("vp_wrap_compute") or {}).get("constraint", ""),
      plan.get("vp_wrap_compute"))
check("the fields are read", (plan.get("read_uword_de") or {}).get("writes") == "line_ptr", plan.get("read_uword_de"))
old = HC.stub_plan("/* VP_STUB_PLAN\n * helper: influences=none; preserves=bypass; constraint=none\n */\n")
prose = HC.stub_plan("/* (see VP_STUB_PLAN above); the stub is idempotent */\nint x;\n")
check("a mention of the marker in prose yields no entry", prose == {}, prose)
check("the block form still parses", (old.get("helper") or {}).get("preserves") == "bypass", old)

print("\n[the definition and the macro it uses]")
d = HC.definition_lines(t, "read_ck")
check("read_ck is found in util.c at lines 2-8", d is not None and os.path.basename(d[0]) == "util.c" and d[1] == 2
      and d[2] == 8 and "READ_CK(v, p, n, end)" in d[3], d and (d[0], d[1], d[2]))
mac = HC.macro_definitions(t, d[3] if d else "")
check("READ_CK's #define, continuation lines joined", len(mac) == 1 and mac[0][0] == "READ_CK"
      and mac[0][1] == "src/lib/util.h:1" and "return -1" in mac[0][2] and "while (0)" in mac[0][2], mac)
check("no definition: None", HC.definition_lines(t, "nothing_here") is None)
own = HC.definition_lines(t, "F")
check("a callee F's own file defines is found there", own is not None and os.path.basename(own[0]) == "f.c", own)

print("\n[the summary request]")
req = HC.summary_request(t, carve, "F", "read_ck", dict(INF, evidence=["that result decides line 230, a branch"]), WHERE)
check("the evidence is worded once", "decides line 230, a branch" in req["text"] and "decides that result" not in req["text"])
req = HC.summary_request(t, carve, "F", "read_ck", INF, WHERE)
check("names the callee and its entry", req["callee"] == "read_ck" and req["entry"] ==
      "read_ck: influences=vulnerability; preserves=summary; constraint=definition util.c:2-8", req["entry"])
txt = req["text"]
check("says why: the branch and the domain read", "decides line 230" in txt and WHERE in txt)
check("carries the definition with its lines", "src/lib/util.c:2-8" in txt and "READ_CK(v, p, n, end);" in txt)
check("and the macro", "the macro READ_CK it uses, src/lib/util.h:1" in txt and "return -1" in txt)
check("and the PoC run's recorded call", "call 0 at line 228" in txt and "returned 0" in txt and "arg 3+0: 0300" in txt)
check("and the two answers", "(a) its own code" in txt and "(b) a summary stub" in txt
      and "VP_STUB_PLAN: read_ck: influences=vulnerability; preserves=summary" in txt)
blk = HC.summary_block([req])
check("the prompt block", blk.startswith("\nA CALL TO SUMMARIZE\n") and txt in blk and HC.summary_block([]) == "")
none = HC.summary_request(t, carve, "F", "nothing_here", INF, WHERE)
check("a callee with no definition: summarized from its type and recorded calls",
      "not in the program's tree" in none["text"] and "constraint=definition <file:lines>" in none["entry"], none["entry"])

print("\n[replay_requests over the calls replay_check refuses]")
_rep, _crd = HC._replayed, HC.call_reads_domain
HC._replayed = lambda *a: (None, "F", [("read_ck", INF), ("own_code", None), ("clean", {"class": "vulnerability"})])
HC.call_reads_domain = lambda ssa, carve, fn, callee, locs, hop=True: [WHERE] if callee == "read_ck" else []
try:
    got = HC.replay_requests(t, carve, "", {}, {(0, 0)}, root)
    check("one request, for the domain-reading replay", [r["callee"] for r in got] == ["read_ck"], got)
    HC.call_reads_domain = lambda *a, **k: []
    check("none where no replay reads the domain", HC.replay_requests(t, carve, "", {}, {(0, 0)}, root) == [])
finally:
    HC._replayed, HC.call_reads_domain = _rep, _crd

print("\n[no way back: a named callee replayed at its recorded value again]")
RR = ('const char vp_rr_names[] = "read_ck,malloc";\n'
      "unsigned long long vp_rr_ret(int c)\n{\n    unsigned k = vp_rr_seq[c]++;\n    switch (c) {\n"
      "    case 0: switch (k) {  /* read_ck */\n        case 0: return 0x0ULL;\n        } break;\n"
      "    case 1: switch (k) {  /* malloc */\n"
      "        case 0: return (unsigned long long)(unsigned long)vp_rr_block(vp_rr_b1_0, sizeof vp_rr_b1_0, 16);\n"
      "        } break;\n    }\n    return 0;\n}\n")
check("the recorded replay of a named callee is caught", HC.replays_named(RR, {"read_ck": 1}) == ["read_ck"],
      HC.replays_named(RR, {"read_ck": 1}))
check("a case that computes its value is not a replay",
      HC.replays_named(RR.replace("case 0: return 0x0ULL;", "case 0: return vp_wrap_compute();"), {"read_ck": 1}) == [])
check("nothing named, nothing caught", HC.replays_named(RR, {}) == [])
check("a callee left out of vp_rr_names is not caught",
      HC.replays_named(RR.replace('"read_ck,malloc"', '"malloc"'), {"read_ck": 1}) == [])

print("\n[a summary stub against the cited lines]")
GOOD = ("/* VP_STUB_PLAN\n * read_ck: influences=vulnerability; preserves=summary; constraint=definition util.c:2-8\n */\n"
        "int read_ck(unsigned char *p, int n, unsigned char *end, unsigned *out)\n{\n"
        "    int r;\n    klee_make_symbolic(&r, sizeof r, \"read_ck_r\");\n    klee_assume(r == 0 || r == -1);\n"
        "    if (p + n > end)\n        return -1;\n    *out = p[0] | (p[1] << 8);\n    return r;\n}\n")
inf_of = lambda nm: INF
rec = []
f = HC.stub_plan_check(t, "", GOOD, inf_of, carve=carve, record=rec)
check("a summary whose every token the cited lines give is admitted", f == [], f)
check("its evidence records the cites", rec and (rec[0].get("constraint_evidence") or {}).get("ok")
      and (rec[0]["constraint_evidence"].get("evidence") or {}).get("cites") == ["util.c:2-8"], rec)
f = HC.stub_plan_check(t, "", GOOD.replace("r == 0 || r == -1", "r == 7"), inf_of, carve=carve)
check("a constraint with a literal the lines do not give is refused, naming it",
      len(f) == 1 and "uses 7" in f[0] and "cited definition lines do not give" in f[0], f)
f = HC.stub_plan_check(t, "", GOOD.replace("if (p + n > end)", "if (p + n > end || n == LIMIT)"), inf_of, carve=carve)
check("a condition naming what the lines do not give is refused", len(f) == 1 and "uses LIMIT" in f[0], f)
f = HC.stub_plan_check(t, "", GOOD.replace("util.c:2-8", "util.c:40"), inf_of, carve=carve)
check("a cite outside the definition is refused", len(f) == 1 and "not inside read_ck's definition" in f[0], f)
noent = GOOD.split("*/\n", 1)[1]
f = HC.stub_plan_check(t, "", noent, inf_of, carve=carve, requests=[req])
check("no entry: refused first with the request's entry", f and "no VP_STUB_PLAN entry" in f[0]
      and "VP_STUB_PLAN: read_ck: influences=vulnerability; preserves=summary" in f[0], f)
f = HC.stub_plan_check(t, "", noent, inf_of, carve=carve)
check("no entry, no request: the message as before", f and f[0].endswith("how the stub preserves it"), f)
plain = GOOD.replace("preserves=summary", "preserves=symbolic")
f = HC.stub_plan_check(t, "", plain, inf_of, carve=carve)
check("without preserves=summary a branch on an argument is still a forced output",
      any("forces its outputs by its argument" in x for x in f), f)

print("\n[calleefx.supports: definition with cites]")
ok, why, ev = CF.supports(t, carve, "read_ck", "definition util.c:2-8")
check("a cited range inside the definition holds", ok and ev.get("cites") == ["util.c:2-8"] and "READ_CK" in ev.get("text", "")
      and "return -1" in ev.get("text", ""), (ok, why))
ok, why, ev = CF.supports(t, carve, "read_ck", "definition util.c:5")
check("one cited line", ok and ev.get("cites") == ["util.c:5"], (ok, why))
ok, why, _e = CF.supports(t, carve, "read_ck", "definition util.c:40")
check("a line outside is refused", not ok and "not inside" in why, why)
ok, why, _e = CF.supports(t, carve, "read_ck", "definition {0}")
check("the value-set form keeps its old meaning", ok and "definition" in why, (ok, why))
ok, why, _e = CF.supports(t, carve, "nothing_here", "definition util.c:5")
check("no definition in the tree", not ok and "no definition" in why, why)

print("\n[the environment's stand-in]")
check("a callee the tree does not define: free over its type, the recorded value admitted",
      "is the environment's" in HC.environment_note(t, carve, "getenv_x", True))
check("a callee the tree defines: no such note", HC.environment_note(t, carve, "read_ck", True) == "")
check("a stub that is not a closure stand-in: no such note", HC.environment_note(t, carve, "getenv_x", False) == "")

print()
if fails:
    print(f"{len(fails)} FAILED: {fails}")
    sys.exit(1)
print("ALL TESTS PASSED")
