#!/usr/bin/env python3
"""test_argument_relation_stated.py -- a caller that computes one argument from another states their relation.

Checked:
  1. computed_from: an assignment to the passed variable that names the other argument, in the function around
     the call or one hop up through a wrapper; the call's own expression; comparisons and unrelated arguments are
     not one;
  2. the relation line between two parameters: parsed, accepted on cited lines, its expression allowed as a
     klee_assume; refused where it reads another parameter, the input, another name, or cites nothing that names
     the two; the input-bytes form is still read;
  3. check_argument_relations: a computed pair with no relation line, with one that does not cite the computing
     line, with no klee_assume in the code, and discharged; independent pairs ask nothing;
  4. values=any: the call that passes the value is not a citation of where it is set;
  5. the prompts and the refusal name the form.
Ends with ALL TESTS PASSED."""
import os, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import evidence as EV                                                        # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:900]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


root = tempfile.mkdtemp(prefix="vp_test_argument_relation_stated_", dir=os.environ.get("TMPDIR"))
os.makedirs(os.path.join(root, "src"))
FILES = {
    "src/fp.c": "int format_float(double f, char *buf, unsigned long buf_size, char fmt, int prec, char sign)\n"   # 1
                "{\n"
                "    return buf[0] + (int)buf_size + fmt + prec + sign;\n"
                "}\n"
                "int to_str(double f)\n"                                                                           # 5
                "{\n"
                "    char buf[25];\n"
                "    return format_float(f, buf, sizeof(buf), 'g', 14, '\\0');\n"                                  # 8
                "}\n",
    "src/spr.c": "static int fmt_float(char *buf, unsigned long buf_size, char fmt, int flags, int prec, double f)\n"  # 1
                 "{\n"
                 "    char sign = '\\0';\n"
                 "    if (flags & 2) sign = '+';\n"
                 "    return format_float(f, buf, buf_size, fmt, prec, sign);\n"                                   # 5
                 "}\n"
                 "int spr(const char *p, char *buf, double f)\n"                                                   # 7
                 "{\n"
                 "    int prec = -1, flags = 0, width = 0;\n"
                 "    long need = 6;\n"                                                                            # 10
                 "    if (*p == '.') { flags |= 1; prec = 0; }\n"
                 "    while (*p >= '0' && *p <= '9') prec = prec * 10 + (*p++ - '0');\n"                           # 12
                 "    need = 0;\n"
                 "    if (need > MAX - prec) return -1;\n"                                                         # 14
                 "    need += (flags & 1) ? prec : 6;      /* need = prec; */\n"                                   # 15
                 "    if (need < width) need = width;\n"
                 "    need += 20;\n"                                                                               # 17
                 "    return fmt_float(buf, need, *p, flags, prec, f);\n"                                          # 18
                 "}\n",
    "src/dir.c": "int gg(char *b, unsigned long sz, int n, int m);\n"
                 "int d1(char *b, int n)\n{\n    return gg(b, n + 20, n, 0);\n}\n"                                   # 4
                 "int d2(char *b, int n, int m)\n{\n    unsigned long sz;\n    sz = n * 2;\n"                        # 9
                 "    return gg(b, sz, n, m);\n}\n"                                                                  # 10
                 "int d3(char *b, int n, int m)\n{\n    unsigned long sz = 64;\n    if (sz == n || sz <= n) return 0;\n"
                 "    return gg(b, sz, n, m);\n}\n",                                                                 # 16
}
for rel, text in FILES.items():
    open(os.path.join(root, rel), "w").write(text)


class T:
    function = "format_float"
    source_file = "src/fp.c"
    cflags = []

    def source_tree(self):
        return root


t = T()


def plan(body):
    return "/* VP_RANGE_PLAN\n" + body + " */\nint main(void) { return 0; }\n"


print("[1. computed_from]")
ss = {(s["file"], s["line"]): s for s in EV.call_sites(t, "format_float")}
w = ss[("src/spr.c", 5)]
d = EV.computed_from(t, w, 2, 4)
check("through the wrapper: the size is set from prec", [x["cite"] for x in d] == ["src/spr.c:15"]
      and "need +=" in d[0]["text"], d)
check("prec is not set from the size", EV.computed_from(t, w, 4, 2) == [])
check("fmt and prec are independent", EV.computed_from(t, w, 3, 4) == [] and EV.computed_from(t, w, 4, 3) == [])
check("a literal is no source", EV.computed_from(t, ss[("src/fp.c", 8)], 2, 4) == []
      and EV.computed_from(t, ss[("src/fp.c", 8)], 4, 2) == [])
gs = {s["line"]: s for s in EV.call_sites(t, "gg")}
check("the call sites of gg", sorted(gs) == [4, 10, 16], sorted(gs))
check("the call's own expression", [x["cite"] for x in EV.computed_from(t, gs[4], 1, 2)] == ["src/dir.c:4"])
check("an assignment in the caller", [x["cite"] for x in EV.computed_from(t, gs[10], 1, 2)] == ["src/dir.c:9"]
      and EV.computed_from(t, gs[10], 1, 3) == [], EV.computed_from(t, gs[10], 1, 2))
check("a comparison is not one", EV.computed_from(t, gs[16], 1, 2) == [], EV.computed_from(t, gs[16], 1, 2))
check("an argument the call does not have", EV.computed_from(t, gs[4], 1, 9) == [])

print("[2. the relation line between two parameters]")
REL = " * buf_size, prec (arguments 2, 4): assume=%s; source=%s\n"
EX = "(long)vp_a2 == 25 || (long)vp_a2 >= (long)vp_a4 + 20"
rp = EV.relation_plan(plan(REL % (EX, "src/spr.c:15, src/spr.c:5")))
check("parsed", len(rp) == 1 and rp[0]["names"] == ("buf_size", "prec") and rp[0]["args"] == (2, 4)
      and rp[0]["assume"] == EX and rp[0]["source"] == [("src/spr.c", "15"), ("src/spr.c", "5")], rp)
f_, recs, ok = EV.check_relation_plan(t, plan(REL % (EX, "src/spr.c:15, src/spr.c:5")), 8)
check("accepted on cited lines", not f_ and ok == [EX] and recs[0]["arguments"] == [2, 4] and recs[0]["ok"]
      and recs[0]["cited_only"] == ["src/spr.c:15", "src/spr.c:5"] and "input_bytes" not in recs[0], (f_, recs))
for name, ex, src, want in (
        ("another parameter", "vp_a2 >= vp_a4 + vp_a3", "src/spr.c:15, src/spr.c:5", "reads vp_a2 and vp_a4 and no other"),
        ("one parameter only", "vp_a2 >= 26", "src/spr.c:15, src/spr.c:5", "reads vp_a2 and vp_a4"),
        ("the input", "vp_a2 >= vp_a4 + vp_in[0]", "src/spr.c:15, src/spr.c:5", "reads vp_in"),
        ("another name", "vp_a2 >= vp_a4 + need", "src/spr.c:15, src/spr.c:5", "reads need"),
        ("no source", EX, "", "no file:line is cited"),
        ("a cite naming neither", EX, "src/spr.c:15, src/spr.c:5, src/spr.c:17", "names neither"),
        ("a name on no cited line", EX, "src/spr.c:15", "no cited line names buf_size")):
    f_, recs, ok = EV.check_relation_plan(t, plan(REL % (ex, src)), 8)
    check(f"refused: {name}", f_ and any(want in m for m in f_) and ok == [] and not recs[0]["ok"], f_)
f_, recs, ok = EV.check_relation_plan(t, plan(" * prec, prec (arguments 4, 4): assume=vp_a4 >= 0; source=src/spr.c:15\n"), 8)
check("refused: one parameter twice", any("two parameters" in m for m in f_) and ok == [], f_)
OLD = " * start, end (input bytes 0-3, 4-7): assume=vp_in[0] <= vp_in[4]; source=src/spr.c:15\n"
rp = EV.relation_plan(plan(OLD))
check("the input-bytes form reads as before", len(rp) == 1 and rp[0]["bytes"] == ((0, 3), (4, 7)) and not rp[0].get("args"), rp)
check("both forms in one block", [bool(e.get("args")) for e in EV.relation_plan(plan(OLD + REL % (EX, "src/spr.c:15")))] == [False, True])
import harness_check as hc                                                   # noqa: E402
allow = hc.evidence_allows({}, set(), [EX])
check("its klee_assume is allowed, another is not", allow(f"klee_assume({EX})") and not allow("klee_assume(vp_a2 >= vp_a4)"))

print("[3. check_argument_relations]")


def car(body, code="", args=(2, 3, 4, 5)):
    text = plan(body) + code
    recs = EV.check_relation_plan(t, text, 8)[1]
    return EV.check_argument_relations(t, "format_float", list(args), recs, text)


f_ = car("")
check("no relation line: asked, with the computing line and the form",
      len(f_) == 1 and "arguments 2 and 4" in f_[0] and "src/spr.c:15" in f_[0]
      and "(arguments 2, 4): assume=<expression over vp_a2, vp_a4" in f_[0], f_)
f_ = car(REL % (EX, "src/spr.c:12, src/spr.c:5"), f"void h(void) {{ klee_assume({EX}); }}\n")
check("a relation that does not cite the computing line: asked", len(f_) == 1 and "source=src/spr.c:15" in f_[0], f_)
f_ = car(REL % (EX, "src/spr.c:15, src/spr.c:5"))
check("accepted line, no klee_assume: asked for it", len(f_) == 1 and "needs its klee_assume" in f_[0], f_)
f_ = car(REL % (EX, "src/spr.c:15, src/spr.c:5"), f"/* klee_assume({EX}); */\n")
check("a klee_assume in a comment is none", len(f_) == 1 and "needs its klee_assume" in f_[0], f_)
f_ = car(REL % (EX, "src/spr.c:15, src/spr.c:5"), f"void h(void) {{\n    klee_assume( {EX} );\n}}\n")
check("discharged", f_ == [], f_)
f_ = car(" * prec, buf_size (arguments 4, 2): assume=(long)vp_a4 + 20 <= (long)vp_a2; source=src/spr.c:15, src/spr.c:5\n",
         "void h(void) { klee_assume((long)vp_a4 + 20 <= (long)vp_a2); }\n")
check("discharged in the other order", f_ == [], f_)
f_ = car(REL % ("vp_a2 >= vp_a4 + need", "src/spr.c:15, src/spr.c:5"), "void h(void) { klee_assume(vp_a2 >= vp_a4 + need); }\n")
check("a refused line does not discharge", len(f_) == 1, f_)
check("independent parameters ask nothing", car("", args=(3, 4, 5)) == [] and car("", args=(2, 3, 5)) == [] and car("", args=(4,)) == [])
check("a function with no call site asks nothing", EV.check_argument_relations(t, "to_str", [0, 1], [], "") == [])
f_ = EV.check_argument_relations(t, "gg", [1, 2, 3], [], "")
check("several callers: one request per pair", len(f_) == 1 and "arguments 1 and 2" in f_[0] and "src/dir.c:4" in f_[0]
      and "src/dir.c:9" in f_[0], f_)

print("[4. values=any cites where the value is set]")
ANY = " * prec (argument 4): values=any; source=%s\n"
f_, recs, ok = EV.check_range_plan(t, "format_float", plan(ANY % "src/spr.c:5"))
check("the call of F: refused", len(f_) == 1 and "no cited line shows where" in f_[0] and "the call that passes it does not" in f_[0], f_)
f_, recs, ok = EV.check_range_plan(t, "format_float", plan(ANY % "src/spr.c:5, src/spr.c:18"))
check("the wrapper's call too: refused", len(f_) == 1 and "no cited line shows where" in f_[0], f_)
f_, recs, ok = EV.check_range_plan(t, "format_float", plan(ANY % "src/spr.c:5, src/spr.c:12"))
check("with the line that sets it: accepted", not f_ and recs[0]["ok"] and recs[0]["cited_only"] == ["src/spr.c:5", "src/spr.c:12"], (f_, recs))
f_, recs, ok = EV.check_range_plan(t, "format_float", plan(" * buf_size (argument 2): values=any; source=src/fp.c:8, src/spr.c:18\n"))
check("the size, by its calls: refused", len(f_) == 1 and "no cited line shows where" in f_[0], f_)
f_, recs, ok = EV.check_range_plan(t, "format_float", plan(" * buf_size (argument 2): values=any; source=src/spr.c:15\n"))
check("the size, by the line that computes it: accepted", not f_ and recs[0]["ok"], f_)

print("[5. the form]")
for f in ("contract_synthesis/loop.py", "contract_synthesis/synthesize.py"):
    text = open(os.path.join(SRC, f)).read()
    check(f"{f} names the relation between two parameters",
          "<nameA>, <nameB> (arguments I, J): assume=<expression over vp_aI, vp_aJ and constants>" in text
          and "citing the lines that set it" in text and "computes one argument from another" in text
          and "over the two arguments' input bytes" not in text)
text = open(os.path.join(SRC, "contract_synthesis/harness_check.py")).read()
check("the refusals name it", "(arguments I, J): assume=<expression over vp_aI, vp_aJ>" in text
      and "not the call that passes it" in text and "EV.check_argument_relations(" in text)

import shutil                                                                # noqa: E402
shutil.rmtree(root, ignore_errors=True)
if fails:
    print(f"{len(fails)} FAILED: {fails}")
    sys.exit(1)
print("ALL TESTS PASSED")
