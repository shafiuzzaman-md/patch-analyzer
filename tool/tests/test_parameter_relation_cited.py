#!/usr/bin/env python3
"""test_parameter_relation_cited.py -- a relation between two of F's parameters cites a line in the function around every call site.

Checked:
  1. caller_rows: the function around each call site, the callers of a wrapper that passes both on, what each
     passes;
  2. check_relation_plan given F: refused where a caller has no cited line, saying what that call passes; accepted
     with a line in each, which may name what the call passes or be the call; a line elsewhere does not count;
     the record lists the callers; without F, and for the input-bytes form, the check is unchanged;
  3. check_argument_relations: the request lists what each call site passes; a refused line is named as such;
  4. the prompts and the call in harness_check.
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


root = tempfile.mkdtemp(prefix="vp_test_parameter_relation_cited_", dir=os.environ.get("TMPDIR"))
os.makedirs(os.path.join(root, "src"))
FILES = {
    "src/fp.c": "int format_float(double f, char *buf, unsigned long buf_size, char fmt, int prec, char sign)\n"   # 1
                "{\n"
                "    return buf[0] + (int)buf_size + fmt + prec + sign;\n"                                         # 3
                "}\n"
                "int to_str(double f)\n"                                                                           # 5
                "{\n"
                "    char buf[25];\n"                                                                              # 7
                "    int unrelated = 0;\n"                                                                         # 8
                "    return format_float(f, buf, sizeof(buf), 'g', TO_STR_PREC, '\\0') + unrelated;\n"            # 9
                "}\n",
    "src/spr.c": "static int fmt_float(char *buf, unsigned long buf_size, char fmt, int flags, int prec, double f)\n"  # 1
                 "{\n"
                 "    char sign = '\\0';\n"
                 "    if (flags & 2) sign = '+';\n"
                 "    return format_float(f, buf, buf_size, fmt, prec, sign);\n"                                   # 5
                 "}\n"
                 "int spr(const char *p, char *buf, double f)\n"                                                   # 7
                 "{\n"
                 "    int prec = -1, flags = 0;\n"                                                                 # 9
                 "    long need = 0;\n"
                 "    if (*p == '.') { flags |= 1; prec = 0; }\n"
                 "    need += (flags & 1) ? prec : 6;\n"                                                           # 12
                 "    need += 20;\n"
                 "    return fmt_float(buf, need, *p, flags, prec, f);\n"                                          # 14
                 "}\n",
    "src/lit.c": "int gg(char *b, unsigned long sz, int n);\n"
                 "int l1(char *b)\n{\n    return gg(b, 32, 7);\n}\n"                                                 # 4
                 "int l2(char *b, int n)\n{\n    return gg(b, n + 20, n) + gg(b, n + 40, n);\n}\n",                  # 8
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


print("[1. caller_rows]")
rows = EV.caller_rows(t, "format_float", 2, 4)
got = sorted((r["fn"], r["file"], r["line"], r["passes"]) for r in rows)
check("the wrapper's caller and the direct caller, with what each passes",
      got == [("spr", "src/spr.c", 14, ("need", "prec")), ("to_str", "src/fp.c", 9, ("sizeof(buf)", "TO_STR_PREC"))], got)
r = [x for x in rows if x["fn"] == "to_str"][0]
check("the function's lines", (r["first"], r["last"]) == (6, 10), (r["first"], r["last"]))
check("a wrapper that passes only one on is itself the caller",
      sorted((x["fn"], x["line"]) for x in EV.caller_rows(t, "format_float", 2, 5)) == [("fmt_float", 5), ("to_str", 9)],
      EV.caller_rows(t, "format_float", 2, 5))
check("two calls in one function, a literal call", [(x["fn"], x["line"], x["passes"]) for x in EV.caller_rows(t, "gg", 1, 2)]
      == [("l1", 4, ("32", "7")), ("l2", 8, ("n + 20", "n")), ("l2", 8, ("n + 40", "n"))], EV.caller_rows(t, "gg", 1, 2))
check("an argument the call does not have", EV.caller_rows(t, "gg", 1, 9) == [])
check("a function with no call site", EV.caller_rows(t, "to_str", 0, 1) == [])

print("[2. check_relation_plan given F]")
REL = " * buf_size, prec (arguments 2, 4): assume=%s; source=%s\n"
EX = "(long)vp_a2 == 25 || (long)vp_a2 >= (long)vp_a4 + 20"
F = "format_float"
f_, recs, ok = EV.check_relation_plan(t, plan(REL % (EX, "src/spr.c:12, src/spr.c:5")), 8, F)
check("one caller only: refused, naming the other and what it passes",
      len(f_) == 1 and "cites no line in to_str" in f_[0] and "src/fp.c:9" in f_[0] and "`sizeof(buf)` and `TO_STR_PREC`" in f_[0]
      and ok == [] and not recs[0]["ok"], f_)
check("the record lists the callers", sorted((c["function"], c["site"], c["cited"]) for c in recs[0]["callers"])
      == [("spr", "src/spr.c:14", True), ("to_str", "src/fp.c:9", False)], recs[0].get("callers"))
for name, src in (("the line that declares what it passes", "src/spr.c:12, src/spr.c:5, src/fp.c:7"),
                  ("the call itself", "src/spr.c:12, src/spr.c:5, src/fp.c:9")):
    f_, recs, ok = EV.check_relation_plan(t, plan(REL % (EX, src)), 8, F)
    check(f"accepted with {name}", not f_ and ok == [EX] and recs[0]["ok"] and all(c["cited"] for c in recs[0]["callers"]), (f_, recs))
f_, recs, ok = EV.check_relation_plan(t, plan(REL % (EX, "src/spr.c:12, src/spr.c:5, src/fp.c:3")), 8, F)
check("a line in F itself is not the caller", len(f_) == 1 and "cites no line in to_str" in f_[0], f_)
f_, recs, ok = EV.check_relation_plan(t, plan(REL % (EX, "src/spr.c:12, src/spr.c:5, src/fp.c:8")), 8, F)
check("a line of the caller that names nothing passed: refused", any("names neither" in m for m in f_) and ok == [], f_)
f_, recs, ok = EV.check_relation_plan(t, plan(REL % (EX, "src/fp.c:7, src/fp.c:9")), 8, F)
check("the other caller missing: refused, and the names still need a cited line",
      any("cites no line in spr" in m and "`need` and `prec`" in m for m in f_) and any("no cited line names buf_size" in m for m in f_), f_)
f_, recs, ok = EV.check_relation_plan(t, plan(REL % (EX, "src/spr.c:12, src/spr.c:5")), 8)
check("without F: as before", not f_ and ok == [EX] and "callers" not in recs[0], (f_, recs))
G = " * sz, n (arguments 1, 2): assume=%s; source=%s\n"
GX = "(long)vp_a1 >= (long)vp_a2 + 20"
tg = T()
tg.function = "gg"
f_, recs, ok = EV.check_relation_plan(tg, plan(G % (GX, "src/lit.c:1, src/lit.c:8")), 8, "gg")
check("a literal call site: refused once", len(f_) == 1 and "cites no line in l1" in f_[0] and "`32` and `7`" in f_[0], f_)
f_, recs, ok = EV.check_relation_plan(tg, plan(G % (GX, "src/lit.c:1, src/lit.c:8, src/lit.c:4")), 8, "gg")
check("the literal call cited: accepted, two calls in one function by one line", not f_ and ok == [GX]
      and [c["cited"] for c in recs[0]["callers"]] == [True, True, True], (f_, recs))
OLD = " * start, end (input bytes 0-3, 4-7): assume=vp_in[0] <= vp_in[4]; source=src/spr.c:12\n"
a_ = EV.check_relation_plan(t, plan(OLD.replace("start", "prec").replace("end", "need")), 8, F)
b_ = EV.check_relation_plan(t, plan(OLD.replace("start", "prec").replace("end", "need")), 8)
check("the input-bytes form is not asked for callers", a_ == b_ and "callers" not in a_[1][0], a_)

print("[3. check_argument_relations]")


def car(body, code=""):
    text = plan(body) + code
    recs = EV.check_relation_plan(t, text, 8, F)[1]
    return EV.check_argument_relations(t, F, [2, 3, 4, 5], recs, text)


f_ = car("")
check("the request lists what each call site passes",
      len(f_) == 1 and "spr at src/spr.c:14 passes `need` and `prec`" in f_[0]
      and "to_str at src/fp.c:9 passes `sizeof(buf)` and `TO_STR_PREC`" in f_[0]
      and "citing a line in the function around every call site" in f_[0] and "source=src/spr.c:12" in f_[0], f_)
f_ = car(REL % (EX, "src/spr.c:12, src/spr.c:5"), f"void h(void) {{ klee_assume({EX}); }}\n")
check("a line refused for a missing caller does not discharge, and is named as refused",
      len(f_) == 1 and "is refused" in f_[0] and "source=src/spr.c:12" in f_[0], f_)
f_ = car(REL % (EX, "src/spr.c:12, src/spr.c:5, src/fp.c:7"), f"void h(void) {{ klee_assume({EX}); }}\n")
check("discharged with every caller cited", f_ == [], f_)

print("[4. the form]")
for f in ("contract_synthesis/loop.py", "contract_synthesis/synthesize.py"):
    text = open(os.path.join(SRC, f)).read()
    check(f"{f} asks for a line around every call site",
          "citing the computing line and a line in the function around every call site" in text)
text = open(os.path.join(SRC, "contract_synthesis/harness_check.py")).read()
check("harness_check gives the relation check F", "EV.check_relation_plan(target, agent_text, n, fn)" in text)

import shutil                                                                # noqa: E402
shutil.rmtree(root, ignore_errors=True)
if fails:
    print(f"{len(fails)} FAILED: {fails}")
    sys.exit(1)
print("ALL TESTS PASSED")
