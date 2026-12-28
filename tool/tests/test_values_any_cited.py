#!/usr/bin/env python3
"""test_values_any_cited.py -- values=any is a cited statement, and the tool reads what each call site passes.

The example is format_float's fmt, prec and sign: sign is a local set to three literals, fmt is selected by
a switch and the buffer size is computed from prec, so a bare values=any is not taken for them. Checked:
  1. passed: a literal; a local set only to literals; a local also set from a variable, incremented or passed by
     address (undecided); a parameter passed on untouched takes its function's callers' arguments; a parameter the
     function modifies (undecided);
  2. values=any: refused where the tool decides every call site (the values named), refused with no source (the
     call sites described), refused where a cite does not resolve or names nothing a caller passes, accepted on a
     cited line and recorded as resting on it; nothing asked where F has no call site;
  3. a values={...} line: a local's literals are checked against the stated values and are not cited-only;
  4. range_plan parses source=, the DOMAIN message and both prompts name the cited form.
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


root = tempfile.mkdtemp(prefix="vp_test_values_any_cited_", dir=os.environ.get("TMPDIR"))
os.makedirs(os.path.join(root, "src"))
FILES = {
    "src/fp.c": "int format_float(double f, char *buf, unsigned long buf_size, char fmt, int prec, char sign)\n"   # 1
                "{\n"
                "    return buf[0] + (int)buf_size + fmt + prec + sign;\n"
                "}\n"
                "int to_str(double f)\n"                                                                           # 5
                "{\n"
                "    char buf[25];\n"
                "    return format_float(f, buf, sizeof(buf), 'g', PREC, '\\0');\n"                                # 8
                "}\n",
    "src/spr.c": "static int fmt_float(char *buf, unsigned long buf_size, char fmt, int flags, int prec, double f)\n"  # 1
                 "{\n"
                 "    char sign = '\\0';\n"                                                                        # 3
                 "    if (flags & 1) fmt |= 0x80;\n"                                                               # 4
                 "    if (flags & 2) sign = '+';\n"
                 "    if (flags & 4) sign = ' ';   /* sign = flags; */\n"
                 "    return format_float(f, buf, buf_size, fmt, prec, sign);\n"                                   # 7
                 "}\n"
                 "int spr(const char *p, char *buf, double f)\n"                                                   # 9
                 "{\n"
                 "    int prec = 0, flags = 0;\n"
                 "    while (*p >= '0' && *p <= '9') prec = prec * 10 + (*p++ - '0');\n"                           # 12
                 "    switch (*p) {\n"
                 "    case 'f': case 'g':\n"
                 "        return fmt_float(buf, prec + 20, *p, flags, prec, f);\n"                                 # 15
                 "    }\n"
                 "    return 0;\n"
                 "}\n",
    "src/loc.c": "int g(char *b, int v);\n"
                 "int a1(char *b, int n)\n{\n    int k = 4;\n    if (n) k = 8;\n    return g(b, k);\n}\n"            # 6
                 "int a2(char *b, int n)\n{\n    int k = 4;\n    if (n) k = n;\n    return g(b, k);\n}\n"            # 12
                 "int a3(char *b, int n)\n{\n    int k = 4;\n    k++;\n    return g(b, k);\n}\n"                     # 18
                 "int a4(char *b, int n)\n{\n    int k = 4;\n    rd(&k);\n    return g(b, k);\n}\n"                  # 24
                 "int a5(char *b, int k)\n{\n    return g(b, k);\n}\n"                                               # 28
                 "int a6(char *b)\n{\n    return a5(b, 3) + a5(b, 5);\n}\n"                                          # 32
                 "int a7(char *b, int n)\n{\n    int k;\n    k = 2;\n    GET(k);\n    return g(b, k);\n}\n",         # 39
    "src/lone.c": "int h(char *b, int v);\nint lone(char *b, int n)\n{\n    return b[0] + n;\n}\n",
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

print("[1. passed]")
sites = {s["line"]: s for s in EV.call_sites(t, "g")}
check("the call sites of g are found", sorted(sites) == [6, 12, 18, 24, 28, 39], sorted(sites))
p = {ln: EV.passed(t, s, 1, "g") for ln, s in sites.items()}
check("a local set only to literals holds them", p[6]["consts"] == {4, 8} and p[6]["via"] is None, p[6])
check("a local also set from a variable is undecided", p[12]["consts"] is None, p[12])
check("an incremented local is undecided", p[18]["consts"] is None, p[18])
check("a local passed by address is undecided", p[24]["consts"] is None, p[24])
check("a local a macro may set is undecided", p[39]["consts"] is None, p[39])
check("a parameter passed on untouched takes its function's callers' arguments",
      p[28]["consts"] == {3, 5} and p[28]["via"] == "a5" and len(p[28]["up"]) == 2, p[28])
fs = {s["line"]: s for s in EV.call_sites(t, "format_float")}
check("the call sites of format_float are found", sorted(fs) == [7, 8], sorted(fs))
sign = EV.passed(t, fs[7], 5, "format_float")
fmt = EV.passed(t, fs[7], 3, "format_float")
prec = EV.passed(t, fs[7], 4, "format_float")
check("sign: a local set to three literals (a commented assignment is not read)", sign["consts"] == {0, 32, 43}, sign)
check("fmt: a parameter the function modifies is undecided, its callers' argument named",
      fmt["consts"] is None and fmt["via"] == "fmt_float" and "p" in fmt["names"], fmt)
check("prec: a parameter passed on, its caller passes a variable", prec["consts"] is None and "prec" in prec["names"]
      and prec["up"] and prec["up"][0][1]["expr"] == "prec", prec)
check("a literal argument", EV.passed(t, fs[8], 3, "format_float")["consts"] == {103})
check("a macro argument is undecided", EV.passed(t, fs[8], 4, "format_float")["consts"] is None)

print("[2. values=any]")
plan = lambda body: "/* VP_RANGE_PLAN\n" + body + " */"                      # noqa: E731
f_, recs, ok = EV.check_range_plan(t, "format_float", plan(" * sign (argument 5): values=any; source=src/spr.c:7\n"))
check("any for sign: refused, every call site decided, the values named",
      len(f_) == 1 and "0, 32, 43" in f_[0] and "a local set only to" in f_[0] and not recs[0]["ok"]
      and recs[0]["cited_only"] == [], (f_, recs))
f_, recs, ok = EV.check_range_plan(t, "format_float", plan(" * prec (argument 4): values=any\n"))
check("any for prec with no source: refused, the call sites described",
      len(f_) == 1 and "cites no source" in f_[0] and "a parameter of fmt_float" in f_[0]
      and "src/spr.c:15 passes it `prec`" in f_[0] and "relation" in f_[0] and not recs[0]["ok"], (f_, recs))
f_, recs, ok = EV.check_range_plan(t, "format_float", plan(" * prec (argument 4): values=any; source=src/spr.c:99\n"))
check("any with a cite that does not resolve: refused", len(f_) == 1 and "does not resolve" in f_[0], f_)
f_, recs, ok = EV.check_range_plan(t, "format_float", plan(" * prec (argument 4): values=any; source=src/spr.c:13\n"))
check("any with a cite that names nothing a caller passes: refused",
      len(f_) == 1 and "no cited line shows where" in f_[0] and not recs[0]["ok"], f_)
f_, recs, ok = EV.check_range_plan(t, "format_float", plan(" * prec (argument 4): values=any; source=src/spr.c:12\n"))
check("any for prec citing where the input sets it: accepted, recorded as resting on the cite, no assume let through",
      not f_ and ok == {} and recs[0]["ok"] and recs[0]["cited_only"] == ["src/spr.c:12"]
      and recs[0]["values"] == ["any", None] and recs[0]["sites"][0]["text"].startswith("while"), (f_, recs, ok))
t.function = "h"
f_, recs, ok = EV.check_range_plan(t, "h", plan(" * v (argument 1): values=any\n"))
check("any where F has no call site in the tree: nothing asked", not f_ and recs[0]["ok"], (f_, recs))
t.function = "format_float"

print("[3. values={...}]")
f_, recs, ok = EV.check_range_plan(
    t, "format_float", plan(" * sign (argument 5): values={0, '+', ' '}; callers=src/spr.c:7, src/fp.c:8\n"))
check("sign in its three values: accepted, the local's literals checked, not cited-only",
      not f_ and set(ok) == {5} and recs[0]["cited_only"] == []
      and [r.get("consts") for r in recs[0]["sites"] if r["literal"] is None] == [[0, 32, 43]], (f_, recs))
f_, recs, ok = EV.check_range_plan(
    t, "format_float", plan(" * sign (argument 5): values={0, '+'}; callers=src/spr.c:7, src/fp.c:8\n"))
check("sign with a value left out: refused", len(f_) == 1 and "outside the stated values" in f_[0] and ok == {}, f_)
f_, recs, ok = EV.check_range_plan(
    t, "format_float", plan(" * fmt (argument 3): values={'f', 'g', 230, 231}; callers=src/spr.c:7, src/fp.c:8\n"))
check("fmt: the modified parameter stays cited-only", not f_ and recs[0]["cited_only"] == ["src/spr.c:7"], (f_, recs))

print("[4. the form]")
rp = EV.range_plan(plan(" * prec (argument 4): values=any; source=src/spr.c:12, src/spr.c:15\n"))
check("range_plan parses source=", rp[4]["source"] == [("src/spr.c", "12"), ("src/spr.c", "15")] and rp[4]["callers"] == [], rp)
for f in ("contract_synthesis/loop.py", "contract_synthesis/synthesize.py"):
    text = open(os.path.join(SRC, f)).read()
    check(f"{f} names the cited form and the relation",
          "(argument K): values=any; source=<file:line>" in text and "leaves symbolic has such a line" in text
          and "computes one argument from another" in text and "with no callers and no klee_assume" not in text)
text = open(os.path.join(SRC, "contract_synthesis/harness_check.py")).read()
check("the DOMAIN message names the cited form", "values=any; source=<file:line>" in text
      and "where the callers bound it by nothing" not in text)

import shutil                                                                # noqa: E402
shutil.rmtree(root, ignore_errors=True)
if fails:
    print(f"{len(fails)} FAILED: {fails}")
    sys.exit(1)
print("ALL TESTS PASSED")
