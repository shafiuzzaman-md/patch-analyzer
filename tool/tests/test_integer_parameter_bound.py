#!/usr/bin/env python3
"""test_integer_parameter_bound.py -- a symbolic integer parameter of F is bounded by the length rule or states what its callers give it.

In a function like mrb_format_float(f, buf, buf_size, fmt, prec, sign), a buf_size left symbolic over its
whole type exceeds buf's extent. Checked:
  1. arg_pairs pairs buf_size with buf where F takes the cursor's distance from buf off buf_size - 1
     (distance_pairs), on the promoted form and on the -O0 form; not prec, not a distance between two cursors,
     not a distance from another object's pointer, and a pointer that may be either of two parameters pairs none;
  2. `values=any` in a VP_RANGE_PLAN line: no citation, no assume let through, refused where every call site
     passes a constant;
  3. unstated_ranges: the integer arguments that follow the input with neither vp_pair_bound nor a plan line;
  4. both prompts say so.
Part 1 needs clang-14 and opt-14. Ends with ALL TESTS PASSED."""
import os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import evidence as EV                                                        # noqa: E402
import harness_check as hc                                                   # noqa: E402
import materialize                                                           # noqa: E402
import slice as vp_slice                                                     # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:700]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


root = tempfile.mkdtemp(prefix="vp_test_integer_parameter_bound_", dir=os.environ.get("TMPDIR"))

print("[1. distance_pairs]")
FMT = r"""
int fmt(double f, char *buf, unsigned long buf_size, char c, int prec)
{
    char *s = buf;
    int rem = buf_size - 1;
    if (c == 'x')
        *s++ = '-';
    if (f < 0)
        *s++ = '+';
    rem -= (s - buf);
    if (prec > rem)
        prec = rem;
    for (int i = 0; i < prec; i++)
        *s++ = '0';
    *s = 0;
    return s - buf;
}
int two(char *p, char *q, unsigned long n)           /* a distance between two cursors of p */
{
    char *s = p + 1, *t = p + 2;
    if (q[0])
        t++;
    return (int)(n - (t - s));
}
int other(char *p, char *q, unsigned long n)         /* the distance is in q's object */
{
    char *t = q;
    while (*t)
        t++;
    p[0] = 0;
    return (int)(n - (t - q));
}
int either(char *p, char *q, unsigned long n)        /* the cursor may be into either object */
{
    char *t = n > 4 ? p + 1 : q + 1;
    return (int)(n - (t - p));
}
"""
if not (shutil.which("clang-14") and shutil.which("opt-14")):
    print("  SKIPPED: no clang-14 or opt-14")
else:
    c = os.path.join(root, "fmt.c")
    open(c, "w").write(FMT)
    subprocess.run(["clang-14", "-S", "-emit-llvm", "-g", "-O0", "-Wno-everything", c, "-o", c[:-2] + ".ll"], check=True)
    ll = open(c[:-2] + ".ll").read()
    check("the module is promoted (phis in fmt)", " = phi " in vp_slice.ssa_form(ll))
    check("fmt: buf_size is buf's length, prec is not", materialize.arg_pairs(ll, "fmt") == [(1, 2)],
          materialize.arg_pairs(ll, "fmt"))
    check("two: a distance between two cursors pairs nothing", materialize.arg_pairs(ll, "two") == [],
          materialize.arg_pairs(ll, "two"))
    check("other: the distance from q pairs n with q", materialize.arg_pairs(ll, "other") == [(1, 2)],
          materialize.arg_pairs(ll, "other"))
    check("either: a cursor that may be into either object pairs nothing", materialize.arg_pairs(ll, "either") == [],
          materialize.arg_pairs(ll, "either"))
    promote = vp_slice.ssa_form
    vp_slice.ssa_form = lambda text: text
    materialize._PAIRS.clear()
    try:
        check("fmt on the -O0 form (slots)", materialize.arg_pairs(ll, "fmt") == [(1, 2)], materialize.arg_pairs(ll, "fmt"))
    finally:
        vp_slice.ssa_form = promote
        materialize._PAIRS.clear()

print("[2. values=any]")
os.makedirs(os.path.join(root, "src"))
FILES = {
    "src/fmt.c": "int fmt_float(char *buf, int fmt, int prec);\n"
                 "int fmt_float(char *buf, int fmt, int prec)\n"
                 "{\n    return buf[0] + fmt + prec;\n}\n"
                 "int to_str(char *b, int prec)\n{\n"
                 "    return fmt_float(b, 'g', prec);\n}\n",            # 8
    "src/spr.c": "int fmt_float(char *buf, int fmt, int prec);\n"
                 "int spr(char *b, int n)\n{\n"
                 "    return fmt_float(b, 'f', n + 1);\n}\n",           # 4
}
for rel, text in FILES.items():
    open(os.path.join(root, rel), "w").write(text)


class T:
    function = "fmt_float"
    source_file = "src/fmt.c"
    cflags = []

    def source_tree(self):
        return root


t = T()
check("values=any parses", EV._values(" any ") == ("any", None) and EV._values("anything") == (None, None))
f_, recs, ok = EV.check_range_plan(t, "fmt_float", "/* VP_RANGE_PLAN\n * prec (argument 2): values=any; source=src/spr.c:2 */")
check("any for an argument the callers pass a variable: accepted on its cited source, no assume let through",
      not f_ and ok == {} and recs and recs[0]["ok"] and recs[0]["cited_only"] == ["src/spr.c:2"], (f_, recs, ok))
f_, recs, ok = EV.check_range_plan(t, "fmt_float", "/* VP_RANGE_PLAN\n * fmt (argument 1): values=any */")
check("any for an argument every caller passes a constant: refused, the constants named",
      len(f_) == 1 and "102, 103" in f_[0] and ok == {} and not recs[0]["ok"], (f_, recs))
both = ("/* VP_RANGE_PLAN\n * fmt (argument 1): values={'f', 'g'}; callers=src/fmt.c:8, src/spr.c:4\n"
        " * prec (argument 2): values=any; source=src/spr.c:2 */")
f_, recs, ok = EV.check_range_plan(t, "fmt_float", both)
check("a values line beside an any line: the first lets its assume through, the second none",
      not f_ and set(ok) == {1} and len(recs) == 2, (f_, recs, ok))
allow = hc.evidence_allows(ok, set())
check("the lock: an assume over vp_a1 in its values passes, one over vp_a2 does not",
      allow("klee_assume((char)(uintptr_t)vp_a1 == 'f' || (char)(uintptr_t)vp_a1 == 'g')")
      and not allow("klee_assume((int)(uintptr_t)vp_a2 <= 40)"))
f_, _r, _ok = EV.check_range_plan(t, "fmt_float", "/* VP_RANGE_PLAN\n * prec (argument 2): values= */")
check("a line with no values is still refused", len(f_) >= 1 and "states no values" in f_[0], f_)

print("[3. unstated_ranges]")


class Carve:
    d = {"args": [{"index": 0, "kind": "float"}, {"index": 1, "kind": "ptr"}, {"index": 2, "kind": "int"},
                  {"index": 3, "kind": "int"}, {"index": 4, "kind": "int"}, {"index": 5, "kind": "int"}]}


LOCS = {("arg", 0), ("arg", 2), ("arg", 3), ("arg", 4), (0, 7), ("ret", 1, 0), ("front", 0, 8, 1)}
BARE = "int vp_harness_call(void)\n{\n    return f(vp_a0, vp_a1, vp_a2, vp_a3, vp_a4, vp_a5);\n}\n"
PAIR = BARE.replace("    return", "    vp_pair_bound(vp_a1, (unsigned long long)(uintptr_t)vp_a2);   /* vp_domain_rule: "
                    "length of its pointer */\n    return")
PLAN = "/* VP_RANGE_PLAN\n * fmt (argument 3): values={'e', 'f'}; callers=a.c:3\n * prec (argument 4): values=any\n */\n"
check("no bound and no plan: every integer argument that follows the input, the float and the fixed one aside",
      hc.unstated_ranges(Carve, BARE, LOCS) == [2, 3, 4], hc.unstated_ranges(Carve, BARE, LOCS))
check("the length rule's argument needs no line", hc.unstated_ranges(Carve, PAIR, LOCS) == [3, 4])
check("a commented-out vp_pair_bound bounds nothing",
      hc.unstated_ranges(Carve, BARE + "/* vp_pair_bound(vp_a1, (unsigned long long)(uintptr_t)vp_a2); */", LOCS) == [2, 3, 4])
check("a values line and an any line each state their argument", hc.unstated_ranges(Carve, PLAN + PAIR, LOCS) == [])
check("no location follows the input: nothing asked", hc.unstated_ranges(Carve, BARE, set()) == [])

print("[4. the prompts]")
for f in ("loop.py", "synthesize.py"):
    text = open(os.path.join(SRC, "contract_synthesis", f)).read()
    check(f"{f} asks for the line and names values=any",
          "leaves symbolic has such a line" in text and "(argument K): values=any" in text)

shutil.rmtree(root, ignore_errors=True)
print("ALL TESTS PASSED" if not fails else f"{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
