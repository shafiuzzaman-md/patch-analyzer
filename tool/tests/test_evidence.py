#!/usr/bin/env python3
"""The program source an agent cites for a bound on a symbolic value (contract_synthesis/evidence.py, harness_check:
replay_formula_check, replay_bound_check, evidence_allows: the agent verifies a bound the way
a reader would, and the tool checks the citation).

A toy tree: fmt.c defines fmt_float(char *buf, int fmt) and calls it with 'g'; spr.c calls it with a variable and
with 'f' | 0x80; apdu.c lowers apdu->resplen only. Checked: the call sites of fmt_float (its definition and its
prototype left out), literal arguments, a VP_RANGE_PLAN that cites every caller (and one that leaves one out, cites a
line that is no call, or states values a literal argument lies outside), a source citation for a replayed result's
bound, a replayed result computed from the domain's bytes refused, a byte copied
as it is accepted, and the domain lock letting through only an assume the evidence covers. Ends with ALL TESTS PASSED.
"""
import os, shutil, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import evidence as EV                                                        # noqa: E402
import harness_check as hc                                                   # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:700]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


root = tempfile.mkdtemp(prefix="vp_test_evidence_", dir=os.environ.get("TMPDIR"))
os.makedirs(os.path.join(root, "src"))
os.makedirs(os.path.join(root, "test"))
FILES = {
    "src/fmt.c": "int fmt_float(char *buf, int fmt);\n"            # 1 prototype
                 "int fmt_float(char *buf, int fmt)\n"              # 2 definition
                 "{\n    return buf[0] + fmt;\n}\n"                 # 3-5
                 "int to_str(char *b)\n{\n"                         # 6-7
                 "    return fmt_float(b, 'g');\n}\n",              # 8 a literal caller
    "src/spr.c": "int fmt_float(char *buf, int fmt);\n"             # 1 prototype
                 "int spr(char *b, const char *p)\n{\n"             # 2-3
                 "    int n = fmt_float(b, *p);   /* fmt_float(x, 1) in a comment */\n"   # 4 a variable caller
                 "    n += fmt_float(b, 'f' | 0x80);\n"            # 5 a literal under | 0x80
                 "    return n;\n}\n",
    "src/apdu.c": "void set_resp(struct apdu *apdu, unsigned long len)\n{\n"   # 1-2
                  "    if (len <= apdu->resplen)\n"                 # 3
                  "        apdu->resplen = len;\n}\n",              # 4
    "test/t.c": "int t(void) { return fmt_float(0, 'z'); }\n",     # a test directory: not the program's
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
print("[call sites and literals]")
sites = EV.call_sites(t, "fmt_float")
got = sorted((s["file"], s["line"], s["args"][1]) for s in sites)
check("the three calls of fmt_float, its definition, prototypes, the comment and the test directory aside",
      got == [("src/fmt.c", 8, "'g'"), ("src/spr.c", 4, "*p"), ("src/spr.c", 5, "'f' | 0x80")], got)
check("literals: 'g', 'f' | 0x80, 0x65, a variable", [EV.literal(x) for x in ("'g'", "'f' | 0x80", "0x65", "*p")]
      == [103, 230, 101, None])

print("[a range plan for fmt (argument 1)]")
VALS = "values={'e', 'E', 'f', 'g', 'G', 'e'|0x80, 'f'|0x80, 'g'|0x80}"
full = f"/* VP_RANGE_PLAN\n * fmt (argument 1): {VALS}; callers=src/fmt.c:8, spr.c:4, spr.c:5 */"
f_, recs, ok = EV.check_range_plan(t, "fmt_float", full)
check("every caller cited, the literal ones inside the values: it holds", not f_ and 1 in ok, (f_, recs))
check("the variable caller is recorded as cited, not proved", recs and recs[0]["cited_only"] == ["src/spr.c:4"], recs)
f_, _r, ok = EV.check_range_plan(t, "fmt_float", full.replace(", spr.c:5", ""))
check("leaving out a caller fails, naming it", f_ and "spr.c:5" in f_[0] and not ok, f_)
f_, _r, _ok = EV.check_range_plan(t, "fmt_float", full.replace("spr.c:5", "spr.c:5, spr.c:6"))
check("citing a line with no call fails", any("no call of fmt_float" in m for m in f_), f_)
f_, _r, _ok = EV.check_range_plan(t, "fmt_float", full.replace("'g'|0x80}", "'g'|0x80}").replace("'g', ", ""))
check("values that leave out a literal argument ('g') fail", any("outside the stated values" in m for m in f_), f_)

print("[a source citation]")
good, why, cites = EV.check_source_cites(t, [("apdu.c", "4")], "apdu->resplen")
check("apdu.c:4 names resplen", good and cites[0]["cite"] == "src/apdu.c:4", why)
good, why, _c = EV.check_source_cites(t, [("apdu.c", "1")], "apdu->resplen")
check("apdu.c:1 does not name it", not good and "does not name resplen" in why, why)
good, why, _c = EV.check_source_cites(t, [("apdu.c", "99")], "resplen")
check("a line past the file's end does not resolve", not good, why)

print("[a replayed call's result]")
HEAD = ('const char vp_rr_names[] = "sc_format_apdu,sc_transmit_apdu";\n'
        "unsigned char vp_b0, vp_b1;\n"
        "void vp_harness_setup(void) { unsigned char *vp_in = vp_input(); vp_b0 = vp_in[0]; vp_b1 = vp_in[1]; }\n")


def harness(ret_body, out_body="", plan=""):
    return (plan + HEAD +
            "unsigned long long vp_rr_ret(int c)\n{\n    unsigned k = vp_rr_seq[c]++;\n    switch (c) {\n"
            "    case 0: switch (k) {  /* sc_format_apdu */\n        case 0: return 0x0ULL;\n        } break;\n"
            "    case 1: switch (k) {  /* sc_transmit_apdu */\n        case 0: {" + ret_body + "}\n        } break;\n"
            "    }\n    return 0;\n}\n"
            "void vp_rr_out(int c, int a, void *p)\n{\n    unsigned k = vp_rr_seq[c];\n    switch (c) {\n"
            "    case 1: switch (k) {\n        case 0: {" + out_body + "}\n        } break;\n    }\n}\n")


draft = harness("return 0x0ULL;")
formula = harness("unsigned vp_h; if (vp_b1 == 0) vp_h = 32767u - (unsigned)vp_b0; else vp_h = vp_b0; return vp_h;")
check("a result computed from the domain's bytes is refused",
      any("computes its result from the domain's bytes" in m for m in hc.replay_formula_check(draft, formula)),
      hc.replay_formula_check(draft, formula))
copy = harness("return (unsigned long long)vp_b0;")
check("a domain byte returned as it is passes", not hc.replay_formula_check(draft, copy), hc.replay_formula_check(draft, copy))
sym = harness("unsigned long long r; klee_make_symbolic(&r, sizeof r, \"r\"); return r;",
              "unsigned short h; klee_make_symbolic(&h, sizeof h, \"h\"); unsigned short was; memcpy(&was, (char *)p + 48, 2); "
              "klee_assume(h <= was); memcpy((char *)p + 48, &h, 2);")
check("a fresh symbolic result passes the formula check", not hc.replay_formula_check(draft, sym),
      hc.replay_formula_check(draft, sym))
f_, _r, ok = hc.replay_bound_check(t, draft, sym, hc.stub_plan(sym))
check("its klee_assume without a cited bound is refused", f_ and "constraint=source" in f_[0] and not ok, f_)
PLAN = ("/* VP_STUB_PLAN\n * sc_transmit_apdu: influences=vulnerability; preserves=symbolic; "
        "constraint=source apdu.c:4; bound=apdu->resplen <= its value before the call; writes=apdu */\n")
cited = PLAN + sym
f_, recs, ok = hc.replay_bound_check(t, draft, cited, hc.stub_plan(cited))
check("with constraint=source apdu.c:4 and bound=apdu->resplen it holds", not f_ and ok == {"sc_transmit_apdu"},
      (f_, recs))
covered = {x for nm in ok for x in hc.assumes(hc.changed_replays(draft, cited)[nm])}
allow = hc.evidence_allows({}, covered)
lock = hc.locked_check(draft, cited, "F", allowed_assume=allow)
check("the domain lock lets the cited bound through", not [m for m in lock if m.startswith("DOMAIN")], lock)
lock = hc.locked_check(draft, sym, "F", allowed_assume=hc.evidence_allows({}, set()))
check("and refuses it uncited", any(m.startswith("DOMAIN") for m in lock), lock)

print("[an assume over one of F's parameters]")
allow = hc.evidence_allows({1: ("set", {101, 69, 102, 103, 71, 229, 230, 231})}, set())
check("an assume over vp_a1 alone, its values among the stated ones",
      allow("klee_assume(vp_a1 == 'e' | vp_a1 == 'f' | vp_a1 == 'g')"))
check("not one with a value outside them", not allow("klee_assume(vp_a1 == 'e' | vp_a1 == 'z')"))
check("not one over another location", not allow("klee_assume(vp_a1 == 'e' | vp_in[0] == 1)"))
check("not one over an argument with no plan", not allow("klee_assume(vp_a2 == 'e')"))

shutil.rmtree(root, ignore_errors=True)
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
