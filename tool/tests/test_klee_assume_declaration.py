#!/usr/bin/env python3
"""test_klee_assume_declaration.py -- a declaration of klee_assume is not an added domain-narrowing assume.

assumes() scans comment-stripped text for \\bklee_assume\\s*\\( and takes the balanced parens, so the
prototype `void klee_assume(uintptr_t cond);` would read as the pseudo-assume "klee_assume(uintptr_t cond)".

The lookback skips a match preceded by a type or storage specifier, which no C call expression can
have. It therefore only ever removes items, and the two shapes that look like a declaration but are a
call must survive: the cast `(void)klee_assume(x)`, and the guard `if (klee_assume) klee_assume(...)`.
Both are pinned here, because adding ')' to the lookback would pass every other
check in this file and silence a genuine narrowing.

Also checked: locked_check quotes up to three rejected assumes, and the four
raw scans in replay_bound_check, stub_check, alloc_stub and stub_plan_check ask assumes(), so the rule
lives in one place.

Pure python, no build. Ends with ALL TESTS PASSED.
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
for d in (SRC, os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"),
          os.path.join(SRC, "differential_analysis")):
    if d not in sys.path:
        sys.path.insert(0, d)

fails = []


def check(name, ok, detail=""):
    print(("PASS  " if ok else "FAIL  ") + name + ("" if ok else "\n        " + str(detail)[:500]))
    if not ok:
        fails.append(name)


import harness_check as HC                                              # noqa: E402

DECL = "void klee_assume(uintptr_t cond);\n"
SETUP = "void vp_harness_setup(void)\n{\n}\n"
RAW = re.compile(r"\bklee_assume\s*\(")


def raw_count(text):
    """What an unfiltered scan finds."""
    return len(RAW.findall(HC._strip_comments(text)))


print("\n[1.] assumes() drops a declaration of the intrinsic and keeps every call")

check("the prototype alone yields no assume", HC.assumes(DECL) == [], HC.assumes(DECL))
check("and the unfiltered scan did find it", raw_count(DECL) == 1, raw_count(DECL))
for d in ("extern void klee_assume(unsigned long);\n",
          "void *klee_assume(int cond);\n",
          "static void klee_assume(uintptr_t);\n",
          "extern inline void klee_assume(unsigned long cond);\n",
          "int klee_assume(int);\n",
          "void\nklee_assume(uintptr_t cond);\n",
          "_Bool klee_assume(int cond);\n"):
    check("a declaration is dropped: " + " ".join(d.split()), HC.assumes(d) == [], HC.assumes(d))

call = "void vp_harness_setup(void)\n{\n    klee_assume(vp_in[0] < 4);\n}\n"
check("a genuine call is kept", HC.assumes(call) == ["klee_assume(vp_in[0] < 4)"], HC.assumes(call))
check("a declaration beside a call leaves only the call",
      HC.assumes(DECL + call) == ["klee_assume(vp_in[0] < 4)"], HC.assumes(DECL + call))
check("the declaration was the one that came first by position",
      HC._strip_comments(DECL + call).index("klee_assume") < HC._strip_comments(DECL + call).rindex("klee_assume"))

print("\n[2.] the two shapes that look like a declaration and are a call")

cast = "void f(void)\n{\n    (void)klee_assume(x < 4);\n}\n"
check("(void)klee_assume(x) is kept", HC.assumes(cast) == ["klee_assume(x < 4)"], HC.assumes(cast))
guard = "void f(void)\n{\n    if (klee_assume) klee_assume(a == 1);\n}\n"
check("the if (klee_assume) guard of a task keeps its call",
      HC.assumes(guard) == ["klee_assume(a == 1)"], HC.assumes(guard))
check("a ')' lookback is not what the filter does: both survive together",
      len(HC.assumes(cast + guard)) == 2, HC.assumes(cast + guard))
other = ("void f(int n)\n{\n    long m = 3;\n    unsigned char *p = vp_in;\n"
         "    if (n) klee_assume(p[0] == m);\n    else klee_assume(n > 0);\n"
         "    while (n) klee_assume(n < 8);\n    do { klee_assume(m); } while (0);\n}\n")
check("a call after a declared local, after else, while and a brace is kept",
      len(HC.assumes(other)) == 4, HC.assumes(other))
check("a macro body's call is kept", HC.assumes("#define VP_A(x) klee_assume(x)\n") ==
      ["klee_assume(x)"], HC.assumes("#define VP_A(x) klee_assume(x)"))

print("\n[3.] the filter only ever removes, never adds or rewrites")

CORPUS = [DECL, call, cast, guard, other, DECL + call + cast + guard, SETUP,
          "", "klee_assume", "klee_assume(", "klee_assume(a < 4", "klee_assume()",
          "/* void klee_assume(int); */\n", "// klee_assume(a < 4);\n",
          "void klee_assume(uintptr_t cond);\nvoid klee_assume(uintptr_t cond);\n",
          "char buf[2]; klee_assume(buf[0] == (char)(0 ? 1 : 2));\n"]
for t in CORPUS:
    got = HC.assumes(t)
    check("no more items than the raw scan found: " + repr(" ".join(t.split()))[:48],
          len(got) <= raw_count(t), (got, raw_count(t)))
    check("every kept item is a call of the intrinsic: " + repr(" ".join(t.split()))[:48],
          all(x.startswith("klee_assume") for x in got), got)

print("\n[4.] hostile inputs")

check("None", HC.assumes(None) == [], HC.assumes(None))
check("the empty text", HC.assumes("") == [], HC.assumes(""))
check("a bare name with no paren", HC.assumes("klee_assume;\n") == [], HC.assumes("klee_assume;"))
check("a name inside a longer identifier", HC.assumes("my_klee_assume2(x);\n") == [],
      HC.assumes("my_klee_assume2(x);"))
check("an unbalanced call does not hang or raise", HC.assumes("klee_assume(a < 4") ==
      ["klee_assume(a < 4"], HC.assumes("klee_assume(a < 4"))
check("a commented-out declaration", HC.assumes("/* void klee_assume(int); */") == [],
      HC.assumes("/* void klee_assume(int); */"))
check("a commented-out call", HC.assumes("// klee_assume(a < 4);") == [],
      HC.assumes("// klee_assume(a < 4);"))
check("alloc_stub(None) still answers", HC.alloc_stub(None) is False, HC.alloc_stub(None))
check("stub_check on two empty texts", HC.stub_check("", "") == [], HC.stub_check("", ""))
check("symbolic_census of a declaring harness counts no assume",
      HC.symbolic_census(DECL + SETUP)["assumes"] == 0, HC.symbolic_census(DECL + SETUP))

print("\n[5.] locked_check: the declaration is no longer a DOMAIN failure")

draft = SETUP
decl_only = DECL + SETUP


def domain(out):
    return [x for x in out if x.startswith("DOMAIN")]


out = HC.locked_check(draft, decl_only, "f")
check("a harness that only declares the intrinsic raises no DOMAIN failure", not domain(out), out)
check("and the prototype's text is quoted nowhere in what it does say",
      not any("uintptr_t cond" in x for x in out), out)

narrowed = DECL + "void vp_harness_setup(void)\n{\n    klee_assume(vp_in[0] == 7);\n}\n"
out = HC.locked_check(draft, narrowed, "f")
check("a genuine added assume beside the declaration is still refused", len(domain(out)) == 1, out)
check("and the message quotes the assume the agent can act on",
      "klee_assume(vp_in[0] == 7)" in domain(out)[0], domain(out))
check("not the prototype", "uintptr_t cond" not in domain(out)[0], domain(out))

check("a declaration the draft already had is not an added assume either",
      not domain(HC.locked_check(decl_only, decl_only, "f")), HC.locked_check(decl_only, decl_only, "f"))
check("a draft assume the agent removes is still allowed (the domain relaxes)",
      not domain(HC.locked_check(narrowed, decl_only, "f")), HC.locked_check(narrowed, decl_only, "f"))
guarded = DECL + "void vp_harness_setup(void)\n{\n    if (klee_assume) klee_assume(vp_in[0] == 7);\n}\n"
check("the guard does not hide a narrowing from the lock",
      any("klee_assume(vp_in[0] == 7)" in x for x in domain(HC.locked_check(draft, guarded, "f"))),
      HC.locked_check(draft, guarded, "f"))

print("\n[6.] locked_check quotes every rejected assume, not the first")

two = ("void vp_harness_setup(void)\n{\n    klee_assume(vp_in[0] == 7);\n"
       "    klee_assume(vp_in[1] < 4);\n    klee_assume(vp_in[2] != 0);\n}\n")
d = domain(HC.locked_check(draft, two, "f"))
check("all three are quoted", len(d) == 1 and all(("vp_in[%d]" % i) in d[0] for i in (0, 1, 2)), d)
# The separator is not free: synthesize.py splits this message on "; " and re-cuts it at
# MAX_ITEMS, so a semicolon here would spend the round's whole item budget on this one finding and
# push the other loop failures into "and N more". Pin the property and the constraint, not the glyph.
check("they are separated so a reader can tell them apart",
      d and d[0].count("klee_assume(") >= 3, d)
check("and not with \"; \", which synthesize.py splits the message on",
      d and "; klee_assume(" not in d[0], d)
four = two.replace("}\n", "    klee_assume(vp_in[3] > 1);\n}\n")
d4 = domain(HC.locked_check(draft, four, "f"))
check("a fourth does not make the message unbounded", d4 and d4[0].count("klee_assume(vp_in") == 3, d4)
check("the rule the agent must follow is still stated",
      d4 and "a constraint is admitted only in one of the checked forms" in d4[0], d4)

print("\n[7.] the four raw scans now ask assumes()")

STUB_HEAD = "int get_len(struct ctx *c)\n{\n"
plain_stub = (STUB_HEAD + "    int vp_h;\n    klee_make_symbolic(&vp_h, sizeof vp_h, \"h\");\n"
              "    return vp_h;\n}\n")
decl_stub = plain_stub.replace(STUB_HEAD, STUB_HEAD + "    void klee_assume(unsigned long cond);\n")
real_stub = plain_stub.replace("    return vp_h;", "    klee_assume(vp_h < 64);\n    return vp_h;")

# stub_check
msg = "narrows its outputs with klee_assume"
check("stub_check does not accuse a stub that only declares the intrinsic",
      not any(msg in x for x in HC.stub_check(draft, draft + decl_stub)), HC.stub_check(draft, draft + decl_stub))
check("stub_check still accuses one that calls it",
      any(msg in x for x in HC.stub_check(draft, draft + real_stub)), HC.stub_check(draft, draft + real_stub))

# alloc_stub
alloc = ("void *new_node(unsigned n)\n{\n    void klee_assume(unsigned long cond);\n"
         "    void *p = malloc(n);\n    return p;\n}\n")
check("alloc_stub recognises an allocator stand-in that declares the intrinsic",
      HC.alloc_stub(alloc) is True, HC.alloc_stub(alloc))
check("and still refuses one that narrows with a call",
      HC.alloc_stub(alloc.replace("void klee_assume(unsigned long cond);",
                                  "klee_assume(n < 64);")) is False)

# replay_bound_check
HEAD = ('static const char vp_rr_names[] = "sc_transmit_apdu";\nstatic unsigned vp_rr_seq[1];\n')


def replay(case):
    return (HEAD + "unsigned long long vp_rr_ret(int c)\n{\n    unsigned k = vp_rr_seq[c]++;\n    switch (c) {\n"
            "    case 0: switch (k) {\n        case 0: {" + case + "}\n        } break;\n    }\n    return 0;\n}\n"
            + SETUP)


r_draft = replay("return 0x0ULL;")
r_decl = replay("void klee_assume(unsigned long cond); unsigned long long r; "
                "klee_make_symbolic(&r, sizeof r, \"r\"); return r;")
r_real = replay("unsigned long long r; klee_make_symbolic(&r, sizeof r, \"r\"); "
                "klee_assume(r < 64); return r;")
check("the replay toy is seen as changed", set(HC.changed_replays(r_draft, r_decl)) == {"sc_transmit_apdu"},
      HC.changed_replays(r_draft, r_decl))
f_decl = HC.replay_bound_check(None, r_draft, r_decl, {})[0]
f_real = HC.replay_bound_check(None, r_draft, r_real, {})[0]
check("replay_bound_check asks no citation of a case that only declares the intrinsic", f_decl == [], f_decl)
check("and still asks one of a case that bounds its result", f_real and "constraint=source" in f_real[0], f_real)

# stub_plan_check
def inf(nm):
    return {"class": "vulnerability", "evidence": ["the length used at f.c:9"]}


def constrains(agent):
    return [x for x in HC.stub_plan_check(None, draft, agent, inf, require_plan=False)
            if "constrains its outputs" in x]


check("stub_plan_check: a declaration alone no longer makes the stub reshaped",
      constrains(draft + decl_stub) == [], constrains(draft + decl_stub))
check("a real call still does", len(constrains(draft + real_stub)) == 1, constrains(draft + real_stub))
check("and a stub that reshapes its return without any assume is untouched by this change",
      len(constrains(draft + plain_stub.replace("return vp_h;", "return vp_h & 0x3f;"))) == 1,
      constrains(draft + plain_stub.replace("return vp_h;", "return vp_h & 0x3f;")))

print("\n%s" % ("ALL TESTS PASSED" if not fails else "%d FAILED: %s" % (len(fails), fails)))
sys.exit(1 if fails else 0)
