#!/usr/bin/env python3
"""The agent's harness keeps the draft's length and count bounds, and a candidate that turns a macro of the
program's file into a function is spliced so the program still compiles and no line of F moves (here
pe->data_size is bounded at the 1954 bytes of pe->data, and the candidate replaces the macro available_space).
The C checks need a compiler. Ends with ALL TESTS PASSED."""
import os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
import harness_check as HC                       # noqa: E402
import capture                                   # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:700]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


BOUND = ("    { uint64_t vp_c = 0; memcpy(&vp_c, (char *)vp_r1 + 8, 2); klee_assume(vp_c <= 1954ULL); } "
         "/* vp_domain_rule: length bound */\n")
COUNT = BOUND.replace("+ 8, 2", "+ 16, 4").replace("1954ULL", "7ULL").replace("length bound", "count bound")
HEAD = ("#include <stdint.h>\n#include <string.h>\nint F(unsigned char *p);\nvoid vp_harness_call(void) {\n"
        "    unsigned char *vp_r1 = (unsigned char *)vp_region(1);\n"
        "    unsigned char *vp_in = (unsigned char *)vp_input();\n"
        "    vp_r1[8] = vp_in[0];\n    vp_r1[9] = vp_in[1];\n")
TAIL = "    F(vp_r1);\n}\n"
DRAFT = HEAD + BOUND + TAIL
check("the draft passes its own lock", HC.locked_check(DRAFT, DRAFT, "F") == [], HC.locked_check(DRAFT, DRAFT, "F"))
check("no bound is dropped where the agent keeps the line, comment or not",
      HC.dropped_extent_bounds(DRAFT, DRAFT.replace("/* vp_domain_rule: length bound */", "")) == [])
out = HC.locked_check(DRAFT, HEAD + TAIL, "F")
check("a harness without the draft's length bound is refused", any("C3" in x and "1954ULL" in x for x in out), out)
out = HC.locked_check(DRAFT, HEAD + BOUND.replace("1954ULL", "1970ULL") + TAIL, "F")
check("a widened length bound is refused", any("C3" in x and "1954ULL" in x for x in out), out)
out = HC.locked_check(HEAD + BOUND + COUNT + TAIL, HEAD + BOUND + TAIL, "F")
check("a dropped count bound is refused, the kept length bound is not named",
      sum("C3: the draft's bound" in x for x in out) == 1 and any("7ULL" in x for x in out), out)
check("a draft with no bound asks for none", HC.dropped_extent_bounds(HEAD + TAIL, HEAD + TAIL) == [])
OTHER = "    klee_assume(vp_in[0] != 0); /* vp_domain_rule: scan terminator kept */\n"
check("another domain rule may still be relaxed away",
      not any("the draft's bound" in x for x in HC.locked_check(HEAD + OTHER + TAIL, HEAD + TAIL, "F")))

# the program's file: a macro, a macro that uses it, a function before F that uses it, F
PROG = r'''#include <stdio.h>
#include <stddef.h>
typedef struct { unsigned char *data; size_t data_size; } PE;

#define available_space(pe, pointer) \
    ((pe)->data + (pe)->data_size - (unsigned char *)(pointer))

#define fits_in_pe(pe, pointer, size) \
    ((size_t)(size) <= (size_t)available_space(pe, pointer))

static int early(PE *pe, unsigned char *p) { return fits_in_pe(pe, p, 2); }

int F(PE *pe, unsigned char *p)
{
    printf("line %d\n", __LINE__);
    return fits_in_pe(pe, p, 2) + 2 * early(pe, p);
}

int main(void)
{
    unsigned char buf[16];
    PE pe = { buf + 8, 4 };
    printf("fits %d\n", F(&pe, buf));
    printf("main %d\n", __LINE__);
    return 0;
}
'''
FUNC = '''static size_t available_space(PE *pe, void *pointer)
{
    if ((unsigned char *)pointer < pe->data || (unsigned char *)pointer >= pe->data + pe->data_size)
        return 0;
    return pe->data + pe->data_size - (unsigned char *)pointer;
}
'''
MACRO = PROG[PROG.index("#define available_space"):PROG.index("#define fits_in_pe")]
CAND = PROG.replace(MACRO, FUNC + "\n")
added = capture.candidate_added(PROG, CAND, "F")
check("the function named after the macro is one the candidate adds", [n for n, _p, _d in added] == ["available_space"], added)
sp = capture.splice_candidate(PROG, CAND, "F")
check("the splice undefines the macro before the prototype and before the definition",
      sp and sp.count("#undef available_space\n") == 2
      and sp.index("#undef available_space") < sp.index("static size_t available_space(PE *pe, void *pointer);"), sp)
check("the prototype follows the macro's definition, ahead of the function before F",
      sp and sp.index("static size_t available_space(PE *pe, void *pointer);") < sp.index("static int early"))

cc = shutil.which("clang-14") or shutil.which("clang") or shutil.which("gcc") or shutil.which("cc")
check("a C compiler is at hand", bool(cc))


def run(text):
    tmp = tempfile.mkdtemp(prefix="vp_harness_keeps_draft_bounds_")
    try:
        with open(os.path.join(tmp, "t.c"), "w") as fh:
            fh.write(text)
        b = subprocess.run([cc, "-w", "-o", os.path.join(tmp, "t"), os.path.join(tmp, "t.c")], capture_output=True, text=True)
        if b.returncode:
            return "BUILD: " + b.stderr[:500]
        return subprocess.run([os.path.join(tmp, "t")], capture_output=True, text=True).stdout
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if cc and sp:
    base = run(PROG)
    check("the program prints F's line and the macro's answer", "line 15" in base and "fits 3" in base, base)
    got = run(sp)
    check("the spliced program builds", not got.startswith("BUILD"), got)
    check("F and main keep their lines", "line 15" in got and "main 24" in got, got)
    check("F and the function before it call the candidate's function", "fits 0" in got, got)

    # the macro inside a conditional: declared before F instead
    prog2 = PROG.replace(MACRO, "#ifndef NO_SPACE\n" + MACRO + "#endif\n")
    cand2 = prog2.replace("#ifndef NO_SPACE\n" + MACRO + "#endif\n", FUNC + "\n")
    sp2 = capture.splice_candidate(prog2, cand2, "F")
    base2, got2 = run(prog2), run(sp2 or "")
    check("a conditional macro: the spliced program builds", sp2 and not got2.startswith("BUILD"), got2)
    check("a conditional macro: the prototype stands after the function before F",
          sp2 and sp2.index("static int early") < sp2.index("static size_t available_space(PE *pe, void *pointer);"))
    ln = [l for l in base2.split("\n") if l.startswith(("line", "main"))]
    check("a conditional macro: F and main keep their lines", ln and all(l in got2 for l in ln), (base2, got2))
    check("a conditional macro: F calls the function", "fits 2" in got2, got2)

    # an include carried after an #include that follows the macro
    prog3 = PROG.replace("static int early", "#include <string.h>\nstatic int early")
    cand3 = prog3.replace(MACRO, FUNC + "\n").replace("#include <string.h>\n", "#include <string.h>\n#include <math.h>\n") \
        .replace('printf("line %d\\n", __LINE__);', 'printf("line %d\\n", __LINE__); (void)fabs(1.0);')
    sp3 = capture.splice_candidate(prog3, cand3, "F", base="#include <math.h>\n")
    base3, got3 = run(prog3), run(sp3 or "")
    check("with a carried include: math.h is carried", sp3 and "#include <math.h>" in sp3, sp3)
    check("with a carried include: the spliced program builds", sp3 and not got3.startswith("BUILD"), got3)
    ln = [l for l in base3.split("\n") if l.startswith(("line", "main"))]
    check("with a carried include: F and main keep their lines", ln and all(l in got3 for l in ln), (base3, got3))

# a candidate that adds a plain helper is spliced with no #undef and no #line
cand4 = PROG.replace("int F(PE *pe", "static int twice(int x) { return 2 * x; }\n\nint F(PE *pe").replace(
    "return fits_in_pe(pe, p, 2) + 2 * early(pe, p);", "return fits_in_pe(pe, p, 2) + twice(early(pe, p));")
sp4 = capture.splice_candidate(PROG, cand4, "F")
check("a plain added helper: no #undef, no #line", sp4 and "#undef" not in sp4 and "#line" not in sp4, sp4)
if cc and sp4:
    got4 = run(sp4)
    check("a plain added helper: builds and keeps F's line", "line 15" in got4 and "fits 3" in got4, got4)

print("ALL TESTS PASSED" if not fails else f"{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
