#!/usr/bin/env python3
"""A candidate's change not reached because a location is held at its PoC value (own_edit.py VP_REACH_PLAN): the agent states the location, the values its change's guard needs, and the guard; the tool widens the
location to those values and its PoC value.

  1. the plan parses (an argument with a set, a region byte with a range); a malformed line is refused.
  2. its checks: the guard must be a condition inside the candidate's F; the location an integer the carve holds.
  3. the code under KLEE: argument 1, PoC value 'g', widened to {'a', 'e'}, takes exactly 'a', 'e' and 'g'; a region
     byte at 3 widened to [10, 12] takes 3 or 10..12.
  4. natively, with the reach object zero (the replay's PoC state), each location keeps its PoC value.
  5. the reach tool is offered on the candidate side only.
Needs clang-14 and KLEE (the image). Ends with ALL TESTS PASSED."""
import glob, os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"),
                os.path.join(SRC, "differential_analysis"), os.path.join(SRC, "agent"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import vp_layout as L                                                       # noqa: E402
import materialize, own_edit as OE                                          # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:700]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


CAND = """#include <stdio.h>
int spr(char *b, int fmt, unsigned char *r)
{
    int n = 0;
    if (fmt == 'a')
        n = 1;
    return n + r[3];
}
"""
carve = materialize.Carve({"format": "carve/v1", "target": "t", "function": "spr", "target_region": 0,
                           "pointer_bytes": 8, "crash": {"line": 7, "object_size": 8},
                           "args": [{"index": 0, "name": "b", "kind": "ptr", "to_region": 0, "to_off": 0},
                                    {"index": 1, "name": "fmt", "kind": "int", "value": ord("g")},
                                    {"index": 2, "name": "r", "kind": "ptr", "to_region": 1, "to_off": 0}],
                           "regions": [{"id": 0, "size": 8, "role": "target", "bytes_inline": "00" * 8},
                                       {"id": 1, "size": 4, "role": "arg", "bytes_inline": "00000003"}]}, "/nonexistent")

print("[1. the plan]")
PLAN = ("/* VP_REACH_PLAN\n * argument 1: values={'a', 'e'}; guard=spr.c:5\n"
        " * region 1 offset 3 width 1: values=[10, 12]; guard=spr.c:5\n */\n")
ents, bad = OE.reach_plan(PLAN + "/* harness.c */\n")
check("two entries, nothing malformed", len(ents) == 2 and not bad, (ents, bad))
check("argument 1 over {'a', 'e'}", ents and ents[0].get("arg") == 1 and ents[0]["values"] == {97, 101}, ents)
check("region 1 offset 3 over [10, 12]", len(ents) > 1 and ents[1].get("region") == 1 and ents[1]["range"] == (10, 12), ents)
_e, bad = OE.reach_plan("/* VP_REACH_PLAN\n * argument 1: values=fmt; guard=spr.c:5\n */")
check("a malformed line is reported", bad and not _e, (bad, _e))

print("[1b. a plan inside a larger comment, and an empty one]")
inner = "/* harness.c\n * VP_REACH_PLAN\n * argument 1: values={'a'}; guard=spr.c:5\n */\n"
e5, b5 = OE.reach_plan(inner)
check("found under the harness.c line", len(e5) == 1 and e5[0].get("arg") == 1 and not b5, (e5, b5))
e6, b6 = OE.reach_plan("/* VP_REACH_PLAN\n */")
check("an empty plan parses to nothing (the edit loop refuses it)", not e6 and not b6, (e6, b6))
check("a harness equal to the draft but for comments is the draft", OE._same_as_draft("int a;\n", "/* note */\nint a;\n\n"))
check("a changed one is not", not OE._same_as_draft("int a;\n", "int b;\n"))

print("[1c. an entry wrapped over lines, with notes]")
real = ("/* VP_REACH_PLAN\n * argument 1 (fmt, held at its PoC value 'g' inside F): the guard needs 'a',\n"
        " * values={'a', 'e'}; guard=spr.c:5\n * argument 0 (b): widened in a trial to [0,255]; guard=spr.c:5\n */")
e7, b7 = OE.reach_plan(real)
check("the wrapped entry with notes parses", len(e7) == 1 and e7[0].get("arg") == 1 and e7[0]["values"] == {97, 101}, (e7, b7))
check("the entry without values= is reported", len(b7) == 1 and "argument 0" in b7[0], b7)
DRAFT = ("void vp_harness_setup(void)\n{\n    unsigned char *vp_in = (unsigned char *)vp_input();\n"
         "    { unsigned long long vp_v = 0;\n      ((unsigned char *)&vp_v)[0] = vp_in[0];\n"
         "      vp_a1 = (void *)(uintptr_t)vp_v; }\n    vp_a2 = (void *)(uintptr_t)(7ULL);\n}\n")
check("an argument the draft fills from vp_in is already symbolic", OE.already_symbolic(DRAFT, {"arg": 1}, carve))
check("one held at a constant is not", not OE.already_symbolic(DRAFT, {"arg": 2}, carve))
p8 = OE.reach_problems([{"arg": 1, "values": {97}, "range": None, "guard": "spr.c:5", "raw": ""}], [], carve, CAND, "spr",
                       "cand", draft=DRAFT)
check("widening it is refused", any("already symbolic" in m for m in p8), p8)

print("[2. the checks]")
check("the plan above passes", not OE.reach_problems(ents, [], carve, CAND, "spr", "cand"),
      OE.reach_problems(ents, [], carve, CAND, "spr", "cand"))
e2, _b = OE.reach_plan(PLAN.replace("guard=spr.c:5\n */", "guard=spr.c:4\n */").replace("{'a', 'e'}; guard=spr.c:5", "{'a'}; guard=spr.c:4"))
p = OE.reach_problems(e2, [], carve, CAND, "spr", "cand")
check("a guard that is no condition (line 4, `int n = 0;`) is refused", any("is no condition" in m for m in p), p)
e3, _b = OE.reach_plan("/* VP_REACH_PLAN\n * argument 1: values={'a'}; guard=spr.c:99\n */")
p = OE.reach_problems(e3, [], carve, CAND, "spr", "cand")
check("a guard outside F is refused", any("is not a line of" in m for m in p), p)
e4, _b = OE.reach_plan("/* VP_REACH_PLAN\n * argument 0: values={1}; guard=spr.c:5\n */")
p = OE.reach_problems(e4, [], carve, CAND, "spr", "cand")
check("a pointer argument is refused (no integer PoC value)", any("not an integer" in m for m in p), p)

print("[3. the code under KLEE]")
d = tempfile.mkdtemp(prefix="vp_test_reach_", dir=os.environ.get("TMPDIR"))
H = """#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include "klee/klee.h"
#define vp_make_symbolic klee_make_symbolic
static void *vp_a0, *vp_a1, *vp_a2;
static unsigned char vp_objb[8];
unsigned char *vp_seen_r;
void vp_harness_setup(void)
{
    unsigned char *vp_obj = vp_objb;
    unsigned char *vp_r1 = (unsigned char *)malloc(4);
    memcpy(vp_r1, "\\0\\0\\0\\3", 4);
    vp_a0 = vp_obj;
    vp_a1 = (void *)(uintptr_t)103;
    vp_a2 = vp_r1;
    vp_seen_r = vp_r1;
}
int main(void)
{
    vp_harness_setup();
    uint64_t f = (uint64_t)(uintptr_t)vp_a1; unsigned char r = vp_seen_r[3];
    klee_assert(f == 'a' || f == 'e' || f == 'g');
    klee_assert(r == 3 || (r >= 10 && r <= 12));
    if (f == 'a') klee_report_error(__FILE__, __LINE__, "reached a", "rch.err");
    return 0;
}
"""
src = OE.with_reach(H, ents, carve)
check("the widening is the setup's last lines", src.index("vp_reach_end") < src.index("int main"), src[-600:])
klee, kinc = L.klee(), L.klee_include()
open(os.path.join(d, "h.c"), "w").write(src)
r = subprocess.run(["clang-14", "-emit-llvm", "-c", "-g", "-O0", "-Xclang", "-disable-O0-optnone", "-I", kinc,
                    os.path.join(d, "h.c"), "-o", os.path.join(d, "h.bc")], capture_output=True, text=True)
check("it compiles", r.returncode == 0, r.stderr)
if r.returncode == 0 and os.path.exists(klee):
    out = os.path.join(d, "ko")
    subprocess.run([klee, f"--output-dir={out}", "--max-time=60", os.path.join(d, "h.bc")], capture_output=True)
    asserts = glob.glob(os.path.join(out, "*.assert.err"))
    check("no path takes a value outside the stated ones and the PoC value", not asserts,
          [open(e).read()[:200] for e in asserts])
    check("the value the guard needs ('a') is reached", glob.glob(os.path.join(out, "*.rch.err")))

print("[4. natively, the PoC state]")
nat = src.replace('#include "klee/klee.h"\n#define vp_make_symbolic klee_make_symbolic',
                  '#include <stdio.h>\nstatic void vp_make_symbolic(void *p, size_t n, const char *s) { memset(p, 0, n); (void)s; }\n'
                  'static void klee_assume(uint64_t c) { if (!c) { puts("EXCLUDED"); exit(3); } }\n'
                  'static void klee_assert(int c) { if (!c) exit(4); }\n'
                  'static void klee_report_error(const char *a, int b, const char *c, const char *e) { (void)a; (void)b; (void)c; (void)e; exit(5); }')
nat = nat.replace("    return 0;\n}\n", '    printf("%lu %u\\n", (unsigned long)f, r);\n    return 0;\n}\n')
open(os.path.join(d, "n.c"), "w").write(nat)
r = subprocess.run(["clang-14", "-O0", os.path.join(d, "n.c"), "-o", os.path.join(d, "n")], capture_output=True, text=True)
o = subprocess.run([os.path.join(d, "n")], capture_output=True, text=True) if r.returncode == 0 else None
check("with the reach object zero, fmt is 'g' and r[3] is 3", o is not None and o.stdout.strip() == "103 3",
      (r.stderr, o and (o.returncode, o.stdout)))

print("[5. the reach tool]")
import phase1_tools as P                                                    # noqa: E402
os.environ.pop("VP_L_PHASE", None)
check("not offered to contract synthesis", "reach" not in [t["name"] for t in P.tools_list()])
os.environ["VP_L_PHASE"] = "own"
check("offered on the candidate side", "reach" in [t["name"] for t in P.tools_list()])
os.environ.pop("VP_L_PHASE", None)
shutil.rmtree(d, ignore_errors=True)
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
