#!/usr/bin/env python3
"""A reported local of a function under test that calls itself is one object for each activation.

local_rewrite.rewrite takes the declaration at the report's
line and rewrites its block alone. In a function that calls itself the declaration takes vp_sink_local_push(): the
first live activation holds the engine's object, each deeper one a zeroed block laid out alike, which M checks as
it checks the object, and a pointer declared beside it ends the activation on every way out of the block (the
cleanup attribute). The other versions follow the vulnerable module's record. report_object reads a name the
compiler numbered ('fname243') as the name the module declares at the report's line.

A toy target: walk() declares name[8] in two blocks and calls itself once. The first activation writes at most 8
bytes, the second all n, so the PoC n = 9 writes name[8] in the second activation's object. The compile, runtime
and sanitizer parts need clang-14, the last the KLEE headers too, the end-to-end run KLEE. Ends with
ALL TESTS PASSED.
"""
import json, os, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
TMP = tempfile.mkdtemp(prefix="vp_test_recursive_local_object_")
TD = os.path.join(TMP, "targets")
os.makedirs(TD)
fails = []


def check(name, ok, detail=""):
    print(("PASS  " if ok else "FAIL  ") + name + ("" if ok else "\n        " + str(detail)[:900]))
    if not ok:
        fails.append(name)


SHIM = """#ifndef TOY_SHIM_H
#define TOY_SHIM_H
#include <stddef.h>
#include <string.h>
#endif
"""
PROG = """#include "shim.h"

int walk(const unsigned char *s, unsigned n, int depth)
{
\tint r = 0;
\tif (depth & 1) {
\t\tchar name[8];
\t\tname[0] = 'o';
\t\tr += name[0];
\t} else {
\t\tchar name[8], *cp;
\t\tunsigned i, k = depth ? n : (n < 8 ? n : 8);
\t\tfor (i = 0; i < k; i++) {
\t\t\tif (!s[i]) continue;
\t\t\tname[i] = (char)s[i];
\t\t}
\t\tcp = name;
\t\tif (depth < 2)
\t\t\tr += walk(s, n, depth + 2);
\t\tr += cp[0];
\t}
\treturn r;
}
"""
FIXED = PROG.replace("k = depth ? n : (n < 8 ? n : 8);", "k = n < 8 ? n : 8;")
ALONE = PROG.replace("char name[8], *cp;", "char name[8];\n\t\tchar *cp;")       # a candidate that declares it alone
ONE = PROG.replace("\t\tchar name[8];\n\t\tname[0] = 'o';\n\t\tr += name[0];\n", "\t\tr += 'o';\n")
PROTO = "void *vp_sink_local_push(void); void vp_sink_local_pop(const void *); "
ATTR = "__attribute__((unused, cleanup(vp_sink_local_pop)))"
AMONG = (f"\t\t{PROTO}char (*const ext_local_name)[8] = (char (*)[8])vp_sink_local_push(), "
         f"*const ext_local_name_act {ATTR} = (char *)ext_local_name, *cp;")
TAKEN = (f"\t\t{PROTO}char (*const ext_local_name)[8] = (char (*)[8])vp_sink_local_push(); "
         f"const void *const ext_local_name_act {ATTR} = ext_local_name;")
HARNESS = """#include "vp_harness.h"
#include "shim.h"
int walk(const unsigned char *s, unsigned n, int depth);
#ifndef VP_N
#define VP_N 1
#endif
#define VP_INPUT_LAYOUT VP_INPUT_OWN
static unsigned char *in;
static unsigned char h_src[16] = "abcdefghijklmnop";
void vp_harness_setup(void)
{
    /* the engine's object (vp_sink_object), a local of F that F fills */
    (void)vp_sink_object();
    in = (unsigned char *)vp_input();
}
int vp_harness_call(void) { return walk(h_src, in[0] & 15, 0); }
"""
STACK = {"kind": "stack", "size": 8, "name": "name", "line": 11, "frame": "walk", "at": None}
os.makedirs(os.path.join(TD, "act"))
for f, text in (("shim.h", SHIM), ("vul.c", PROG), ("patched.c", FIXED), ("noop.c", PROG), ("alone.c", ALONE),
                ("harness_reference.c", HARNESS)):
    open(os.path.join(TD, "act", f), "w").write(text)
SPEC = {"name": "act", "function": "walk", "ret": "int", "sink_arg": 0, "dir": "act", "headers": ["shim.h"],
        "params": [["const unsigned char *", "a_s"], ["unsigned", "a_n"], ["int", "a_depth"]],
        "vulnerable": "vul.c", "runtime": "object-gated", "replay_call": "{ vp_obs = 0; }",
        "truth_call": "{ vp_obs = 0; }", "expect": {}, "poc": {"1": "09"},
        "report": {"kind": "stack-buffer-overflow", "access": "WRITE of size 1", "file": "vul.c", "lines": [3, 23],
                   "frame": [0, "walk", "vul.c", 15], "object": STACK},
        "environment": {"sink": {"size": 8}, "checker": {"status": "READY", "base": {"kind": "local", "name": "name"}}}}
json.dump(SPEC, open(os.path.join(TD, "act.json"), "w"), indent=1)
os.environ.update(VP_TARGETS=TD, VP_SINK_OBJECT="1", VP_RZ="8", VP_HARNESS="reference")
os.environ.pop("VP_BOUND_T", None)
os.environ.pop("VP_LOCAL_OBJECT", None)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"),
                os.path.join(SRC, "differential_analysis"), SRC]
os.environ["VP_WORK_ROOT"] = os.path.join(TMP, "work")
import vp_layout as L                                                      # noqa: E402
import targetspec, contract, synthesize, blind, report_object, own_harness, local_rewrite as R   # noqa: E402
import slice as SL                                                         # noqa: E402


def refused(text, fn="walk", name="name", **kw):
    try:
        R.rewrite(text, fn, name, **kw)
    except R.Refused as e:
        return str(e)
    return None


print("\n[1.] the declaration at the report's line, its block alone")
new, rec = R.rewrite(PROG, "walk", "name", line=11)
lines, was = new.split("\n"), PROG.split("\n")
check("the declaration at the report's line takes an object for each activation, among its other declarators",
      lines[10] == AMONG and rec == {"line": 11, "declaration": "char name[8];", "uses": 2, "ordinal": 2, "of": 2,
                                     "push": True}, (lines[10], rec))
check("each use in its block reads it there", lines[14] == "\t\t\t(*ext_local_name)[i] = (char)s[i];"
      and lines[16] == "\t\tcp = (*ext_local_name);", "\n".join(lines[11:17]))
check("the other block's local and every other line stand as they were",
      [l for i, l in enumerate(lines) if i not in (10, 14, 16)] == [l for i, l in enumerate(was) if i not in (10, 14, 16)])
check("rewritten before, it is read back", R.rewrite(new, "walk", "name") == (new, dict(rec, uses=0)),
      R.rewrite(new, "walk", "name")[1])
check("undo declares it as the program does", R.undo(new) == (PROG, ["name"]), repr(R.undo(new))[:600])
check("the blind view reads the program's text", blind._unrewrite(new) == PROG, blind._unrewrite(new))
first = R.rewrite(PROG, "walk", "name", line=7)
check("the report's line chooses the block", first[1] == {"line": 7, "declaration": "char name[8];", "uses": 2,
                                                         "ordinal": 1, "of": 2, "push": True}
      and first[0].split("\n")[6] == TAKEN and first[0].split("\n")[10] == was[10], first)
head = '/* vulnerable */\n#line 1 "lib/walk.c"\n'
got = R.rewrite(head + PROG, "walk", "name", line=11)
check("the report's line is the program's, read through #line", got[1] and got[1]["line"] == 13
      and got[0].split("\n")[12] == AMONG, got[1])
why = refused(PROG, line=12)
check("no declaration at the report's line is refused", why == "walk declares name in 2 blocks, none of them at "
      "the report's line 12", why)
why = refused(PROG)
check("and so are two declarations with no line to choose by", why and "both declare name" in why, why)

print("\n[2.] the other versions follow the vulnerable module's record")
got = R.rewrite(ALONE, "walk", "name", like=rec)
check("a candidate that declares it alone is taken in the same block and form",
      got[1] == {"line": 11, "declaration": "char name[8];", "uses": 2, "ordinal": 2, "of": 2, "push": True}
      and got[0].split("\n")[10] == TAKEN and got[0].split("\n")[6] == was[6], got)
check("and undone to its own text", R.undo(got[0]) == (ALONE, ["name"]) and blind._unrewrite(got[0]) == ALONE)
why = refused(ONE, like=rec)
check("one that declares it in another number of blocks is refused",
      why == "walk declares name in 1 blocks, the vulnerable module in 2", why)
check("an object of the same dimensions is not resized", R.resized(new, got[0]) is None)
check("one of other dimensions is", R.resized(new, got[0].replace("[8]", "[16]")) == ("name", "[8]", "[16]"),
      R.resized(new, got[0].replace("[8]", "[16]")))

print("\n[3.] a function that calls itself, its local declared once")
one, rec1 = R.rewrite(ONE, "walk", "name")
check("takes an object for each activation", rec1 == {"line": 9, "declaration": "char name[8];", "uses": 2,
                                                     "push": True}
      and one.split("\n")[8] == AMONG, (rec1, one.split("\n")[8]))
kept, rec2 = R.rewrite(ONE, "walk", "name", recursive=True)
check("unless the harness keeps it from recursing", rec2 == {"line": 9, "declaration": "char name[8];", "uses": 2}
      and "vp_sink_local()" in kept and "vp_sink_local_push" not in kept, rec2)
flat = ONE.replace("\t\tif (depth < 2)\n\t\t\tr += walk(s, n, depth + 2);\n", "")
check("a function that does not call itself is taken as before", R.rewrite(flat, "walk", "name")[1] ==
      {"line": 9, "declaration": "char name[8];", "uses": 2} and "vp_sink_local_push" not in R.rewrite(flat, "walk", "name")[0])
sw = ONE.replace("\t\tcp = name;\n", "\t\tswitch (n) { case 1: cp = name; }\n")
check("a switch of its own inside the block is taken", refused(sw) is None, refused(sw))
case = ("int walk(int n)\n{\n\tswitch (n) {\n\tcase 0: {\n\t\tchar name[8];\n\t\tname[0] = 1;\n\tcase 1:\n"
        "\t\treturn walk(n - 1);\n\t}\n\t}\n\treturn 0;\n}\n")
why = refused(case)
check("a case label after the declaration in its block is refused", why and "line 7: a case label follows name's "
      "declaration" in why, why)
goto = ONE.replace("\tint r = 0;\n", "\tint r = 0;\n\tif (n > 99) goto in;\n") \
          .replace("\t\tcp = name;\n", "in:\t\tcp = name;\n")
why = refused(goto)
check("a goto into the block past the declaration is refused", why and "line 6: a goto enters the block that "
      "declares name" in why, why)

print("\n[4.] report_object reads the compiler's numbered name")
check("'name12' at the report's line is name", report_object.source_name("name12", 11, PROG, "walk") == "name")
check("a name the function declares is left as it is", report_object.source_name("name", 11, PROG, "walk") == "name"
      and report_object.source_name("cp", 11, PROG, "walk") == "cp")
check("and one it declares nowhere, or not at that line", report_object.source_name("other7", 11, PROG, "walk")
      == "other7" and report_object.source_name("name12", 12, PROG, "walk") == "name12")
crash = ("==1==ERROR: AddressSanitizer: stack-buffer-overflow on address 0x7ffd00000028 at pc 0x4c1234\n"
         "WRITE of size 1 at 0x7ffd00000028 thread T0\n    #0 0x4c1233 in walk /src/vul.c:15:12\n"
         "    #1 0x4c0fff in LLVMFuzzerTestOneInput /src/fuzz.c:9:5\n\n"
         "Address 0x7ffd00000028 is located in stack of thread T0 at offset 40 in frame\n"
         "    #0 0x4c1100 in walk /src/vul.c:4\n\n  This frame has 2 object(s):\n"
         "    [32, 40) 'name12' (line 11) <== Memory access at offset 40 overflows this variable\n"
         "    [64, 72) 'name' (line 7)\nSUMMARY: AddressSanitizer: stack-buffer-overflow in walk\n")
bare = dict(SPEC, report=dict(SPEC["report"], object=None), environment={"checker": {"status": "UNKNOWN"}})
got, said = report_object.apply(bare, crash, PROG)
obj = (got.get("report") or {}).get("object") or {}
check("the staged report names the module's local, the checker's base with it",
      (obj.get("name"), obj.get("ir_name"), obj.get("line")) == ("name", "name12", 11)
      and got["environment"]["checker"].get("base") == {"kind": "local", "name": "name", "from": "report"}, (said, obj))
check("applied again, nothing changes", report_object.apply(got, crash, PROG)[0] == got)

print("\n[5.] the target")
t = targetspec.TARGETS["act"]
why = synthesize.take_local(t)
vul = open(os.path.join(TD, "act", "vul.c")).read()
check("take_local hands the rewrite the report's line", why is None and vul == new
      and os.environ.get("VP_LOCAL_OBJECT") == "1" and R.taken(t.directory, "walk") == "name", why)
check("and no candidate is touched", open(os.path.join(TD, "act", "patched.c")).read() == FIXED)
got = R.rewrite_versions(t.directory, "walk", "name", only=["patched.c", "alone.c"])
check("each candidate is rewritten alike before it is judged, the report's line not needed",
      all((got.get(f) or {}).get("ordinal") == 2 and (got.get(f) or {}).get("push") for f in ("patched.c", "alone.c"))
      and AMONG in open(os.path.join(TD, "act", "patched.c")).read()
      and TAKEN in open(os.path.join(TD, "act", "alone.c")).read(), got)

print("\n[6.] the rewritten module, compiled")
if not shutil.which("clang-14"):
    print("SKIPPED: no clang-14 (run it in the image)")
else:
    ll = os.path.join(TMP, "vul.ll")
    r = subprocess.run(["clang-14", "-S", "-emit-llvm", "-g", "-O0", "-Wall", "-Werror", "-I", os.path.join(TD, "act"),
                        os.path.join(TD, "act", "vul.c"), "-o", ll], capture_output=True, text=True)
    check("it compiles with no warning", r.returncode == 0, r.stderr[-700:])
    if r.returncode == 0:
        text = open(ll).read()
        col = R.module_column(os.path.join(TD, "act", "vul.c"), 15, "\t\t\tname[i] = (char)s[i];".index("=") + 1)
        sl = SL.analyse(text, "walk", SL.at(15, col, 1), True, ["s", "n", "depth"]) or {}
        check("the slice reads the access as one on the object the call returned",
              (sl.get("sink") or {}).get("origin") == {"kind": "call", "callee": "vp_sink_local_push"},
              (sl.get("sink") or {}).get("origin"))
        check("and the local's size is read from its declaration", own_harness.local_bytes(text) == 8,
              own_harness.local_bytes(text))

    print("\n[7.] the runtime")
    RT = r'''#include <stdio.h>
#include <stddef.h>
#include <stdint.h>
void  vp_sink_configure(size_t n, size_t rz);
void *vp_sink_object(void);
void  vp_probe_running(int variant);
void  vp_probe_clear_viol(void);
int   vp_probe_viol(int variant);
long  vp_probe_first_off(int variant);
const void *vp_probe_first_at(int variant);
unsigned long vp_probe_in_object(int variant);
void  vp_bound_check_w(int variant, const void *addr, uint64_t size);
void  vp_write_check(const void *p, const void *q, unsigned long long n);
void *vp_sink_local_push(void);
void  vp_sink_local_pop(const void *);
void  vp_reset(void);
void  vp_act_arm(void (*)(const void *));
static const void *told; static int tells;
static void tell(const void *t) { told = t; tells++; }
static int fails;
static void check(const char *what, int ok) { printf("  %s %s\n", ok ? "ok:  " : "FAIL:", what); fails += !ok; }
static void start(void) { vp_probe_clear_viol(); vp_probe_running(0); }
int main(void) {
    vp_sink_configure(8, 8);
    unsigned char *o = vp_sink_object();
    start();
    unsigned char *a0 = vp_sink_local_push(), *a1 = vp_sink_local_push(), *a2 = vp_sink_local_push();
    check("the first activation holds the engine's object", a0 == o);
    check("each deeper one a block of its own", a1 != o && a2 != o && a1 != a2 && (a1 + 24 <= o - 8 || a1 >= o + 16));
    int zero = 1;
    for (int i = -8; i < 16; i++) zero &= a1[i] == 0 && a2[i] == 0;
    check("zeroed, padding and all", zero);
    vp_bound_check_w(7, a1 + 7, 1); vp_bound_check_w(7, a2, 8);
    check("an access inside a deeper activation's object holds M and counts as one on the object",
          !vp_probe_viol(0) && vp_probe_in_object(0) == 2);
    vp_bound_check_w(7, a1 + 8, 1);
    check("one past its end fails M, at its offset in that object and at its own address",
          vp_probe_viol(0) && vp_probe_first_off(0) == 8 && vp_probe_first_at(0) == (const void *)(a1 + 8));
    start();
    check("a run that starts finds no activation live", vp_sink_local_push() == (void *)o);
    a1 = vp_sink_local_push(); a2 = vp_sink_local_push();
    vp_bound_check_w(7, a2 - 1, 1);
    check("one before its start fails M", vp_probe_viol(0) && vp_probe_first_off(0) == -1);
    start(); a0 = vp_sink_local_push(); a1 = vp_sink_local_push();
    vp_write_check(a1 + 2, a1 + 4096, 1);
    check("an access based on it that leaves its allocation fails M", vp_probe_viol(0) && vp_probe_first_off(0) == 4096);
    start(); a0 = vp_sink_local_push(); a1 = vp_sink_local_push();
    vp_bound_check_w(7, o + 8, 1);
    check("the engine's object is checked as before while deeper activations live",
          vp_probe_viol(0) && vp_probe_first_off(0) == 8 && vp_probe_first_at(0) == (const void *)(o + 8));
    start(); a0 = vp_sink_local_push(); a1 = vp_sink_local_push(); a2 = vp_sink_local_push();
    a2[3] = 9; a1[3] = 7;
    vp_sink_local_pop(&a2);
    unsigned char *b2 = vp_sink_local_push();
    check("an activation that ended leaves its block to the next, zeroed again", b2 == a2 && b2[3] == 0 && a1[3] == 7);
    vp_sink_local_pop(&a1);
    vp_bound_check_w(7, a2 + 8, 1);
    check("the end of an activation ends those a jump left above it", !vp_probe_viol(0)
          && vp_sink_local_push() == (void *)a1 && a1[3] == 0);
    vp_sink_local_pop(&a1); vp_sink_local_pop(&a0);
    check("and the end of the first frees the engine's object for the next call", vp_sink_local_push() == (void *)o);
    start(); a0 = vp_sink_local_push(); a1 = vp_sink_local_push();
    vp_act_arm(tell);
    vp_bound_check_w(7, a1 + 3, 1);
    check("natively the driver is not asked about an access M holds on", tells == 0);
    vp_bound_check_w(7, a1 + 6, 4);
    check("it answers for one M fails on, at the first failing byte as placed on the engine's object",
          tells == 1 && told == (const void *)(o + 8));
    vp_bound_check_w(7, a1 - 2, 4);
    check("before the object's start alike", tells == 2 && told == (const void *)(o - 2));
    vp_write_check(a1 + 2, a1 + 4096, 1);
    check("and where a based access leaves the block", tells == 3 && told == (const void *)(o + 4096));
    vp_bound_check_w(7, o + 8, 1);
    check("never for the engine's object, which the placement's guard answers for", tells == 3);
    vp_act_arm(0);
    vp_reset();
    check("the window's reset ends them all", vp_sink_local_push() == (void *)o);
    printf("\n%s (%d failures)\n", fails ? "FAILURES" : "ALL TESTS PASSED", fails);
    return fails != 0;
}
'''
    rt, w = os.path.join(SRC, "runtime"), os.path.join(TMP, "rt")
    os.makedirs(w)
    open(os.path.join(w, "t.c"), "w").write(RT)
    cmds = [["clang-14", "-O0", "-g", "-DVP_SINK_OBJECT=1", "-I", rt, "-c", os.path.join(rt, "vp_probes.c"), "-o", w + "/p.o"],
            ["clang-14", "-O0", "-g", "-DVP_SINK_OBJECT=1", "-DVP_LOG_CAP=512", "-I", rt, "-c", os.path.join(rt, "vp_undolog.c"), "-o", w + "/u.o"],
            ["clang-14", "-O0", "-g", "-c", w + "/t.c", "-o", w + "/t.o"],
            ["clang-14", w + "/p.o", w + "/u.o", w + "/t.o", "-o", w + "/run_act"]]
    err = ""
    for c in cmds:
        r = subprocess.run(c, capture_output=True, text=True)
        if r.returncode:
            err = r.stderr[-700:]
            break
    out = "" if err else subprocess.run([w + "/run_act"], capture_output=True, text=True).stdout
    check("M holds on each activation's object, and the activations end as the blocks do",
          "ALL TESTS PASSED" in out, err or out[-900:])

    print("\n[8.] under the sanitizer")
    if not os.path.exists(os.path.join(L.klee_include(), "klee", "klee.h")):
        print("SKIPPED: no KLEE headers (run it in the image)")
    else:
        sc = contract.sanitizer_check(t, os.path.join(TD, "act", "harness_reference.c"), 1, os.path.join(TMP, "san"))
        got = sc.get("got") or {}
        check("the PoC faults at the report's line, in the second activation's object",
              (got.get("function"), got.get("line")) == ("walk", 15), (got, sc.get("report", "")[-700:]))
        check("so the report is reproduced, and M fails on the same build", sc.get("reproduced")
              and sc.get("assertion_failed") and sc.get("line_matches"),
              {k: sc.get(k) for k in ("reproduced", "assertion_failed", "line_matches")})

    print("\n[9.] end to end: the contract is synthesized on the second activation's object, and each candidate judged")
    if not shutil.which(L.klee()) or not os.path.exists(os.path.join(L.klee_include(), "klee", "klee.h")):
        print("SKIPPED: no KLEE (run it in the image)")
    else:
        task = os.path.join(TMP, "task")
        os.makedirs(os.path.join(task, "src"))
        prog = PROG.replace('#include "shim.h"', "#include <string.h>")
        open(os.path.join(task, "src", "walk.c"), "w").write(prog)
        open(os.path.join(task, "fixed.c"), "w").write(FIXED.replace('#include "shim.h"', "#include <string.h>"))
        d = subprocess.run(["diff", "-u", "--label", "a/src/walk.c", "--label", "b/src/walk.c",
                            os.path.join(task, "src", "walk.c"), os.path.join(task, "fixed.c")],
                           capture_output=True, text=True).stdout
        open(os.path.join(task, "patch.diff"), "w").write(d)
        open(os.path.join(task, "crash.txt"), "w").write(crash.replace("/src/vul.c", "/src/walk.c"))
        reply = os.path.join(TMP, "reply.md")
        open(reply, "w").write(
            "```c\n/* harness.c */\n#include \"vp_harness.h\"\n#define VP_INPUT_LAYOUT VP_INPUT_OWN\n"
            "#ifndef VP_N\n#define VP_N 1\n#endif\n\n"
            "int walk(const unsigned char *s, unsigned int n, int depth);\n\n"
            "static unsigned char h_src[16] = \"abcdefghijklmnop\";\nstatic unsigned h_n;\n\n"
            "void vp_harness_setup(void)\n{\n\t(void)vp_sink_object();\n"
            "\th_n = ((const unsigned char *)vp_input())[0] & 15;\n}\n\n"
            "int vp_harness_call(void)\n{\n\treturn walk(h_src, h_n, 0);\n}\n```\n")
        e2e = os.path.join(TMP, "e2e")
        env = {k: v for k, v in os.environ.items() if k not in ("VP_HARNESS", "VP_LOCAL_OBJECT", "VP_N",
                                                                "VP_SINK_OBJECT", "VP_RZ")}
        env.update(VP_TARGETS=e2e, VP_TARGET="act", VP_WORK_ROOT=os.path.join(TMP, "work_e2e"),
                   VP_AGENT=f"cat {reply}", VP_CANDIDATE_HARNESS="shared", VP_STUB_MODE="off", VP_ENUM_NATIVE="0")
        r = subprocess.run([sys.executable, L.script("from_task.py"), "--name", "act", "--source",
                            os.path.join(task, "src"), "--patch", os.path.join(task, "patch.diff"),
                            "--report", os.path.join(task, "crash.txt"), "--targets", e2e,
                            "--function", "walk", "--no-poc"], env=env, capture_output=True, text=True, timeout=600)
        check("the task builds, the report's object under the compiler's name", r.returncode == 0
              and "'name12'" in r.stdout, (r.stdout + r.stderr)[-500:])
        os.makedirs(os.path.join(e2e, "act", "task"), exist_ok=True)
        shutil.copy(os.path.join(task, "crash.txt"), os.path.join(e2e, "act", "task", "crash.txt"))
        r = subprocess.run([sys.executable, L.script("report_object.py"), "act"], env=env, capture_output=True, text=True)
        check("report_object stages it as the module's local", "REPORT_OBJECT local: local 'name' of walk" in r.stdout,
              (r.stdout + r.stderr)[-500:])

        def verify(cand, *more):
            return subprocess.run([sys.executable, L.script("verify.py"), "--target", "act", "--candidate", cand,
                                   "--n", "1", "--rounds", "1", *more], env=env, capture_output=True, text=True,
                                  timeout=1800)
        import verify as V
        count = ["--count"] if V.counting_python()[0] else []      # the cells, where z3 is
        r = verify("patched", *count)
        tdir = os.path.join(e2e, "act")
        check("contract synthesis takes the declaration at the report's line, an object for each activation",
              "takes the engine's object in its place at line 15" in r.stdout
              and AMONG in open(os.path.join(tdir, "vul.c")).read(), r.stdout[-800:])
        check("the contract is admitted: the PoC faults natively and under the sanitizer in the second activation",
              "contract ADMITTED" in r.stdout and "reproduces the report, and M fails on it" in r.stdout,
              r.stdout[-1500:])
        check("the patched version, taken alike, is verified",
              "name, a local of walk, takes the engine's object in both versions" in r.stdout
              and "verification output: Complete fix and functionally equivalent" in r.stdout, r.stdout[-800:])
        check("and the counts are the crashing lengths 9 to 15", not count
              or "removed=112 remaining=0 introduced=0 divergent=0 equivalent=144" in r.stdout, r.stdout[-400:])
        r = verify("noop", *count)
        check("the no-op is judged an incomplete fix", "verification output: Incomplete fix" in r.stdout
              and (not count or "removed=0 remaining=112 introduced=0 divergent=0 equivalent=144" in r.stdout),
              r.stdout[-800:])

shutil.rmtree(TMP, ignore_errors=True)
print()
if fails:
    print("FAILURES: " + "; ".join(fails)); sys.exit(1)
print("ALL TESTS PASSED")
