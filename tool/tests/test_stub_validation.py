#!/usr/bin/env python3
"""test_stub_validation.py -- a stub is validated against its callee's own code on the witnesses on which M fails.

A stub that omits a check of its callee lets a path continue that the callee's own code ends, and the native
replay through the harness runs the same stub, so it confirms the violation. stub_validation replays each such
witness with the callee's own definition in place of the stub. Checked here: which callees are taken, the
outcome of a witness from the two replay records and the validation record, the IR that records a callee's
entry and return and the stand-ins that record a call outside the module (compiled where clang-14 is present),
the switch that leaves a callee to its own definition, the selection by VP_STUB_VALIDATION, and the signal an
inconsistent witness gives under "enforce". The native replays are not run here. Ends with ALL TESTS PASSED."""
import os, shutil, subprocess, sys, tempfile, types
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
import engine, stubs, signals as SIG                                    # noqa: E402
import stub_validation as V                                             # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:500]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


print("[which callees are validated]")
T = types.SimpleNamespace(function="f", harness_callbacks=["on_item"])
HARNESS = r'''
/* VP_STUB_PLAN
 * select_file: influences=vulnerability; preserves=summary; constraint=recorded; writes=arg2
 * do_log: influences=none; preserves=bypass; constraint=recorded; writes=none
 */
#include "vp_harness.h"
const char vp_rr_names[] = "do_log,select_file,print_path";
const struct acl *get_acl(const struct file *file, unsigned op)
{
    return 0;
}
long vprr__count_items(void *p) { return 3; }
int on_item(int x) { return x; }
static int vp_seq;
void vp_harness_setup(void) { }
int vp_harness_call(void) { return f(); }
'''
CLOSURE = "static int read_config(const char *p)\n{\n    return 0;\n}\n"
got = dict(V.stubbed_callees(T, HARNESS, CLOSURE))
check("a function the harness defines is taken", got.get("get_acl") == "defined", got)
check("a callee whose return the harness makes an input of F is a domain variable, not a stub",
      "count_items" not in got and "vprr__count_items" not in got, got)
check("a replay channel the plan says decides the vulnerability is taken", got.get("select_file") == "replayed", got)
check("a replay channel the plan says influences nothing is not", "do_log" not in got, got)
check("a replay channel with no plan entry answers recorded calls only and is not", "print_path" not in got, got)
check("a closure's stand-in is taken as one the module compiles", got.get("read_config") == "closure", got)
check("the function under test, the harness's callbacks and its own entry points are not",
      not {"f", "on_item", "vp_harness_setup", "vp_harness_call"} & set(got), got)

print("\n[the outcome of one witness under one callee's own code]")
OWN = {"stood_in": ["card_transmit"], "inner": [], "globals": []}
fires = (1, 0, 0, 0, 0, 0)
at_obj = (0, 1, 0, 0, 0, 1)
holds = (0, 0, 0, 0, 0, 0)
elsewhere = (0, 1, 0, 0, 0, 0)
outside = (0, 0, 1, 1, 0, 0)
called = {"calls": 1, "returns": [-1300], "left": []}
check("M does not fail through the harness natively: not replayed",
      V.judge(holds, holds, called, OWN)[0] == V.NOT_REPLAYED)
check("M still fails with the callee's own code: consistent", V.judge(fires, fires, called, OWN)[0] == V.CONSISTENT)
check("a fault at the target object is M failing", V.judge(at_obj, at_obj, called, OWN)[0] == V.CONSISTENT)
check("M no longer fails and the callee ran to its return: inconsistent",
      V.judge(fires, holds, called, OWN) == (V.INCONSISTENT, ""))
left = {"calls": 1, "returns": [0], "left": [0]}
r = V.judge(fires, holds, left, OWN, kinds={"card_transmit": "other"})
check("its own code called outside the module for a pointer: unchecked, the call named",
      r[0] == V.UNCHECKED and "card_transmit" in r[1], r)
check("a call outside the module that returns nothing decides nothing",
      V.judge(fires, holds, left, OWN, kinds={"card_transmit": "void"})[0] == V.INCONSISTENT)
check("an integer from outside the module with no second run: unchecked",
      V.judge(fires, holds, left, OWN, kinds={"card_transmit": "int"})[0] == V.UNCHECKED)
check("the same result whatever the stand-in returns: the callee did not depend on it",
      V.judge(fires, holds, left, OWN, kinds={"card_transmit": "int"}, alt=(holds, left))[0] == V.INCONSISTENT)
r = V.judge(fires, holds, left, OWN, kinds={"card_transmit": "int"},
            alt=(holds, {"calls": 1, "returns": [-1], "left": [0]}))
check("a result that changes with what the stand-in returns: unchecked", r[0] == V.UNCHECKED and "changes" in r[1], r)
check("M failing only under the other stand-in value: unchecked",
      V.judge(fires, holds, left, OWN, kinds={"card_transmit": "int"}, alt=(fires, left))[0] == V.UNCHECKED)
check("a fault outside the target object: unchecked, never consistent",
      V.judge(fires, elsewhere, called, OWN)[0] == V.UNCHECKED)
check("outside the domain with the callee's own code: unchecked", V.judge(fires, outside, called, OWN)[0] == V.UNCHECKED)
check("the replay did not run: unchecked", V.judge(fires, None, called, OWN)[0] == V.UNCHECKED)
check("M holds though the callee was never called: unchecked",
      V.judge(fires, holds, {"calls": 0, "returns": [], "left": []}, OWN)[0] == V.UNCHECKED)
check("its own code calls a function the harness answers: unchecked",
      V.judge(fires, holds, called, dict(OWN, inner=["get_acl"]))[0] == V.UNCHECKED)
check("its own code reads a global the harness does not set: unchecked",
      V.judge(fires, holds, called, dict(OWN, globals=["g_table"]))[0] == V.UNCHECKED)

print("\n[the validation record of a run]")
d = tempfile.mkdtemp(prefix="vp_stub_validation_")
p = os.path.join(d, "sv.txt")
with open(p, "w") as fh:
    fh.write("enter 0 0\nleft 1 0\nreturn 0 -1300\nenter 0 0\nleave 0 0\n")
ev = V._events(p)
check("entries, returned values and calls outside the module are read", ev == {"calls": 2, "returns": [-1300], "left": [1]}, ev)
check("a run that wrote nothing reads as no call", V._events(os.path.join(d, "none.txt"))["calls"] == 0)

print("\n[the IR that records the callee's entry and return]")
LL = '''%struct.card = type { i32 }
define dso_local i32 @f(%struct.card* noundef %0) #0 !dbg !9 {
  %2 = call i32 @select_file(%struct.card* noundef %0, i64 noundef 4)
  ret i32 %2
}
define dso_local i32 @select_file(%struct.card* noundef %0, i64 noundef %1) #0 !dbg !20 {
  %3 = call i32 @transmit(%struct.card* noundef %0)
  ret i32 %3
}
define dso_local void @note(i8* noundef %0, ...) #0 {
  ret void
}
declare i32 @transmit(%struct.card* noundef) #1
'''
out, ok = V.observed(LL, "select_file", 0)
check("the callee's definition is renamed and a recording definition takes its name",
      ok and f"define dso_local i32 @{V.PREFIX}select_file(" in out and "define i32 @select_file(" in out, out[-600:])
check("the caller still calls the callee's name", "call i32 @select_file(%struct.card* noundef %0, i64 noundef 4)" in out)
check("the recording definition records the entry, calls the renamed one and records the value",
      "call void @vp_sv_enter(i32 0)" in out and f"%r = call i32 @{V.PREFIX}select_file(" in out
      and "%v = sext i32 %r to i64" in out and "call void @vp_sv_leave(i32 0, i64 %v, i32 1)" in out, out[-600:])
same, ok2 = V.observed(LL, "note", 0)
check("a callee with variable arguments is left as it is", not ok2 and same == LL)
check("a name the module does not define is left as it is", V.observed(LL, "absent", 0) == (LL, False))
si, kinds = V.stand_ins(LL, ["transmit"])
check("a stand-in for a function nothing defines records the call and returns zero",
      "define i32 @transmit(" in si and "call void @vp_sv_left(i32 0)" in si and "ret i32 0" in si
      and kinds == {"transmit": "int"}, (si, kinds))
si2, _ = V.stand_ins(LL, ["transmit"], alt=True)
check("the second set returns all ones for an integer", "ret i32 -1" in si2 and "ret i32 0" not in si2, si2)
LL2 = LL.replace("  ret i32 %3\n", "  %4 = call i64 @strlen(i8* null)\n  ret i32 %3\n") + "declare i64 @strlen(i8* noundef) #1\n"
ll3, libc = V.own_libc(LL2.replace("define dso_local i32 @f(%struct.card* noundef %0) #0 !dbg !9 {\n",
                                   "define dso_local i32 @f(%struct.card* noundef %0) #0 !dbg !9 {\n  %9 = call i64 @strlen(i8* null)\n"),
                       {"select_file"}, lambda n: n == "strlen")
check("the callee's own calls to the C library go to the library's own; the function under test keeps its stand-ins",
      libc == ["strlen"] and f"call i64 @{V.LIBC}strlen(i8* null)\n  ret i32 %3" in ll3
      and "%9 = call i64 @strlen(i8* null)" in ll3 and f"declare i64 @{V.LIBC}strlen(" in ll3, ll3[-500:])
check("a jump to the library's function is defined for each such name",
      f".globl {V.LIBC}strlen" in V.libc_jumps(["strlen"]) and "jmp strlen@PLT" in V.libc_jumps(["strlen"]))
if shutil.which("clang-14"):
    a, b = os.path.join(d, "m.ll"), os.path.join(d, "s.ll")
    with open(a, "w") as fh:
        fh.write(out.replace(" #0 !dbg !9", "").replace(" #0 !dbg !20", "").replace(" #0", "").replace(" #1", ""))
    with open(b, "w") as fh:
        fh.write(si)
    rt = os.path.join(d, "vp_sv.c")
    with open(rt, "w") as fh:
        fh.write(V.RUNTIME_C + V.libc_jumps(["strlen"]))
    main = os.path.join(d, "main.c")
    with open(main, "w") as fh:
        fh.write("struct card { int x; }; int f(struct card *c);\nint main(void) { struct card c = {1}; return f(&c); }\n")
    exe = os.path.join(d, "t")
    r = subprocess.run(["clang-14", "-O0", "-w", a, b, rt, main, "-o", exe], capture_output=True, text=True)
    check("the recording definition, the stand-in and the runtime compile and link", r.returncode == 0, r.stderr[-600:])
    if r.returncode == 0:
        rec = os.path.join(d, "run.txt")
        subprocess.run([exe], env=dict(os.environ, VP_SV_OUT=rec))
        ev = V._events(rec)
        check("a run records one call, its value and the call outside the module made inside it",
              ev == {"calls": 1, "returns": [0], "left": [0]}, ev)
else:
    print("  skip: no clang-14")

CL = ("define internal i32 @" + V.STUB_NAME + "read_config(i8* noundef %0) #0 {\n  ret i32 0\n}\n"
      "define dso_local i32 @f2(i8* noundef %0) #0 {\n  %2 = call i32 @" + V.STUB_NAME + "read_config(i8* noundef %0)\n"
      "  ret i32 %2\n}\ndefine dso_local i32 @read_config(i8* noundef %0) #0 {\n  ret i32 7\n}\n")
fs = V.from_stand_in(CL, "read_config")
check("the module's calls go from the closure's renamed stand-in to the callee's own definition",
      "%2 = call i32 @read_config(i8* noundef %0)" in fs and "define internal i32 @vp_sv_unused__read_config(" in fs
      and fs.count("define dso_local i32 @read_config(") == 1 and V.STUB_NAME not in fs, fs)

SITE = ("define dso_local i32 @f(i8* noundef %0) #0 !dbg !9 {\n  %2 = call i64 @strlcat(i8* %0, i8* %0, i64 8), !dbg !11\n"
        "  %3 = call i32 @other(i8* %0), !dbg !12\n  ret i32 %3\n}\n"
        "!11 = !DILocation(line: 951, column: 25, scope: !9)\n!12 = !DILocation(line: 960, column: 3, scope: !9)\n")
TS = types.SimpleNamespace(function="f", report={"frame": [2, "f", "x.c", 951]})
check("where the report places the error below F, the callee F calls at the reported line is the access site",
      V.access_site_callees(TS, SITE) == {"strlcat"}, V.access_site_callees(TS, SITE))
check("where the error is in F's own frame, no callee is the access site",
      V.access_site_callees(types.SimpleNamespace(function="f", report={"frame": [0, "f", "x.c", 951]}), SITE) == set())

print("\n[a callee left to its own definition]")
calls = []
real = stubs.redirect_replayed
stubs.redirect_replayed = lambda ll, fn, chosen: (calls.append(list(chosen)), ll)[1]
T2 = types.SimpleNamespace(function="f", harness_callbacks=[], frontier=False, directory=d)
try:
    engine.replay_redirect(T2, LL, None, chosen=["select_file", "do_log"], sites={})
    os.environ[V.REAL] = "select_file"
    engine.replay_redirect(T2, LL, None, chosen=["select_file", "do_log"], sites={})
finally:
    os.environ.pop(V.REAL, None)
    stubs.redirect_replayed = real
check("without the variable every chosen callee takes the recorded results", calls[0] == ["select_file", "do_log"], calls)
check("a callee the variable names keeps its own definition, the others do not change", calls[1] == ["do_log"], calls)

print("\n[the selection and the signal]")
os.environ.pop(V.ENV, None)
check("unset: the validation does not run", V.mode() == "")
os.environ[V.ENV] = "report"
check("report: it runs", V.mode() == "report")
os.environ[V.ENV] = "anything"
check("another value selects nothing", V.mode() == "")
os.environ.pop(V.ENV, None)
check("the vocabulary carries the signal", "STUB_INCONSISTENT" in SIG.ALL and "own" in SIG.text("STUB_INCONSISTENT"))
rec = {"mode": "enforce", "version": "vul.c", "witnesses": 5, "reproduced": 3, "checked": 3,
       "outcomes": {V.CONSISTENT: 2, V.INCONSISTENT: 1},
       "inconsistent": [{"witness": "vp_input=00ff", "callee": "select_file", "calls": 1, "returns": [-1300]}]}
fb = V.feedback(rec)
check("the feedback names the callee, what its own code returned and the witness",
      len(fb) == 1 and "select_file" in fb[0] and "-1300" in fb[0] and "vp_input=00ff" in fb[0], fb)
s = V.summary(rec)
check("the transcript line counts the outcomes and names the callee",
      "5 witness" in s and "3 reproduced" in s and "2 consistent" in s and "1 inconsistent" in s and "select_file" in s, s)
check("a record with an error says it was not checked", "not checked" in V.summary({"error": "no build"}))
shutil.rmtree(d, ignore_errors=True)

print("\nALL TESTS PASSED" if not fails else "\nFAILURES:\n" + "\n".join(fails))
sys.exit(1 if fails else 0)
