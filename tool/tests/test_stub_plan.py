#!/usr/bin/env python3
"""C2, plan-first stubs: the forward influence of a stubbed callee decides what its stub must
keep. An influencing callee keeps a symbolic return and symbolic values in the locals it writes; a fixed or
forced value there is refused with the branch it would cut off (a token reader forced negative on some of
its calls). A callee that influences nothing may be bypassed; real code and allocators are accepted.
Host only (hand-written SSA IR). Ends with ALL TESTS PASSED."""
import os, sys, tempfile, types
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"),
                os.path.join(SRC, "differential_analysis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import harness_check as HC                                                      # noqa: E402
import stubinfluence as SI                                                      # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:700]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


IR = """
define dso_local i32 @F(%struct.ctx* noundef %0, i32 noundef %1) #0 !dbg !10 {
  %3 = alloca i32, align 4
  %4 = call i32 @read_token(%struct.ctx* noundef %0, i32 noundef %1), !dbg !20
  %5 = icmp slt i32 %4, 0, !dbg !21
  br i1 %5, label %6, label %7, !dbg !21

6:
  ret i32 %4, !dbg !22

7:
  %8 = getelementptr inbounds %struct.ctx, %struct.ctx* %0, i32 0, i32 0, !dbg !23
  %9 = load %struct.obj**, %struct.obj*** %8, align 8, !dbg !23
  %10 = getelementptr inbounds %struct.obj*, %struct.obj** %9, i64 -1, !dbg !23
  %11 = load %struct.obj*, %struct.obj** %10, align 8, !dbg !23
  %12 = call i32 @dict_get_int(%struct.ctx* noundef %0, i32* noundef %3), !dbg !24
  %13 = load i32, i32* %3, align 4, !dbg !25
  %14 = icmp eq i32 %13, 0, !dbg !25
  br i1 %14, label %15, label %16, !dbg !25

15:
  ret i32 -3, !dbg !26

16:
  %17 = call i32 @log_info(%struct.ctx* noundef %0), !dbg !27
  %18 = call i32 @push(%struct.ctx* noundef %0, %struct.obj* noundef %11), !dbg !28
  ret i32 0, !dbg !29
}
!20 = !DILocation(line: 20, column: 1, scope: !10)
!21 = !DILocation(line: 21, column: 1, scope: !10)
!22 = !DILocation(line: 22, column: 1, scope: !10)
!23 = !DILocation(line: 23, column: 1, scope: !10)
!24 = !DILocation(line: 24, column: 1, scope: !10)
!25 = !DILocation(line: 25, column: 1, scope: !10)
!26 = !DILocation(line: 26, column: 1, scope: !10)
!27 = !DILocation(line: 27, column: 1, scope: !10)
!28 = !DILocation(line: 28, column: 1, scope: !10)
!29 = !DILocation(line: 29, column: 1, scope: !10)
"""
inf = lambda nm: SI.influence(IR, "F", nm, sink_line=23)

rt, dg, lg, pu = inf("read_token"), inf("dict_get_int"), inf("log_info"), inf("push")
check("read_token's return decides reaching the vulnerable statement (vulnerability)",
      rt and rt["class"] == "vulnerability" and any("line 21" in e for e in rt["evidence"]), rt)
check("dict_get_int writes a local that F branches on later (functionality, out-param)",
      dg and dg["class"] == "functionality" and dg["out_params"] and dg["out_params"][0]["arg"] == 1, dg)
check("log_info's ignored return influences nothing", lg and lg["class"] == "none", lg)
check("push's ignored return influences nothing", pu and pu["class"] == "none", pu)

d = tempfile.mkdtemp(prefix="vp_test_stub_plan_", dir=os.environ.get("TMPDIR"))
os.makedirs(os.path.join(d, "proj", "src"))
REAL = ("int read_token(struct ctx *c, int num) {\n  if (!c)\n    return -1;\n  if (num > 9)\n    return 1;\n"
        "  return 0;\n}\n")
OPEN = "int get_len(struct ctx *c) {\n  return compute(c);\n}\n"
open(os.path.join(d, "proj", "src", "lib.c"), "w").write(REAL + OPEN)
T = types.SimpleNamespace(source_tree=lambda: d, source_file="proj/src/F.c", cflags=[], name="toy", function="F",
                          path=lambda n: os.path.join(d, n), directory=d)
CARVE = types.SimpleNamespace(d={"calls": {"records": {"get_len": [{"seq": 1, "line": 30, "ret": 7,
                                                                   "writes": [{"arg": 0, "off": 8, "hex": "00ff"}]}]}}})
import calleefx as CF                                                           # noqa: E402
DRAFT = "void vp_harness_setup(void)\n{\n}\nint vp_harness_call(void)\n{\n  return 0;\n}\n"


def run(stub, plan=""):
    return HC.stub_plan_check(T, DRAFT, DRAFT + plan + stub, inf, carve=CARVE)


se = CF.static_effects(T, "read_token")
check("callee_effects: read_token's definition returns exactly {-1, 0, 1}",
      se["returns"]["values"] == [-1, 0, 1] and se["returns"]["complete"] and se["returns"]["range"] == [-1, 1], se)
so = CF.static_effects(T, "get_len")
check("callee_effects: a return the source cannot place is listed as open",
      so["returns"]["open"] and not so["returns"]["complete"], so)
rc = CF.recorded(T, CARVE, "get_len")
check("recorded_calls: the PoC run's recorded call comes back with its return and writes",
      rc["poc"] and rc["poc"][0]["ret"] == 7 and rc["poc"][0]["writes"][0]["hex"] == "00ff", rc)


PLAN_RT = ("/* VP_STUB_PLAN\n read_token: influences=vulnerability; preserves=symbolic; constraint=definition {-1, 0, 1}; "
           "writes=the operand it pushes onto c->stack_top; how=symbolic code in {-1, 0, 1}, symbolic object pushed\n*/\n")
forced = run("int read_token(struct ctx *c, int num)\n{\n  int s;\n  klee_make_symbolic(&s, sizeof s, \"s\");\n"
             "  if (num != 0)\n    return (s >= 0) ? -(s + 1) : s;\n  return s;\n}\n", PLAN_RT)
check("42327's forced read_token (by its argument) is refused, naming the branch it cuts off",
      forced and "forces its outputs by its argument num" in forced[0] and "line 21" in forced[0], forced)
good = run("int read_token(struct ctx *c, int num)\n{\n  int code;\n  klee_make_symbolic(&code, sizeof code, \"rt\");\n"
           "  klee_assume(code >= -1 & code <= 1);\n  struct obj *o = malloc(sizeof *o);\n"
           "  klee_make_symbolic(o, sizeof *o, \"rt_obj\");\n  *c->stack_top = o;\n  c->stack_top++;\n"
           "  return code;\n}\n", PLAN_RT)
check("a constrained symbolic token (supported by its definition) with a symbolic object pushed is accepted",
      good == [], good)
unsup = run("int read_token(struct ctx *c, int num)\n{\n  int code;\n  klee_make_symbolic(&code, sizeof code, \"rt\");\n"
            "  klee_assume(code <= 0);\n  return code;\n}\n", PLAN_RT.replace("{-1, 0, 1}", "{-1, 0}", 1))
check("a constraint the evidence does not support (leaves out a possible return) is refused",
      unsup and "not supported by evidence" in unsup[0] and "[1]" in unsup[0], unsup)
outside = run("int read_token(struct ctx *c, int num)\n{\n  int code;\n  klee_make_symbolic(&code, sizeof code, \"rt\");\n"
              "  klee_assume(code >= -2 & code <= 1);\n  return code;\n}\n", PLAN_RT)
check("a constraint whose stub uses a value outside the supported set is refused",
      outside and "outside the values its evidence supports" in outside[0], outside)
PLAN_GL = ("/* VP_STUB_PLAN\n get_len: influences=functionality; preserves=symbolic; constraint=recorded {7}; how=x\n*/\n")
GL = "int get_len(struct ctx *c)\n{\n  int v;\n  klee_make_symbolic(&v, sizeof v, \"v\");\n  klee_assume(v == 7);\n  return v;\n}\n"
inf_gl = lambda nm: {"class": "functionality", "evidence": ["line 30: a branch"], "out_params": []}
rec_ok = HC.stub_plan_check(T, DRAFT, DRAFT + PLAN_GL + GL, inf_gl, carve=CARVE)
check("a constraint supported by a recorded call is accepted", rec_ok == [], rec_ok)
rec_bad = HC.stub_plan_check(T, DRAFT, DRAFT + PLAN_GL.replace("recorded {7}", "definition {7}") + GL, inf_gl,
                             carve=CARVE)
check("the same constraint cited from a definition whose returns are open is refused",
      rec_bad and "not supported by evidence" in rec_bad[0], rec_bad)
fixed = run("int read_token(struct ctx *c, int num)\n{\n  return 0;\n}\n", PLAN_RT)
check("a fixed return on an influencing callee is refused, naming the branch",
      fixed and "returns a fixed value" in fixed[0] and "line 21" in fixed[0], fixed)
nosrc = run("int read_token(struct ctx *c, int num)\n{\n  int code;\n  klee_make_symbolic(&code, sizeof code, \"rt\");\n"
            "  klee_assume(code <= 0);\n  return code;\n}\n",
            PLAN_RT.replace("constraint=definition", "constraint=none"))
check("a constraint with no stated source is refused", nosrc and "not supported by evidence" in nosrc[0], nosrc)
noplan = run("int read_token(struct ctx *c, int num)\n{\n  int s;\n  klee_make_symbolic(&s, sizeof s, \"s\");\n"
             "  return s;\n}\n")
check("a stub with no VP_STUB_PLAN entry is refused", noplan and "no VP_STUB_PLAN entry" in noplan[0], noplan)
wrongplan = run("int read_token(struct ctx *c, int num)\n{\n  int s;\n  klee_make_symbolic(&s, sizeof s, \"s\");\n"
                "  return s;\n}\n", PLAN_RT.replace("influences=vulnerability", "influences=none"))
check("a plan that claims no influence where the tool finds one is refused",
      wrongplan and "influences nothing" in wrongplan[0], wrongplan)
PLAN_LG = "/* VP_STUB_PLAN\n log_info: influences=none; preserves=bypass; how=default 0\n*/\n"
dflt = run("int log_info(struct ctx *c)\n{\n  return 0;\n}\n", PLAN_LG)
check("a default return on a non-influencing callee is accepted", dflt == [], dflt)
PLAN_PU = "/* VP_STUB_PLAN\n push: influences=none; preserves=bypass; writes=c->stack_top; how=stores the object\n*/\n"
push = run("int push(struct ctx *c, struct obj *o)\n{\n  *c->stack_top = o;\n  c->stack_top++;\n  return 0;\n}\n",
           PLAN_PU)
check("a pdfi_push-like effect stub is accepted", push == [], push)
alloc = run("void *alloc_bytes(unsigned long n)\n{\n  void *p = malloc(n);\n  return p;\n}\n")
check("an allocator stub returning a fresh object of the requested size is accepted", alloc == [], alloc)
PLAN_DG = ("/* VP_STUB_PLAN\n dict_get_int: influences=functionality; preserves=symbolic; constraint=type; "
           "writes=*i; how=symbolic value and code\n*/\n")
nowrite = run("int dict_get_int(struct ctx *c, int *i)\n{\n  int r;\n  klee_make_symbolic(&r, sizeof r, \"r\");\n"
              "  return r;\n}\n", PLAN_DG)
check("a stub that leaves an out-param F reads later unwritten is refused",
      nowrite and "reads later" in nowrite[0], nowrite)
fixw = run("int dict_get_int(struct ctx *c, int *i)\n{\n  int r;\n  klee_make_symbolic(&r, sizeof r, \"r\");\n"
           "  *i = 1;\n  return r;\n}\n", PLAN_DG)
check("a fixed value written through an influencing out-param is refused",
      fixw and "writes a fixed value through i" in fixw[0], fixw)
symw = run("int dict_get_int(struct ctx *c, int *i)\n{\n  int r, v;\n  klee_make_symbolic(&r, sizeof r, \"r\");\n"
           "  klee_make_symbolic(&v, sizeof v, \"v\");\n  *i = v;\n  return r;\n}\n", PLAN_DG)
check("symbolic values through the out-param and the return are accepted", symw == [], symw)
real = run(REAL)
check("the program's own definition (real code in the boundary) is accepted with no plan entry", real == [], real)
rec = []
HC.stub_plan_check(T, DRAFT, DRAFT + PLAN_RT + "int read_token(struct ctx *c, int num)\n{\n  return 0;\n}\n", inf,
                   record=rec)
check("the plan and the check outcome are recorded", rec and rec[0]["plan"] and rec[0]["influence"] == "vulnerability"
      and rec[0]["ok"] is False, rec)

inf_c = lambda nm: {"class": "functionality", "evidence": ["line 1259: a store to memory that outlives F"],
                    "out_params": []}
CONS = ("struct node *list_prepend(struct node *list, void *data)\n{\n  struct node *n = malloc(sizeof *n);\n"
        "  n->data = data;\n  n->next = list;\n  return n;\n}\n")
cons = HC.stub_plan_check(T, DRAFT, DRAFT + CONS, inf_c, carve=CARVE)
check("a cons-cell allocator (fresh object sized by its type, a task's g_slist_prepend) is accepted", cons == [], cons)
NOTFRESH = "struct node *list_prepend(struct node *list, void *data)\n{\n  return list;\n}\n"
nf = HC.stub_plan_check(T, DRAFT, DRAFT + "/* VP_STUB_PLAN\n list_prepend: influences=functionality; preserves=symbolic; how=x\n*/\n" + NOTFRESH,
                        inf_c, carve=CARVE)
check("returning its argument instead of a fresh object is still refused on an influencing callee",
      nf and "fixed value" in nf[0], nf)

import extend as EX                                                             # noqa: E402
kd = tempfile.mkdtemp(prefix="vp_test_carry_", dir=os.environ.get("TMPDIR"))
kp = os.path.join(kd, "harness_impact.c")
FORCED = ("int read_token(struct ctx *c, int num)\n{\n  int s;\n  klee_make_symbolic(&s, sizeof s, \"s\");\n"
          "  if (num != 0)\n    return (s >= 0) ? -(s + 1) : s;\n  return s;\n}\n")
open(kp, "w").write(DRAFT + FORCED)
HC._INF_CACHE[(T.name, getattr(T, "vulnerable", None))] = (IR, 23)
T.vulnerable = None
HC._INF_CACHE[(T.name, None)] = (IR, 23)
rep = EX.recheck_carried_stubs(T, DRAFT, kp)
after = open(kp).read()
check("a carried forced stub (from a harness admitted before the plan) is replaced by an unconstrained symbolic one",
      rep and rep[0]["callee"] == "read_token" and "vp_unconstrained_read_token" in after and "num != 0" not in after,
      (rep, after[-400:]))
open(kp, "w").write(DRAFT + "int log_info(struct ctx *c)\n{\n  return 0;\n}\n")
rep2 = EX.recheck_carried_stubs(T, DRAFT, kp)
check("a carried default on a non-influencing callee is kept", rep2 == [] and "return 0;" in open(kp).read(), rep2)
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
