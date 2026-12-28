#!/usr/bin/env python3
"""C2: a stub for a call the PoC run never made may not constrain its outputs (a callee forced negative
sends the paths that would read the operand it pushes to the error exit instead). Forcing by an argument, a
reshaped return or output, all refused; a return range is
accepted only where the agent states it and every return of the real callee in the program's tree lies in it.
Host only. Ends with ALL TESTS PASSED."""
import os, sys, tempfile, types
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import harness_check as HC                                                      # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:600]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


f = getattr(HC, "stub_constraint_check", None)
check("harness_check.stub_constraint_check exists", f is not None)
if f is not None:
    d = tempfile.mkdtemp(prefix="vp_test_stub_constraint_", dir=os.environ.get("TMPDIR"))
    os.makedirs(os.path.join(d, "proj", "src"))
    open(os.path.join(d, "proj", "src", "lib.c"), "w").write(
        "int read_token(void *ctx, int num) {\n  if (!ctx)\n    return -1;\n  if (num > 9)\n    return -2;\n"
        "  return 0;\n}\n"
        "int name_is(const char *a, const char *b) {\n  return a[0] == b[0];\n}\n"
        "int get_len(void *s) {\n  return compute(s);\n}\n")
    T = types.SimpleNamespace(source_tree=lambda: d, source_file="proj/src/F.c", cflags=[], name="toy",
                              path=lambda n: os.path.join(d, n))
    DRAFT = "void vp_harness_setup(void)\n{\n}\nint vp_harness_call(void)\n{\n  return 0;\n}\n"

    def run(stub):
        return f(T, DRAFT, DRAFT + stub)
    forced = run("int read_token(void *ctx, int num)\n{\n  int s;\n  klee_make_symbolic(&s, sizeof s, \"s\");\n"
                 "  if (num != 0)\n    return (s >= 0) ? -(s + 1) : s;\n  return s;\n}\n")
    check("forcing the outputs by an argument is refused, with the advice to model the call's effect",
          forced and "forces its outputs by its argument num" in forced[0] and "model the call's effect" in forced[0],
          forced)
    reshaped = run("int read_token(void *ctx, int num)\n{\n  int s;\n  klee_make_symbolic(&s, sizeof s, \"s\");\n"
                   "  return s < 0 ? s : -s;\n}\n")
    check("a reshaped return with no stated range is refused", reshaped and "constrains its return" in reshaped[0],
          reshaped)
    plain = run("int read_token(void *ctx, int num)\n{\n  int s;\n  klee_make_symbolic(&s, sizeof s, \"s\");\n"
                "  return s;\n}\n")
    check("an unconstrained symbolic return passes", plain == [], plain)
    ranged = run("int read_token(void *ctx, int num)\n{\n  /* VP_STUB_RANGE: return in [-2, 0]: read_token returns"
                 " -1, -2 or 0 */\n  int s;\n  klee_make_symbolic(&s, sizeof s, \"s\");\n  return s % 3 - 2 < 0 ? "
                 "s % 3 - 2 : 0;\n}\n")
    check("a justified range the callee's definition bears out is accepted", ranged == [], ranged)
    wrong = run("int read_token(void *ctx, int num)\n{\n  /* VP_STUB_RANGE: return in [-1, 0]: wrong */\n  int s;\n"
                "  klee_make_symbolic(&s, sizeof s, \"s\");\n  return s & 1 ? -1 : 0;\n}\n")
    check("a stated range the definition contradicts is refused", wrong and "does not bear out" in wrong[0], wrong)
    boolean = run("int name_is(const char *a, const char *b)\n{\n  /* VP_STUB_RANGE: return in [0, 1]: a comparison"
                  " */\n  unsigned char s;\n  klee_make_symbolic(&s, sizeof s, \"s\");\n  return s & 1;\n}\n")
    check("a boolean range over a comparison-valued callee is accepted", boolean == [], boolean)
    unknown = run("int get_len(void *s)\n{\n  /* VP_STUB_RANGE: return in [0, 100]: small */\n  int v;\n"
                  "  klee_make_symbolic(&v, sizeof v, \"v\");\n  return v & 63;\n}\n")
    check("a range the definition cannot place (returns a call) is refused", unknown and "cannot be placed" in
          unknown[0], unknown)
    absent = run("int not_here(void *s)\n{\n  /* VP_STUB_RANGE: return in [0, 1]: x */\n  int v;\n"
                 "  klee_make_symbolic(&v, sizeof v, \"v\");\n  return v & 1;\n}\n")
    check("a callee not in the tree cannot have its range checked: refused", absent and "not in the program's tree"
          in absent[0], absent)
    outp = run("int get_int(void *d, long long *i)\n{\n  long long v; int r;\n  klee_make_symbolic(&v, sizeof v, \"v\");\n"
               "  klee_make_symbolic(&r, sizeof r, \"r\");\n  *i = v;\n  return r;\n}\n")
    check("symbolic outputs through a pointer argument pass", outp == [], outp)
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
