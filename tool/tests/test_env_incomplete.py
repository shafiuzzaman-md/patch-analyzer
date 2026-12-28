#!/usr/bin/env python3
"""A path that dies on a null pointer off the target object says E is incomplete (envfault.py).
A toy F reads an operand that a call outside the analyzed code pushes. Under the zero stub nothing is pushed, the
read goes through null, and the check fires (with the statement, the calls before it and a witness). A stub that
fills the slot, as the agent would write it, passes. A fault on the target object stays a violation of M, never
this check. The loop's criteria block admission on it (ENVIRONMENT_INCOMPLETE). KLEE in the image; skipped
without it. Ends with ALL TESTS PASSED."""
import glob, os, shutil, subprocess, sys, tempfile, types
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"),
                os.path.join(SRC, "differential_analysis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:700]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


try:
    import envfault
except ImportError as e:
    check("envfault.py exists", False, e)
    print(f"\n{len(fails)} FAILED: {fails}")
    sys.exit(1)
import ktest, loop                                                              # noqa: E402

PROG = r'''
#include <klee/klee.h>
struct ctx { int *stack[4]; int top; };
int read_token(struct ctx *c);                 /* outside the analyzed code: pushes one operand */
int F(struct ctx *c, unsigned char *obj, int i)
{
    read_token(c);
    int *t = c->stack[c->top - 1];
    if (*t > 3)
        return obj[i];
    return 0;
}
%s
int main(void)
{
    struct ctx c = {{0, 0, 0, 0}, 1};
    unsigned char obj[8] = {0};
    int i;
    klee_make_symbolic(&i, sizeof i, "vp_input");
    klee_assume(i >= 0);
    return F(&c, obj, i);
}
'''
ZERO = "int read_token(struct ctx *c) { (void)c; return 0; }"
FILLED = ("static int vp_operand = 5;\n"
          "int read_token(struct ctx *c) { c->stack[c->top - 1] = &vp_operand; return 0; }")
KLEE = shutil.which("klee") or next((p for p in ("/opt/klee_build/bin/klee",) if os.path.exists(p)), None)
if not KLEE:
    print("  skip: no klee")
else:
    d = tempfile.mkdtemp(prefix="vp_test_env_", dir=os.environ.get("TMPDIR"))
    import vp_layout as L
    kinc = L.klee_include()

    def run(tag, stub):
        c = os.path.join(d, tag + ".c")
        open(c, "w").write(PROG % stub)
        bc = os.path.join(d, tag + ".bc")
        subprocess.run(["clang-14", "-c", "-emit-llvm", "-g", "-O0", "-I", kinc, c, "-o", bc], check=True)
        out = os.path.join(d, "k_" + tag)
        subprocess.run([KLEE, "--output-dir=" + out, "--max-time=60s", bc], capture_output=True, text=True)
        got = []
        for e in sorted(glob.glob(os.path.join(out, "*.ptr.err"))):
            stem = os.path.basename(e)[:-len(".ptr.err")]
            objs = ktest.read(os.path.join(out, stem + ".ktest"))
            r = envfault.fault(open(e).read(), objs, "F")
            got.append((stem, r, open(e).read()))
        return out, got

    out0, g0 = run("zero", ZERO)
    env0 = [dict(r, ktest=s) for s, r, _t in g0 if r]
    check("under the zero stub a path dies on the null operand and the check fires", len(env0) >= 1, g0)
    if env0:
        open(os.path.join(d, "module.c"), "w").write(PROG % "")    # the module: F, the outside call declared only
        T = types.SimpleNamespace(vulnerable="module.c", function="F", path=lambda n: os.path.join(d, n))
        text = envfault.describe(T, env0, out0)
        check("the feedback names the statement, the call before it and a witness",
              "c->stack[c->top - 1]" in text and "read_token" in text and "witness input" in text, text)
    out1, g1 = run("filled", FILLED)
    check("a stub that fills the slot passes: no null fault off the object", not any(r for _s, r, _t in g1), g1)
    oob = [(s, t) for s, r, t in g1 if r is None]
    check("the filled run reaches the target object's out-of-bounds read", len(oob) >= 1, g1)
    if oob:
        s, t = oob[0]
        import engine
        m = engine._ADDRESS.search(t)
        a = int(m.group(1) or m.group(2)) if m else None
        sink = (a - 64, a + 64) if a is not None else None
        r = envfault.fault(t, ktest.read(os.path.join(out1, s + ".ktest")), "F", sink)
        check("a fault on the target object is never this check (it is M's)", r is None, r)

# the loop's criteria: the near-null paths block admission under their own signal
fb = {"violations": [{"ktest": "t1", "at_reported_access": True}], "coverage": {}, "standin": False}
val = {"replayed": 1, "confirmed": 1}
cr = loop.criteria(fb, {"slice": {"in": []}, "impacted": {}}, val,
                   {"exploration_completed": True, "env_null": [{"ktest": "t2"}]}, "the statement")
check("with near-null paths the round's signal is ENVIRONMENT_INCOMPLETE",
      loop.signal_of(cr)[0] == "ENVIRONMENT_INCOMPLETE" and "the statement" in loop.signal_of(cr)[1], cr)
cr2 = loop.criteria(fb, {"slice": {"in": []}, "impacted": {}}, val, {"exploration_completed": True})
check("without them the round is admitted (V, VAL, COV, ENV hold)", loop.signal_of(cr2)[0] is None, cr2)
import signals
check("the signal is in the agent's vocabulary", signals.agent_visible("ENVIRONMENT_INCOMPLETE"))
import own_edit
check("the candidate-side agent is triggered by it on H_p", "ENVIRONMENT_INCOMPLETE" in own_edit.TRIGGERS)
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
