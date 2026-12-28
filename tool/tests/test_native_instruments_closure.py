#!/usr/bin/env python3
"""The agent's native instruments build with the closure they are given, as klee does.

  The module includes closure.h from the target's directory, so an instrument that wrote the agent's
  closure beside the harness would not reflect an edit to closure.h's stand-in. Every instrument places
  the closure it is given where the module includes it.

1. A closure given to _place is the one the module compiles with; none given leaves the one in force.
2. build, validate, explore, reach, run_harness and run_callee each build with the closure they are given.
3. The leak check, which runs before any build, puts nothing in force.

Ends with ALL TESTS PASSED.
"""
import dataclasses, os, subprocess, sys, tempfile, time
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
TMP = tempfile.mkdtemp(prefix="vp_native_instruments_closure_")
os.environ["VP_WORK_ROOT"] = os.path.join(TMP, "work")
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
for k in ("VP_L_LOOP", "VP_L_PHASE", "VP_L_ELIDED"):
    os.environ.pop(k, None)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
sys.path.insert(0, L.CONTRACT_SYNTHESIS); sys.path.insert(0, os.path.join(SRC, "differential_analysis"))
sys.path.insert(0, SRC)
import targetspec, engine, contract, calleefx, blind, synthesize        # noqa: E402
from agent import phase1_tools                                          # noqa: E402

fails = []
def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name + (f"   {str(detail)[:300]}" if detail and not ok else ""))
    if not ok:
        fails.append(name)

def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(text)

def read(path):
    with open(path) as fh:
        return fh.read()

VUL = """#include "closure.h"
int f(const unsigned char *p, int n) { return n > 3 ? p[standin(n)] : 0; }
"""
HARNESS = "int main(void) { return 0; }\n"

def closure(k):
    return f"static int standin(int n) {{ return n + {k}; }}\n"

derived = []
synthesize.derive_environment = lambda target: derived.append(target.name)

def make(name):
    tdir = os.path.join(TMP, "targets", name)
    write(os.path.join(tdir, "vul.c"), VUL)
    write(os.path.join(tdir, "cand.c"), VUL)
    write(os.path.join(tdir, "closure.h"), closure(1111))
    t = dataclasses.replace(targetspec.TARGETS["strntol"], name=name, function="f", directory=tdir,
                            vulnerable="vul.c", source=None, include_dirs=(), stub_headers=(), defines=[])
    inst = phase1_tools.Instruments.__new__(phase1_tools.Instruments)
    inst.target = inst.real_target = t
    inst.arts, inst.root, inst.calls, inst.budget = None, os.path.join(TMP, "tools_" + name), 0, 1800
    inst.deadline = time.time() + 1800
    inst._n = lambda: 4
    inst._carve = lambda: None
    os.makedirs(inst.root)
    return t, inst

def module_ir(t):
    r = subprocess.run(["clang-14", "-S", "-emit-llvm", "-O0", "-w", *t.cflags, t.path("vul.c"), "-o", "-"],
                       capture_output=True, text=True)
    return r.stdout if r.returncode == 0 else "DID NOT COMPILE " + r.stderr[-200:]

print("[1. the closure the module compiles with]")
t, inst = make("t189")
check("the module compiles with the target's closure", "1111" in module_ir(t), module_ir(t)[:200])
d = inst._scratch("run")
hp = inst._place(d, HARNESS, closure(2222))
ir = module_ir(t)
check("a closure given is the one the module compiles with", "2222" in ir and "1111" not in ir, ir[:200])
check("it is beside the harness as before", read(os.path.join(d, "closure.h")) == closure(2222) and
      read(hp) == HARNESS)
check("the environment is derived on it, as klee's placing does", derived == ["t189"], derived)
inst._place(inst._scratch("run"), HARNESS, "")
check("no closure given leaves the one in force", read(t.path("closure.h")) == closure(2222))
inst._place(inst._scratch("run"), HARNESS, closure(3333), build=False)
check("a placing that is not for a build leaves it too", read(t.path("closure.h")) == closure(2222))

print("\n[2. each native instrument builds with the closure it is given]")
class Seen(Exception):
    pass

def spied(holder, attr, call, exc=RuntimeError):
    """The target's closure.h as holder.attr finds it when `call` reaches it, and what `call` returned."""
    real, got = getattr(holder, attr), []
    def spy(*a, **k):
        got.append(read(a[0].path("closure.h")))
        raise exc("stopped at the build")
    setattr(holder, attr, spy)
    try:
        out = call()
    finally:
        setattr(holder, attr, real)
    return (got[0] if got else None), out

k = 4000
for tool, holder, attr, exc, call in (
        ("build", engine, "check_harness", engine.BuildError, lambda c: inst.build(HARNESS, c)),
        ("validate", contract, "declared_span", RuntimeError, lambda c: inst.validate(HARNESS, c)),
        ("explore", engine, "build_spec", RuntimeError, lambda c: inst.explore(HARNESS, c, 10)),
        ("reach", engine, "build_spec", RuntimeError, lambda c: inst.reach(HARNESS, "cand", [2], c, 10)),
        ("run_harness", contract, "_build_replay_sink", RuntimeError, lambda c: inst.run_harness(HARNESS, ["00"], c)),
        ("run_callee", calleefx, "run_native", RuntimeError, None)):
    k += 1
    c = closure(k)
    if tool == "run_callee":
        try:
            got, out = spied(holder, attr, lambda: inst.run_callee("standin", HARNESS, c, ["00"]), exc)
        except RuntimeError:
            got, out = read(t.path("closure.h")), "stopped"
    else:
        got, out = spied(holder, attr, lambda: call(c), exc)
    check(f"{tool} builds with the closure it is given", got == c, (got, out))
    check(f"{tool} reached its build", isinstance(out, str) and "stopped" in out or "does not build" in str(out), out)

print("\n[3. the leak check puts nothing in force]")
before = read(t.path("closure.h"))
real_leak, real_mode = blind.compile_leak, engine.sink_mode
blind.compile_leak, engine.sink_mode = (lambda *a, **k: None), (lambda: False)
try:
    got = inst._leak(HARNESS, closure(9999))
finally:
    blind.compile_leak, engine.sink_mode = real_leak, real_mode
check("the check ran", got is None, got)
check("the closure in force is unchanged", read(t.path("closure.h")) == before)

print("\nALL TESTS PASSED" if not fails else "\nFAILED: %s" % fails)
sys.exit(1 if fails else 0)
