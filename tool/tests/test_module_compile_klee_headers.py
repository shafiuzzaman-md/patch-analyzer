#!/usr/bin/env python3
"""Every compile of the module finds KLEE's headers, as the check build does.

  The agent's closure.h includes <klee/klee.h> for the klee_make_symbolic its stand-ins call. The
  check build passes KLEE's include directory, and so do the compiles of the module to plain IR, which the
  relaxation on the agent's harness and harness_check's stub-plan and replay checks need. Each of those
  compiles succeeds on such a closure, and a module without one compiles too.

Ends with ALL TESTS PASSED.
"""
import dataclasses, os, subprocess, sys, tempfile, types
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
TMP = tempfile.mkdtemp(prefix="vp_module_compile_klee_headers_")
os.environ["VP_WORK_ROOT"] = os.path.join(TMP, "work")
os.environ.setdefault("VP_TARGET", "strntol")
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
sys.path.insert(0, L.CONTRACT_SYNTHESIS); sys.path.insert(0, os.path.join(SRC, "differential_analysis"))
import targetspec, engine, facts, bounds, boundary, extend, materialize, contract   # noqa: E402

fails = []
def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name + (f"   {detail}" if detail and not ok else ""))
    if not ok:
        fails.append(name)

def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(text)

VUL = """#include "closure.h"
int f(const unsigned char *p, int n) { return n > 3 ? p[standin(n)] : 0; }
"""
KLEE_CLOSURE = """#include <klee/klee.h>
static int standin(int n) { int v; klee_make_symbolic(&v, sizeof v, "v"); return v + n; }
"""
PLAIN_CLOSURE = "static int standin(int n) { return n; }\n"

def make(name, closure):
    tdir = os.path.join(TMP, "targets", name)
    write(os.path.join(tdir, "vul.c"), VUL)
    write(os.path.join(tdir, "closure.h"), closure)
    return dataclasses.replace(targetspec.TARGETS["strntol"], name=name, function="f", directory=tdir,
                               vulnerable="vul.c", source=None, include_dirs=(), stub_headers=(), defines=[])

RUN = subprocess.run

class Stop(Exception):
    pass

def first_compile(call, holder, attr):
    """The first compile `call` runs through holder.attr: (its command, its exit status)."""
    real, seen = getattr(holder, attr), []
    def spy(*a, **k):
        cmd = list(a[0]) if a and isinstance(a[0], (list, tuple)) else list(a)
        r = RUN(cmd, capture_output=True, text=True)
        seen.append((cmd, r.returncode, r.stderr[-200:]))
        raise Stop
    setattr(holder, attr, spy)
    try:
        call()
    except Stop:
        pass
    finally:
        setattr(holder, attr, real)
    return seen[0] if seen else (None, None, "no compile ran")

def compiles(t, work):
    """{compile: error or None} over the compiles of the module to plain IR."""
    os.makedirs(work, exist_ok=True)
    src, out = t.path(t.vulnerable), {}
    def run(name, fn):
        try:
            got = fn()
            out[name] = None if got else "no IR"
        except Exception as e:
            out[name] = f"{type(e).__name__}: {e}"[:160]
    run("facts.compile_ir", lambda: facts.compile_ir(t, src, os.path.join(work, "facts.ll")))
    run("extend.emit_plain", lambda: extend.emit_plain(t, src, os.path.join(work, "plain.ll")) or
        os.path.getsize(os.path.join(work, "plain.ll")))
    run("bounds.module_ll", lambda: bounds.module_ll(t, src, work, "vul"))
    run("boundary._ir", lambda: boundary._ir(t, src))
    targetspec.TARGETS[t.name] = t
    carve = types.SimpleNamespace(d={"target": t.name, "crash": {"line": 2}}, target_region=0, regions=[0])
    cmd, rc, err = first_compile(lambda: materialize.analyse(t.directory, carve, 2, work=os.path.join(work, "mat")),
                                 subprocess, "run")
    out["materialize.analyse"] = None if rc == 0 else (err or "no compile ran")
    cmd, rc, err = first_compile(lambda: contract._build_replay(t, os.path.join(work, "replay")), contract, "sh")
    out["contract._build_replay"] = None if rc == 0 else (err or "no compile ran")
    return out

print("[a closure whose stand-ins use KLEE's header]")
t = make("t188", KLEE_CLOSURE)
r = subprocess.run(["clang-14", "-fsyntax-only", "-w", *t.cflags, t.path("vul.c")], capture_output=True, text=True)
check("the target's flags alone do not find klee/klee.h", r.returncode != 0 and "klee/klee.h" in r.stderr, r.stderr[-200:])
for name, err in compiles(t, os.path.join(TMP, "w1")).items():
    check(f"{name} compiles the module", err is None, err or "")

print("\n[a closure without it]")
t0 = make("t188_plain", PLAIN_CLOSURE)
for name, err in compiles(t0, os.path.join(TMP, "w0")).items():
    check(f"{name} compiles the module", err is None, err or "")

print("\nALL TESTS PASSED" if not fails else "\nFAILED: %s" % fails)
sys.exit(1 if fails else 0)
