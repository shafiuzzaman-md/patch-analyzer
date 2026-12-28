#!/usr/bin/env python3
"""test_klee_optimize_array.py -- every KLEE run takes the array-access optimization (--optimize-array=all).

A read at a symbolic offset of a large buffer (a 4,359-byte PoC file buffer) can hold a run inside one Z3 query,
and KLEE checks --max-time only between instructions, so the run is killed at its limit with no path finished.
The rewrite is an equivalence: the paths, the errors and each path's input count are the same with and without it,
and the budget record names the mode.
Host: a fake KLEE records its command line. Image (if /opt/klee_build/bin/klee): the real one, on and off, against
the counts found by enumerating the input. Ends with ALL TESTS PASSED."""
import glob, os, shutil, stat, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
for d in ("common", "patch_impact_analysis", ""):
    sys.path.insert(0, os.path.join(HERE, "..", d))
import engine  # noqa: E402

count = None
if os.path.exists("/opt/klee_build/bin/klee"):
    try:
        import count  # noqa: E402
    except SystemExit:                      # the image part counts, which needs the counting interpreter
        for py in (os.environ.get("VP_PYTHON"),
                   os.path.join(os.path.dirname(HERE), ".venv-count", "bin", "python")):
            if py and os.path.exists(py) and subprocess.run(
                    [py, "-c", "import z3"], capture_output=True).returncode == 0:
                if os.path.abspath(py) != os.path.abspath(sys.executable):
                    os.execv(py, [py] + sys.argv)
                break
        count = None

fails = []
SCRATCH = os.environ.get("TMPDIR") or os.path.join(HERE, "..", "work")
os.makedirs(SCRATCH, exist_ok=True)
T = tempfile.mkdtemp(prefix="vp_klee_optimize_array_", dir=SCRATCH)


def check(cond, label, detail=""):
    print("  %-5s %s" % ("ok:" if cond else "FAIL:", label) + ("   " + str(detail) if detail and not cond else ""))
    if not cond:
        fails.append(label)


def with_mode(mode, fn):
    """fn() with VP_KLEE_OPTIMIZE_ARRAY set to `mode` (None: unset), restored after."""
    saved = os.environ.get("VP_KLEE_OPTIMIZE_ARRAY")
    if mode is None:
        os.environ.pop("VP_KLEE_OPTIMIZE_ARRAY", None)
    else:
        os.environ["VP_KLEE_OPTIMIZE_ARRAY"] = mode
    try:
        return fn()
    finally:
        if saved is None:
            os.environ.pop("VP_KLEE_OPTIMIZE_ARRAY", None)
        else:
            os.environ["VP_KLEE_OPTIMIZE_ARRAY"] = saved


print("[the KLEE command line and the budget record (a fake KLEE records the command line)]")
fake = os.path.join(T, "klee")
with open(fake, "w") as fh:
    fh.write("#!/bin/sh\n"
             f'echo "$@" >> {T}/argv\n'
             'for a in "$@"; do case "$a" in --output-dir=*) mkdir -p "${a#--output-dir=}";; esac; done\n'
             "exit 0\n")
os.chmod(fake, os.stat(fake).st_mode | stat.S_IEXEC)


def last_argv():
    with open(os.path.join(T, "argv")) as fh:
        return fh.read().splitlines()[-1].split()


bc = os.path.join(T, "linked.bc")
open(bc, "w").close()
saved = engine.KLEE
try:
    engine.KLEE = fake
    facts, _, _ = with_mode(None, lambda: engine.run_klee(bc, os.path.join(T, "o_on"), max_time=60))
    check("--optimize-array=all" in last_argv(), "a run takes --optimize-array=all", last_argv())
    check(facts["budget_used"].get("optimize_array") == "all", "and its budget record names it", facts["budget_used"])
    facts, _, _ = with_mode("off", lambda: engine.run_klee(bc, os.path.join(T, "o_off"), max_time=60))
    check(not any(a.startswith("--optimize-array") for a in last_argv()), "VP_KLEE_OPTIMIZE_ARRAY=off drops it",
          last_argv())
    check("optimize_array" not in facts["budget_used"], "and the record then names none", facts["budget_used"])
    try:
        with_mode("fast", engine.optimize_array)
        check(False, "a mode KLEE does not have is refused")
    except ValueError:
        check(True, "a mode KLEE does not have is refused")
finally:
    engine.KLEE = saved

if os.path.exists("/opt/klee_build/bin/klee") and count is None:
    print("\n  skip: the image part needs the counting interpreter (z3)")
elif os.path.exists("/opt/klee_build/bin/klee"):
    print("\n[image: the real KLEE, on and off, on a read at a symbolic index of a 256-byte table]")
    cl = (glob.glob("/usr/bin/clang-1*") + glob.glob("/usr/lib/llvm-*/bin/clang"))
    src = os.path.join(T, "t.c")
    with open(src, "w") as fh:
        fh.write('#include <klee/klee.h>\n'
                 'static unsigned char tab[256];\n'
                 'int main(void) {\n'
                 '  unsigned char i; unsigned k;\n'
                 '  for (k = 0; k < sizeof tab; k++) tab[k] = (unsigned char)((k * 37u + 11u) % 251u);\n'
                 '  klee_make_symbolic(&i, sizeof i, "x");\n'
                 '  unsigned char v = tab[i];\n'
                 '  if (v == 7) klee_report_error(__FILE__, __LINE__, "seven", "seven.err");\n'
                 '  if (v < 100) return 1;\n'
                 '  return 0;\n'
                 '}\n')
    rbc = os.path.join(T, "t.bc")
    r = subprocess.run([cl[0], "-emit-llvm", "-c", "-g", "-O0", "-I", engine.L.klee_include(), src, "-o", rbc],
                       capture_output=True, text=True)
    check(r.returncode == 0, "the module builds", r.stderr[-300:])
    # the input count of each class, by enumerating the 256 inputs
    tab = [(k * 37 + 11) % 251 for k in range(256)]
    truth = {"seven": 0, "low": 0, "high": 0}
    for i in range(256):
        v = tab[i]
        truth["seven" if v == 7 else "low" if v < 100 else "high"] += 1

    def classes(out):
        """{class: summed input count} over the run's paths, classed by error and by the program's exit."""
        arrays = count.declared_arrays(out)
        got = {}
        for smt2 in sorted(glob.glob(os.path.join(out, "test*.smt2"))):
            stem = smt2[:-len(".smt2")]
            n = count.count_path(smt2, arrays)
            n = n[0] if isinstance(n, tuple) else n
            if glob.glob(stem + ".seven.err"):
                c = "seven"
            else:
                # the path condition decides v < 100 one way; an input of the path tells which
                import ktest
                x = dict(ktest.read(stem + ".ktest")).get("x") or b"\0"
                c = "low" if tab[x[0]] < 100 else "high"
            got[c] = got.get(c, 0) + (n if isinstance(n, int) else 10 ** 12)
        return got

    runs = {}
    for mode in ("off", "all"):
        out = os.path.join(T, f"real_{mode}")
        facts, _, _ = with_mode(mode, lambda: engine.run_klee(rbc, out, max_time=120))
        runs[mode] = (facts, classes(out))
        print(f"  ({mode}: {facts.get('finished_paths')} path(s), counts {runs[mode][1]})")
    (f0, c0), (f1, c1) = runs["off"], runs["all"]
    check(f0["exploration_completed"] and f1["exploration_completed"], "both runs complete")
    check(f0.get("finished_paths") == f1.get("finished_paths") == 3, "with the same three paths",
          (f0.get("finished_paths"), f1.get("finished_paths")))
    check(c0 == truth, "off: each class counts the inputs enumeration finds", (c0, truth))
    check(c1 == truth, "on: the same counts", (c1, truth))

shutil.rmtree(T, ignore_errors=True)
print()
if fails:
    for f in fails:
        print("FAILED: %s" % f)
    sys.exit(1)
print("ALL TESTS PASSED")
