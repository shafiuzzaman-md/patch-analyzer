"""test_probe_promoted_warnings.py -- the probe builds where the project promotes warnings to errors.

A project may build with -Werror and -Wsign-conversion. The probe's own code (vpc_read_only) is free of
signed-to-unsigned conversions, and a probe build that fails only on warnings the build promotes to errors
is built again with them demoted, as patched_poc's is, before any feature is dropped. Ends with ALL TESTS PASSED."""
import contextlib, io, os, shutil, subprocess, sys, tempfile, types
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import capture                                                                    # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:400]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


print("[the probe's own code under the warnings a project may promote to errors]")
cc = shutil.which("clang")
if cc:
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "probe.c")
        with open(p, "w") as fh:
            fh.write(capture.HELPERS_DECL + "\n" + capture.RR_DECL + "\n" + capture.carver_c() + "\n")
        r = subprocess.run([cc, "-fsyntax-only", "-Wall", "-Wextra", "-Wconversion", "-Wsign-conversion",
                            "-Werror", p], capture_output=True, text=True)
        check("the probe compiles under -Wall -Wextra -Wconversion -Wsign-conversion -Werror",
              r.returncode == 0, r.stderr)
else:
    print("  skip: no clang on this host")

print("[a probe build that fails only on promoted warnings is built again with them demoted]")
F_SRC = "int f(int a)\n{\n    return a + 1;\n}\n"
LWS = ("/src/libwebsockets/lib/misc/upng-gzip.c:1108:91: error: implicit conversion changes signedness: "
       "'long' to 'unsigned long' [-Werror,-Wsign-conversion]")
REAL = "/src/f.c:9:1: error: use of undeclared identifier 'vpc_nope'"


def capture_with(errors):
    """capture_into on F_SRC where the build fails while an error of `errors` stands (LWS stands
    until sign-conversion is demoted); the PoC run then reaches no entry of F."""
    builds = []

    def standing(script):
        return [e for e in errors if e is not LWS or "-Wno-error=sign-conversion" not in script]

    def sh(remote, container, script, timeout=7200, stdin=None):
        out = ""
        if script.startswith("cat > "):
            out = ""
        elif script.startswith("cat "):
            out = F_SRC
        elif "echo EXIT" in script:
            builds.append(script)
            out = "EXIT=1\n" if standing(script) else "EXIT=0\n"
        elif "/tmp/vpc_build.log" in script:
            out = "\n".join(standing(builds[-1]))
        return types.SimpleNamespace(stdout=out, returncode=0, stderr="")

    saved = {k: getattr(capture, k) for k in ("sh_in", "dk", "task_image", "image_available")}
    capture.sh_in = sh
    capture.dk = lambda remote, args, **kw: types.SimpleNamespace(stdout="", returncode=0, stderr="")
    capture.task_image = lambda remote, target: ("n132/arvo:1-vul", "compile", "run_poc")
    capture.image_available = lambda remote, img: True
    log = io.StringIO()
    try:
        with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(log):
            r = capture.capture_into(d, "arvo1", function="f", path="/src/f.c")
    finally:
        for k, v in saved.items():
            setattr(capture, k, v)
    return r, builds, log.getvalue()


r, builds, log = capture_with([LWS])
check("the first build is the project's own flags", builds and "Wno-error" not in builds[0], builds[:1])
check("the second build demotes sign-conversion through clang's driver",
      len(builds) == 2 and "CCC_OVERRIDE_OPTIONS='# +-Wno-error=sign-conversion'" in builds[1], builds)
check("the log says so", "promotes to errors (sign-conversion); building again with them demoted" in log, log)
check("the probe then builds with every feature", "the probed project builds" in log and "without" not in log, log)
check("the capture goes on to the PoC run", r.get("status") == "no-poc", r)
r, builds, log = capture_with([LWS, REAL])
check("a real error beside it: nothing is demoted", all("Wno-error" not in b for b in builds), builds)
check("... and the probe does not build", r.get("status") == "no-build", r)

print()
if fails:
    print(f"{len(fails)} FAILED: {fails}")
    sys.exit(1)
print("ALL TESTS PASSED")
