"""test_compiler_crash_retry.py -- a compiler crash in a candidate's build is retried on fewer cores.

A project's build runs make -j$(nproc), nproc follows the container's cpuset, and with several tasks building at
once clang can abort for memory. Such a crash is not a patch that does not build, so each retry runs on fewer
cores. Ends with ALL TESTS PASSED."""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
os.environ["VP_CRASH_BACKOFF"] = "0"                                              # the wait, tested there
import capture                                                                    # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:400]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


CRASH = {"status": "no-build", "reason": "PLEASE submit a bug report to https://bugs.llvm.org/\nStack dump:"}
seen = []


def fake(crashes, other=None):
    def run(*a, cpus="0-43", **k):
        seen.append(cpus)
        if len(seen) <= crashes:
            return dict(CRASH)
        return dict(other) if other else {"status": "ok", "crashed": True}
    return run


seen.clear()
capture._patched_poc = fake(2)
r = capture.patched_poc("arvo1", "")
check("each retry after a crash runs on fewer cores", seen == ["0-43", "0-15", "0-7"], seen)
check("the build that succeeds is used", r.get("status") == "ok", r)
check("and its record names the cores it ran on", r.get("build_cpus") == "0-7", r)

seen.clear()
capture._patched_poc = fake(0)
r = capture.patched_poc("arvo1", "")
check("a build that succeeds at once is not retried", seen == ["0-43"] and "build_cpus" not in r, (seen, r))

seen.clear()
capture._patched_poc = fake(0, {"status": "no-build", "reason": "pe.c:114:55: error: expected ')'"})
r = capture.patched_poc("arvo1", "")
check("an error in the code is not retried", seen == ["0-43"] and r.get("status") == "no-build", (seen, r))

seen.clear()
capture._patched_poc = fake(99)
r = capture.patched_poc("arvo1", "")
check("crashes on every attempt still end as no-build, counted", r.get("status") == "no-build"
      and r.get("crash_builds") == capture.CRASH_BUILDS and len(seen) == capture.CRASH_BUILDS, (seen, r))

src = open(os.path.join(SRC, "contract_synthesis", "capture.py")).read()
check("the candidate's container is started on the attempt's cores", 'f"--cpuset-cpus={cpus}"' in src)

print()
if fails:
    print(f"{len(fails)} FAILURE(S): {', '.join(fails)}")
    sys.exit(1)
print("ALL TESTS PASSED")
