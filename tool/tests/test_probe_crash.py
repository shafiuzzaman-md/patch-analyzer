#!/usr/bin/env python3
"""A compiler crash while building the capture probe is retried as it was, not read as the
configuration not building, so the build does not go down the fallbacks (no hidden-call macros, then
no call recording) and the carve keeps its recorded call results. Host only: the build is faked.
"""
import os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
for d in ("common", "contract_synthesis"):
    sys.path.insert(0, os.path.join(HERE, "..", d))
os.environ["VP_CRASH_BACKOFF"] = "0"  # the wait between retries, tested in test_vul_measured_after_candidate_fault
import capture  # noqa: E402

fails = []


def check(cond, label, detail=""):
    print("  %-5s %s" % ("ok:" if cond else "FAIL:", label) + ("   " + str(detail) if detail and not cond else ""))
    if not cond:
        fails.append(label)


CRASH = ("clang-14: error: clang frontend command failed with exit code 134 (use -v to see invocation)\n"
         "PLEASE submit a bug report to https://github.com/llvm/llvm-project/issues/\n")
ERROR = "pef.c:180:5: error: use of undeclared identifier 'vpc_rr_bfd_getb16'\n"


def fake(outcomes):
    """A build answering from `outcomes` in turn, recording its arguments."""
    seen = []

    def build(*a, **k):
        seen.append((a, k))
        o = outcomes[len(seen) - 1]
        return ("ok", "") if o == "ok" else ("failed", o)
    return build, seen


print("[the compiler's crash is told from an error in the code]")
check(capture.compiler_crashed(CRASH), "clang frontend abort (exit 134) is a crash")
check(not capture.compiler_crashed(ERROR), "an undeclared identifier is an error in the code")

print("\n[a crash is built again with the same configuration]")
b, seen = fake([CRASH, CRASH, "ok"])
got = capture.build_through_crashes(b, {"x": 1}, record=True)
check(got == ("ok", "") and len(seen) == 3, "two crashes, then the same build succeeds", (got, len(seen)))
check(all(s == (({"x": 1},), {"record": True}) for s in seen), "every retry is the same configuration", seen)
b, seen = fake([ERROR])
got = capture.build_through_crashes(b, None)
check(got == ("failed", ERROR) and len(seen) == 1, "an error in the code is not retried", len(seen))
b, seen = fake([CRASH] * 10)
got = capture.build_through_crashes(b, None)
check(got[0] == "failed" and capture.compiler_crashed(got[1]) and len(seen) == capture.CRASH_BUILDS,
      "a compiler that keeps crashing stops after %d builds, the crash reported" % capture.CRASH_BUILDS, len(seen))

print("\n[capture's fallbacks are guarded against a crash]")
src = open(capture.__file__).read()
body = src[src.index("        ext_error = None"):src.index('print("  capture: the probed project builds")')]
check("build(want" not in body.replace("build_through_crashes(build, want", ""),
      "every probe build in capture goes through build_through_crashes")
check(body.count("not compiler_crashed(shown)") >= 3, "and each fallback is taken only for an error in the code")

print("\n[the PoC on a candidate (patched_poc) is built again, in a fresh container, after a crash]")
seen = []
answers = [{"status": "no-build", "reason": CRASH}, {"status": "no-build", "reason": CRASH},
           {"status": "ok", "crashed": False}]
saved = capture._patched_poc
capture._patched_poc = lambda *a, **k: (seen.append(1), answers[len(seen) - 1])[1]
try:
    r = capture.patched_poc("t", "int f(void){return 0;}")
    check(r.get("status") == "ok" and len(seen) == 3, "two crashed builds, then the PoC runs", (r, len(seen)))
    seen.clear()
    answers[:] = [{"status": "no-build", "reason": ERROR}]
    r = capture.patched_poc("t", "x")
    check(r.get("status") == "no-build" and len(seen) == 1, "a candidate that does not compile is not retried", len(seen))
    seen.clear()
    answers[:] = [{"status": "no-build", "reason": CRASH}] * 10
    r = capture.patched_poc("t", "x")
    check(len(seen) == capture.CRASH_BUILDS and r.get("crash_builds") == capture.CRASH_BUILDS,
          "a compiler that keeps crashing: no-build after %d attempts, recorded" % capture.CRASH_BUILDS, (len(seen), r))
finally:
    capture._patched_poc = saved

print()
if fails:
    for f in fails:
        print("FAILED: %s" % f)
    sys.exit(1)
print("ALL TESTS PASSED")
