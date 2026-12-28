#!/usr/bin/env python3
"""With VP_REUSE_ADMITTED=1 an admitted contract is reused although the engine changed since it was derived, and
the transcript says so; every other reason to derive again still counts, and without the switch nothing changes.
Host only. Ends with ALL TESTS PASSED."""
import contextlib, io, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis")]
os.environ.setdefault("VP_TARGET", "strntol")
import contract as K                                                 # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:400]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


class T:                      # retry_reasons reads only these of a target
    spec_file = ""
    object_extent = None
    directory = "/nonexistent"

    @staticmethod
    def path(f):
        return os.path.join("/nonexistent", f)


t = T()
old = {"admitted": True, "tool": {"fingerprint": "0000000000000000"}}
os.environ.pop("VP_REUSE_ADMITTED", None)
check("without the switch a changed engine is a reason to derive again",
      K.retry_reasons(t, old) == ["the engine has changed since the contract was derived"], K.retry_reasons(t, old))
os.environ["VP_REUSE_ADMITTED"] = "1"
buf = io.StringIO()
with contextlib.redirect_stdout(buf):
    r1, r2 = K.retry_reasons(t, old), K.retry_reasons(t, old)
check("with it the admitted contract is reused", r1 == [] and r2 == [], (r1, r2))
check("and the transcript says so once, naming both fingerprints",
      buf.getvalue().count("VP_REUSE_ADMITTED=1") == 1 and "0000000000000000" in buf.getvalue(), buf.getvalue())
check("a contract that was not admitted is still derived again",
      K.retry_reasons(t, {"admitted": False, "tool": {"fingerprint": "0000000000000000"}}) != [])
gone = dict(old, sources={"no_such_file.c": "x"})
check("another reason (a source that is gone) still counts", any("is gone" in w for w in K.retry_reasons(t, gone)))
check("the wrapper forwards the switch", "VP_REUSE_ADMITTED" in open(os.path.join(SRC, "vp")).read())
os.environ.pop("VP_REUSE_ADMITTED")
print("ALL TESTS PASSED" if not fails else f"{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
