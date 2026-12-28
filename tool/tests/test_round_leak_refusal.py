"""A harness the engine refuses (INPUT_NOT_PREFIX) does not crash the round's leak check: the
check compiles without the sink defines and derive records the refusal."""
import os, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common"))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "contract_synthesis"))
sys.path.insert(0, os.path.dirname(HERE))
import synthesize, blind, engine                                             # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


class Target:
    function, vulnerable, cflags = "f", "vul.c", ["-DX=1"]
    def __init__(self, d): self.d = d
    def path(self, name): return os.path.join(self.d, name)


tmp = tempfile.mkdtemp(prefix="vp_test_round_leak_")
hc = os.path.join(tmp, "harness.c")
open(hc, "w").write("#define VP_N 2\n#define VP_INPUT_PREFIX 1\n")
seen = {}
def refuse(target, n, harness_c):
    raise engine.BuildError(f"{engine.INPUT_NOT_PREFIX}: the 2-byte input is longer than the 1-byte object")
def leak(arts, files, texts, flags, adir):
    seen["flags"] = flags
    return None
engine.sink_mode, engine.sink_defines = (lambda: True), refuse
blind.Artifacts, blind.compile_leak = (lambda target: None), leak

try:
    r = synthesize.round_leak(Target(tmp), hc, tmp, 2)
    err = None
except engine.BuildError as e:
    r, err = None, str(e)
check("a refused harness does not raise out of the leak check", err is None, err)
check("and the check still compiles, without the sink defines",
      "flags" in seen and "-DVP_N=2" in seen["flags"] and not any("VP_IN_OWN" in f for f in seen["flags"]),
      seen.get("flags"))
check("no leak is reported for it", r is None, r)

os.unlink(hc); os.rmdir(tmp)
print("ALL TESTS PASSED" if not fails else f"FAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
