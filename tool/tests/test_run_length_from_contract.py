#!/usr/bin/env python3
"""A run given no length takes the admitted contract's before the engine's.

1. One contract on disk: its length, whatever the engine derived.
2. No contract on disk: the engine's length.
3. Several contracts: the engine's length; a given length and a pinned one still win.

Ends with ALL TESTS PASSED.
"""
import os, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
TMP = tempfile.mkdtemp(prefix="vp_test_run_length_from_contract_")
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"),
                os.path.join(SRC, "differential_analysis"), SRC]
import vp_layout as L, targetspec, contract as C                       # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:900]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


def target(env):
    return targetspec._from_dict({"name": "envx", "function": "f", "ret": "int", "params": [],
                                  "sink_arg": 0, "dir": "envx", "environment": env}, "/tmp")


def contract_at(n, sink=True):
    open(os.path.join(TMP, "contract_envx_N%d%s.json" % (n, "_sink" if sink else "")), "w").write("{}")


L.WORK, L.DEFAULT_N = TMP, None
os.environ["VP_SINK_OBJECT"] = "1"
ready = target({"status": "READY", "domain": {"n": 4}})

print("[no contract on disk]")
check("the engine's length", C.resolve_input_bytes(ready) == 4, C.resolve_input_bytes(ready))

print("\n[one contract on disk]")
contract_at(7)
open(os.path.join(TMP, "contract_envx_N7_sink_impact_patched.json"), "w").write("{}")
check("the contract's length, not the engine's", C.resolve_input_bytes(ready) == 7, C.resolve_input_bytes(ready))
check("with no derivation too", C.resolve_input_bytes(target({})) == 7)
check("a given length still wins", C.resolve_input_bytes(ready, 2) == 2)
L.DEFAULT_N = 9
check("a pinned length still wins", C.resolve_input_bytes(ready) == 9)
L.DEFAULT_N = None
del os.environ["VP_SINK_OBJECT"]
check("a contract of the other kind is not this run's", C.resolve_input_bytes(ready) == 4)
os.environ["VP_SINK_OBJECT"] = "1"

print("\n[several contracts on disk]")
contract_at(64)
check("the engine's length", C.resolve_input_bytes(ready) == 4, C.resolve_input_bytes(ready))
try:
    C.resolve_input_bytes(target({}))
    check("with no derivation the run asks which", False)
except SystemExit as e:
    check("with no derivation the run asks which", "say which with --n" in str(e), e)

print("\n" + ("ALL TESTS PASSED" if not fails else "FAILED: %s" % fails))
sys.exit(1 if fails else 0)
