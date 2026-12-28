"""test_input_placement.py -- where the input sits: the object's first bytes unless the harness declares it its own
memory, or unless it is longer than the object, which cannot hold it."""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, ".."), os.path.join(HERE, "..", "common")]
import engine

fails = 0
def check(what, ok):
    global fails
    print(("  ok:   " if ok else "  FAIL: ") + what)
    fails += not ok

class T:
    def __init__(self, size, env=None):
        self.environment, self.size = env or {}, size
    def sink_bytes(self, N):
        return self.size or N

check("an input as long as the object is its first bytes", engine.input_own(T(2), 2) == 0)
check("an input shorter than the object is its first bytes", engine.input_own(T(8), 2) == 0)
check("an input longer than the object is its own memory", engine.input_own(T(1), 2) == 1)
check("the environment cannot: the harness declares the layout",
      engine.input_own(T(8, {"domain": {"sink_is_input": False}}), 2) == 0)
check("and the define follows", "VP_IN_OWN=1" in engine.sink_defines(T(1), 2))
print("\n%s (%d failures)" % ("FAILURES" if fails else "ALL TESTS PASSED", fails))
sys.exit(1 if fails else 0)
