"""A READY environment derived once the closure exists is written to the target's file,
so every later build reads the layout the contract was admitted under."""
import json, os, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, ".."), os.path.join(HERE, "..", "common"),
                os.path.join(HERE, "..", "contract_synthesis")]
import synthesize

fails = 0
def check(what, ok):
    global fails
    print(("  ok:   " if ok else "  FAIL: ") + what)
    fails += not ok

d = tempfile.mkdtemp()
spec = os.path.join(d, "t.json")
with open(spec, "w") as fh:
    json.dump({"name": "t", "environment": {"status": "UNKNOWN", "pending": True}, "other": 1}, fh)
env = {"status": "READY", "domain": {"sink_is_input": False}}
synthesize.save_environment(spec, env)
got = json.load(open(spec))
check("the environment is replaced by the derived one", got["environment"] == env)
check("the rest of the file is kept", got["other"] == 1 and got["name"] == "t")
check("no temporary file is left", os.listdir(d) == ["t.json"])
synthesize.save_environment(os.path.join(d, "missing.json"), env)
check("a missing file is left missing", not os.path.exists(os.path.join(d, "missing.json")))

class T: pass
t = T(); t.spec_file = spec; t.environment = {"status": "READY"}
check("a READY environment is not derived again", synthesize.derive_environment(t) == {"status": "READY"})
print("\n%s (%d failures)" % ("FAILURES" if fails else "ALL TESTS PASSED", fails))
sys.exit(1 if fails else 0)
