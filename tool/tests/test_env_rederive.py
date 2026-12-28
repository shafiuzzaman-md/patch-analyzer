"""The environment is derived again each round until both the checker and the domain are,
and a derived checker is kept and saved even when the domain is not."""
import json, os, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, ".."), os.path.join(HERE, "..", "common"),
                os.path.join(HERE, "..", "contract_synthesis")]
import synthesize, from_task, contract

fails = 0
def check(what, ok):
    global fails
    print(("  ok:   " if ok else "  FAIL: ") + what)
    fails += not ok

CK = {"status": "READY", "base": {"kind": "field", "of": {"kind": "param", "index": 0, "name": "ctx"}},
      "size": 65584, "predicate": "0 <= off && off + 8 <= 65584", "reads": "the bound is on a field of ctx",
      "class": "heap-buffer-overflow", "line": 560}
DM = {"status": "UNKNOWN", "reason": "the index is read through entry"}
derived = {"status": "UNKNOWN", "reason": DM["reason"], "checker": CK, "domain": DM}

class T: pass
def target(env):
    d = tempfile.mkdtemp(); spec = os.path.join(d, "t.json")
    json.dump({"name": "t", "environment": env}, open(spec, "w"))
    t = T(); t.spec_file = spec; t.environment = env; t.directory = d; t.cflags = []
    t.function = "f"; t.report = {}; t.params = [("pdf_context *", "a_ctx")]
    return t

real = from_task.derive_environment
try:
    from_task.derive_environment = lambda *a, **k: derived
    print("[a stale environment that is not pending is derived again]")
    t = target({"status": "UNKNOWN", "pending": False, "checker": None, "domain": None})
    got = synthesize.derive_environment(t)
    check("the checker derived this round replaces the stale one", got["checker"]["status"] == "READY")
    saved = json.load(open(t.spec_file))["environment"]
    check("and it is saved though the domain is unknown", (saved.get("checker") or {}).get("status") == "READY")
    check("the unknown domain is kept as unknown", saved["domain"]["status"] == "UNKNOWN")

    print("[a round whose module cannot be read keeps the earlier environment]")
    from_task.derive_environment = lambda *a, **k: {"status": "UNKNOWN", "pending": False,
                                                    "reason": "the module does not compile: x"}
    t = target({"status": "UNKNOWN", "pending": False, "reason": DM["reason"], "checker": CK, "domain": DM})
    got = synthesize.derive_environment(t)
    check("the derived checker survives a round that does not compile", got["checker"]["status"] == "READY")

    print("[a READY environment is left alone]")
    from_task.derive_environment = lambda *a, **k: (_ for _ in ()).throw(AssertionError("called"))
    t = target({"status": "READY", "checker": CK, "domain": {"status": "READY", "n": 2}})
    check("no derivation is run", synthesize.derive_environment(t)["domain"]["n"] == 2)
finally:
    from_task.derive_environment = real

print("[the contract records the object in the program's terms]")
t = T(); t.environment = derived; t.function = "f"
spec = contract.specification(t)
check("a derived checker makes the specification READY", spec["status"] == "READY")
check("with the base the slice named", spec["bound"]["object"] == CK["base"])
check("and the domain rule left unset", spec["domain"]["rule"] is None)

print("\n%s (%d failures)" % ("FAILURES" if fails else "ALL TESTS PASSED", fails))
sys.exit(1 if fails else 0)
