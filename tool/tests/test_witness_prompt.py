"""The agent's prompt carries what the program's own crashing run passed the function."""
import json, os, sys, tempfile, types

HERE = os.path.dirname(os.path.abspath(__file__))
for sub in ("contract_synthesis", "common"):
    sys.path.insert(0, os.path.join(os.path.dirname(HERE), sub))
import synthesize                                                          # noqa: E402

WITNESS = {
    "args": {
        "buffer": {"kind": "ptr", "extent": 2, "before": 15, "measured": True,
                   "capped": False, "bytes": "3320"},
        "end": {"kind": "ptr", "extent": 0, "before": 17, "measured": True,
                "capped": False, "bytes": ""},
        "size": {"kind": "int", "value": 99},
        "nothing": {"kind": "null"},
        "opaque": {"kind": "ptr", "extent": -1, "before": -1, "measured": False,
                   "capped": False, "bytes": ""},
    },
    "relations": [{"of": "end", "to": "buffer", "delta": 2}],
}


def check(name, got, want, fails):
    if got != want:
        fails.append(f"{name}: got {got!r}, wanted {want!r}")
    print(("  ok:   " if got == want else "  FAIL: ") + name)


def written(root, name, payload):
    os.makedirs(os.path.join(root, "witnesses"), exist_ok=True)
    with open(os.path.join(root, "witnesses", name + ".json"), "w") as fh:
        json.dump(payload, fh)
    return types.SimpleNamespace(name=name, spec_file=os.path.join(root, name + ".json"))


def main():
    fails = []
    with tempfile.TemporaryDirectory() as root:
        t = written(root, "log_sink_input", WITNESS)
        said = synthesize.witness_facts(t)

        check("the object is given on both sides of the pointer",
              "pointing 15 bytes into its object" in said and "the object is 17 bytes" in said,
              True, fails)
        check("the bytes it actually held are quoted", "b'3 '" in said, True, fails)
        check("an integer argument is given by value", "size = 99" in said, True, fails)
        check("a null argument says so", "nothing was NULL" in said, True, fails)
        check("an unmeasurable pointer is not given a made-up size",
              "opaque: pointing" not in said and "could not be measured" in said, True, fails)
        check("the relation between two pointers is stated",
              "end was buffer + 2, the same object" in said, True, fails)
        check("it is marked as one call, not the domain",
              "One call, not the domain" in said, True, fails)
        check("no double space where the sentence is joined", "not  the" in said, False, fails)

        capped = {"args": {"p": {"kind": "ptr", "extent": 1 << 18, "before": 0,
                                 "measured": True, "capped": True, "bytes": "41" * 8}}}
        c = synthesize.witness_facts(written(root, "capped", capped))
        check("a measurement that hit the limit is given as a floor",
              "or more addressable bytes ahead" in c, True, fails)

        gone = types.SimpleNamespace(name="absent",
                                     spec_file=os.path.join(root, "absent.json"))
        check("no witness adds nothing to the prompt", synthesize.witness_facts(gone), "", fails)

        with open(os.path.join(root, "witnesses", "broken.json"), "w") as fh:
            fh.write("{not json")
        b = types.SimpleNamespace(name="broken", spec_file=os.path.join(root, "broken.json"))
        check("a damaged witness adds nothing either", synthesize.witness_facts(b), "", fails)

    src = open(os.path.join(os.path.dirname(HERE), "contract_synthesis",
                            "synthesize.py")).read()
    check("and the prompt has a place for it, ahead of the module", src.index("{witness}") < src.index("THE MODULE"), True, fails)

    print("FAILURES" if fails else "ALL TESTS PASSED")
    for f in fails:
        print(" -", f)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
