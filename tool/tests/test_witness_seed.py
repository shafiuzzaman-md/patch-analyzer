"""The PoC search is handed the input the project's own PoC used.

`capture_witness` reads that input out of the project's own build. These checks follow
it intact to the search.
"""
import json, os, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
for sub in ("contract_synthesis", "common"):
    sys.path.insert(0, os.path.join(os.path.dirname(HERE), sub))
import from_task                                                            # noqa: E402

PARAMS = [("const char *", "time"), ("int", "n")]


def check(name, got, want, fails):
    if got != want:
        fails.append(f"{name}: got {got!r}, wanted {want!r}")
    print(("  ok:   " if got == want else "  FAIL: ") + name)


def written(tmp, args):
    with open(os.path.join(tmp, "witness.json"), "w") as fh:
        json.dump({"args": args}, fh)
    return tmp


def main():
    fails = []
    ptr = {"kind": "ptr", "extent": 601, "before": 0, "bytes": "00" + "41" * 8}

    # the witness is kept outside the target directory, which a refusal removes, and
    # not beside the target specs, where targetspec.load_targets would read it as a target
    with tempfile.TemporaryDirectory() as root:
        tdir = os.path.join(root, "arvo1")
        os.makedirs(os.path.join(root, "witnesses"))
        with open(os.path.join(root, "witnesses", "arvo1.json"), "w") as fh:
            json.dump({"args": {"time": {"kind": "ptr", "extent": 7, "bytes": "4242"}}}, fh)
        check("the kept copy is read when the target directory is gone",
              from_task.witness_seed(tdir, PARAMS, 0, False), (b"BB", 7), fails)
        check("and it is not beside the specs, where targetspec would read it as one",
              [f for f in os.listdir(root) if f.endswith(".json")], [], fails)

    with tempfile.TemporaryDirectory() as tmp:
        check("no witness on disk is not an error",
              from_task.witness_seed(tmp, PARAMS, 0, True), (b"", None), fails)

        written(tmp, {"time": ptr})
        check("a C string ends at its terminator, not at the object's end",
              from_task.witness_seed(tmp, PARAMS, 0, True), (b"\0", 601), fails)
        check("without a string the whole object is the input",
              from_task.witness_seed(tmp, PARAMS, 0, False),
              (bytes.fromhex(ptr["bytes"]), 601), fails)

        written(tmp, {"n": ptr})
        check("a witness for another argument is not the sink's",
              from_task.witness_seed(tmp, PARAMS, 0, True), (b"", None), fails)

        written(tmp, {"time": {"kind": "null"}})
        check("a null pointer is no input", from_task.witness_seed(tmp, PARAMS, 0, True),
              (b"", None), fails)

        with open(os.path.join(tmp, "witness.json"), "w") as fh:
            fh.write("{not json")
        check("a damaged witness falls back to the search",
              from_task.witness_seed(tmp, PARAMS, 0, True), (b"", None), fails)

    # the seed reaches the candidate list, first and once
    c = from_task.candidates(2, seed=b"\xab\xcd")
    check("the observed input is tried first", c[0], b"\xab\xcd", fails)
    check("and is not also tried later", c.count(b"\xab\xcd"), 1, fails)
    check("a seed of the wrong length is left out",
          b"\xab" in from_task.candidates(2, seed=b"\xab"), False, fails)

    # the module's own literals reach the search
    src = open(os.path.join(os.path.dirname(HERE), "contract_synthesis", "from_task.py")).read()
    # and the search that runs every round gets the seed too, not only the one at
    # target derivation
    csrc = open(os.path.join(os.path.dirname(HERE), "contract_synthesis", "contract.py")).read()
    check("the per-round search is given the witness as well",
          "from_task.candidates(N, string, module_text, seed)" in csrc, True, fails)
    check("and it strips the spec's a_ prefix to match the witness's keys",
          'n[2:] if n.startswith("a_") else n' in csrc, True, fails)

    check("find_poc passes the module text through",
          "candidates(n, string, text=module, seed=seed)" in src, True, fails)

    # the relations between the arguments, which the seed alone does not carry: a
    # pointer the witness ties to the sink points into the sink's object
    P3 = [("char * const", "buffer"), ("const char * const", "end"), ("int * const", "length")]
    with tempfile.TemporaryDirectory() as tmp:
        def tie(rel, extent=2):
            with open(os.path.join(tmp, "witness.json"), "w") as fh:
                json.dump({"args": {"buffer": {"kind": "ptr", "extent": extent,
                                               "bytes": "3320"}}, "relations": rel}, fh)
            return from_task.witness_tied(tmp, P3, 0)

        check("a pointer at the object's end is written as one past the input",
              tie([{"of": "end", "to": "buffer", "delta": 2}]), {1: None}, fails)
        check("a pointer inside the object keeps its offset",
              tie([{"of": "end", "to": "buffer", "delta": 1}]), {1: 1}, fails)
        check("a relation to something other than the sink is not the sink's",
              tie([{"of": "end", "to": "length", "delta": 2}]), {}, fails)
        check("an argument the signature does not name is ignored",
              tie([{"of": "nowhere", "to": "buffer", "delta": 2}]), {}, fails)
        check("a witness with no relations ties nothing", tie([]), {}, fails)

    check("a tied argument points into the sink's object, not at a block of its own",
          from_task.call_parts("g", P3, 0, None, "buf", "N", {1: None})[1],
          "g((char * const)buf, (const char * const)(buf + N), (int * const)vp_a2)", fails)
    check("and its block is not declared either",
          from_task.call_parts("g", P3, 0, None, "buf", "N", {1: None})[0],
          ["long long vp_a2[8] = {0};"], fails)
    check("without a witness every other pointer is still a zeroed block",
          from_task.call_parts("g", P3, 0, None, "buf", "N")[1],
          "g((char * const)buf, (const char * const)vp_a1, (int * const)vp_a2)", fails)

    # "none found" must mean the search ran, not that the module failed to compile
    src = open(os.path.join(os.path.dirname(HERE), "contract_synthesis", "from_task.py")).read()
    check("a search that never ran does not report none found",
          "not searched for: the module does not compile yet" in src, True, fails)

    # the observed length is tried before the ladder
    check("the observed length comes first", from_task.poc_lengths(130, observed=1),
          (1, 2, 3, 4, 130), fails)
    check("an observed length already in the ladder is not tried twice",
          from_task.poc_lengths(None, observed=3), (3, 2, 4), fails)
    check("no witness leaves the ladder alone", from_task.poc_lengths(130), (2, 3, 4, 130), fails)

    print("FAILURES" if fails else "ALL TESTS PASSED")
    for f in fails:
        print(" -", f)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
