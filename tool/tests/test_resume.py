"""A run that ends AGENT_UNAVAILABLE resumes with the rounds it already spent.

Only that case resumes. A run that exhausted its rounds has nothing left to carry, and a
run stopped for another reason may have stopped because of what it had already done.
"""
import json, os, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
for sub in ("contract_synthesis", "common"):
    sys.path.insert(0, os.path.join(os.path.dirname(HERE), sub))
import synthesize                                                          # noqa: E402

HIST = [{"round": 1, "signal": "BUILD_FAILED", "detail": "no such header"},
        {"round": 2, "signal": "POC_NOT_FOUND", "detail": "nothing faults"}]


def check(name, got, want, fails):
    if got != want:
        fails.append(f"{name}: got {got!r}, wanted {want!r}")
    print(("  ok:   " if got == want else "  FAIL: ") + name)


def written(root, rec):
    with open(os.path.join(root, "synthesis.json"), "w") as fh:
        json.dump(rec, fh)
    return root


def main():
    fails = []
    with tempfile.TemporaryDirectory() as root:
        check("no record at all resumes nothing",
              synthesize.resume_from(root), ([], None, ""), fails)

        written(root, {"history": HIST, "unavailable": "429 rate limited"})
        hist, sig, det = synthesize.resume_from(root)
        check("an agent outage carries its rounds forward", len(hist), 2, fails)
        check("and the last signal, so the next round answers it", sig, "POC_NOT_FOUND", fails)
        check("with its detail", det, "nothing faults", fails)

        written(root, {"history": HIST})
        check("a run that ended any other way starts clean",
              synthesize.resume_from(root), ([], None, ""), fails)

        written(root, {"history": [], "unavailable": "429"})
        check("an outage before the first round carries nothing",
              synthesize.resume_from(root), ([], None, ""), fails)

        with open(os.path.join(root, "synthesis.json"), "w") as fh:
            fh.write("{not json")
        check("a damaged record is not an error",
              synthesize.resume_from(root), ([], None, ""), fails)

    src = open(os.path.join(os.path.dirname(HERE), "contract_synthesis",
                            "synthesize.py")).read()
    check("and the loop starts where the last one stopped",
          "for rnd in range(start, start + rounds):" in src, True, fails)
    check("the budget is this run's, not a total, so a long carry still does work",
          "start = len(history)" in src, True, fails)

    print("FAILURES" if fails else "ALL TESTS PASSED")
    for f in fails:
        print(" -", f)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
