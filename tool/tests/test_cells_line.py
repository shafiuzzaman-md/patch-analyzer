"""cells_line parses the line count.py prints, including the non-numeric `counting=` field.

The `counting=` word (exact, split or fallback) decides the counter, the mode and the impact status
record_run files.
"""
import os, sys, json, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import record_run                                                          # noqa: E402

LINE = ("cells removed=22528 remaining=0 introduced=0 divergent=0 equivalent=43008 "
        "trivially_equivalent=1536 total=65536 domain=65536 uncounted=0 "
        "equivalent_pct=100.0 counting={}")


def check(name, got, want, fails):
    if got != want:
        fails.append(f"{name}: got {got!r}, wanted {want!r}")
    print(("  ok:   " if got == want else "  FAIL: ") + name)


def main():
    fails = []
    c = record_run.cells_line("noise\n" + LINE.format("exact") + "\n")
    check("the line with a word in it is read, not refused", c is not None, True, fails)
    check("counts stay integers", c["removed"], 22528, fails)
    check("a ratio stays a number", c["equivalent_pct"], 100.0, fails)
    check("and the word stays a word", c["counting"], "exact", fails)
    check("split is read the same way",
          record_run.cells_line(LINE.format("split"))["counting"], "split", fails)
    check("fallback is read the same way",
          record_run.cells_line(LINE.format("fallback"))["counting"], "fallback", fails)
    check("a transcript without the line still gives nothing",
          record_run.cells_line("no cells here\n"), None, fails)

    src = open(record_run.__file__).read()
    check("the counter is named by how the cells were counted, not always ganak",
          '"ganak" if counting == "exact" else "ganak+approxmc"' in src, True, fails)
    check("and an estimate is not filed as EXACT",
          '"ESTIMATED" if est else "EXACT"' in src, True, fails)
    check("the word is taken out of the cells, so the cells stay counts",
          'cells.pop("counting", "exact")' in src, True, fails)

    # the manifest's impact status says the same as count.json's mode
    for word, want in (("exact", "EXACT"), ("split", "ESTIMATED"), ("fallback", "ESTIMATED")):
        check(f"an impact counted {word} is filed with status {want}",
              record_run.impact_status(LINE.format(word) + "\n")["status"], want, fails)
    check("and a partial one keeps its signal, estimated or not",
          record_run.impact_status(LINE.format("fallback") + "\nCOUNT_INCOMPLETE: the exploration "
                                   "stopped early\n")["status"], "COUNT_INCOMPLETE", fails)

    print("FAILURES" if fails else "ALL TESTS PASSED")
    for f in fails:
        print(" -", f)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
