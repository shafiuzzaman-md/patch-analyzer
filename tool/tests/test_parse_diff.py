#!/usr/bin/env python3
"""A unified diff's hunk is as long as its header says; the diff file's final newline
is not one more context line.
"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")     # the target these checks are written against
os.environ.setdefault("VP_HARNESS", "reference")   # never spend agent rounds in a test
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import from_task as ft                                                            # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

print("[parse_diff against the hunk header]")
h = ft.parse_diff("--- a/x.c\n+++ b/x.c\n@@ -1,3 +1,3 @@\n a\n-b\n+B\n c\n")["x.c"][0]
check("the diff's final newline is not a context line", [t for t, _ in h[1]] == [" ", "-", "+", " "], str(h))
h = ft.parse_diff("--- a/x.c\n+++ b/x.c\n@@ -1,3 +1,3 @@\n a\n-b\n+B\n\n")["x.c"][0]
check("a blank context line written bare is one", h[1] == [(" ", "a"), ("-", "b"), ("+", "B"), (" ", "")], str(h))
h = ft.parse_diff("--- a/x.c\n+++ b/x.c\n@@ -5 +5 @@\n-old\n+new\n")["x.c"][0]
check("a header without counts means one line each side", h == (5, [("-", "old"), ("+", "new")]), str(h))
two = ft.parse_diff("--- a/x.c\n+++ b/x.c\n@@ -1,2 +1,2 @@\n a\n-b\n+B\n@@ -9,1 +9,2 @@\n c\n+d\n")["x.c"]
check("hunks stay apart", [len(x[1]) for x in two] == [3, 2] and two[1][0] == 9, str(two))
lines = ["a", "b", "c"] * 3
check("locate finds the hunk nearest its stated line",
      ft.locate(lines, (4, [(" ", "a"), ("-", "b"), ("+", "B"), (" ", "c")])) == 3)

print("\n[a patch made against a neighbouring revision still applies]")
_lines = ["int f(void)", "{", "    /* a comment that has since moved */", "    int x = 1;",
          "    return x;", "}"]
_drift = (3, [(" ", "{"), (" ", "    /* the comment as it was */"), ("-", "    int x = 1;"),
              ("+", "    int x = 2;"), (" ", "    return x;")])
check("a hunk whose context drifted is found, at the line its context really occupies",
      ft.locate(_lines, _drift) == 1, str(ft.locate(_lines, _drift)))
_exact = (4, [(" ", "    int x = 1;"), ("-", "    return x;"), ("+", "    return x + 1;")])
check("an exact match is still preferred and located precisely",
      ft.locate(_lines, _exact) == 3, str(ft.locate(_lines, _exact)))
_gone = (3, [(" ", "{"), ("-", "    int y = 9;"), ("+", "    int y = 8;")])
check("but a hunk whose removed line is absent is refused, since that is another patch",
      ft.locate(_lines, _gone, report=False) == -1)
_far = (900, [(" ", "{"), ("-", "    int x = 1;"), ("+", "    int x = 2;")])
check("a stated position far from the truth does not prevent the match",
      ft.locate(_lines, _far) >= 0, str(ft.locate(_lines, _far)))
# what matters is not where the hunk starts but that the change lands on the right line
_applied = ft.apply_hunks(_lines, [_drift])
check("and applying a drifted hunk changes the line the patch meant, and only that one",
      _applied[3] == "    int x = 2;" and _applied[:3] == _lines[:3] and _applied[4:] == _lines[4:],
      str(_applied))

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
