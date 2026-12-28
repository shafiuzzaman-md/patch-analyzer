#!/usr/bin/env python3
"""From_task applies a hunk that adds a standard header's #include (for example a patch that adds
`#include <limits.h>` and a helper that uses INT_MAX, which does not build without the line).

1. noise_hunk(): a hunk that adds a standard header's #include is not noise; one that adds the program's own
   header, a comment or a blank line still is.
2. code_hunks() and apply_hunks(): the patched file holds the line.
3. changed_lines(): the #include line is no changed code.
4. capture.carry_includes(): the program's file with the candidate's F gets the line the candidate's file adds.

Ends with ALL TESTS PASSED.
"""
import os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
import from_task as FT, capture                                         # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:900]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


VUL = """/* Annotation handling */

#include "pdf_int.h"
#include "pdf_stack.h"

typedef struct { int length; } pdf_name;

static int draw(pdf_name *n)
{
    int k = n->length;
    return k;
}
"""

DIFF = """--- a/pdf/pdf_annot.c
+++ b/pdf/pdf_annot.c
@@ -1,5 +1,7 @@
 /* Annotation handling */
 
+#include <limits.h>
+
 #include "pdf_int.h"
 #include "pdf_stack.h"
 
@@ -8,6 +10,6 @@
 static int draw(pdf_name *n)
 {
-    int k = n->length;
+    int k = n->length > INT_MAX ? INT_MAX : n->length;
     return k;
 }
"""

OWN = DIFF.replace("#include <limits.h>", '#include "pdf_extra.h"')
NOTE = DIFF.replace("#include <limits.h>", "/* a note */")

hunks = FT.parse_diff(DIFF)["pdf/pdf_annot.c"]
check("the diff has two hunks", len(hunks) == 2, hunks)
check("a hunk that adds a standard header's #include is not noise", not FT.noise_hunk(hunks[0]))
check("a hunk that adds the program's own header is noise", FT.noise_hunk(FT.parse_diff(OWN)["pdf/pdf_annot.c"][0]))
check("a hunk that adds a comment is noise", FT.noise_hunk(FT.parse_diff(NOTE)["pdf/pdf_annot.c"][0]))
check("code_hunks keeps both hunks", len(FT.code_hunks(hunks)) == 2)
check("code_hunks drops the program's own header's hunk",
      len(FT.code_hunks(FT.parse_diff(OWN)["pdf/pdf_annot.c"])) == 1)

lines = VUL.split("\n")
patched = FT.apply_hunks(lines, FT.code_hunks(hunks))
check("the patched file holds the #include", "#include <limits.h>" in patched, patched[:6])
check("the #include precedes the program's own", patched.index("#include <limits.h>") < patched.index('#include "pdf_int.h"'))
touched = FT.changed_lines(lines, hunks)
check("the #include line is no changed code", touched == {10}, touched)

cand = "\n".join(patched)
out = capture.carry_includes(VUL, cand, capture.splice_candidate(VUL, cand, "draw"), "draw", VUL)
check("the program's file with the candidate's F gets the #include", "#include <limits.h>\n" in (out or ""), out)
check("the candidate's F is in it", "INT_MAX ? INT_MAX" in (out or ""))
bare = "\n".join(FT.apply_hunks(lines, [hunks[1]]))
out0 = capture.carry_includes(VUL, bare, capture.splice_candidate(VUL, bare, "draw"), "draw", VUL)
check("without the line in the candidate's file nothing is carried", "limits.h" not in (out0 or ""), out0)

print("ALL TESTS PASSED" if not fails else f"FAILURES: {fails}")
sys.exit(1 if fails else 0)
