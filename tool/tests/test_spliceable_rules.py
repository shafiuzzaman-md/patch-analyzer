#!/usr/bin/env python3
"""A criteria rule rooted at a global the program's file never spells is left out of the splice
(where the analysed module's closure renames `iso_ops` to closure_iso_ops, a probe naming it
does not build in the program's file). Rules on parameters and
on globals the file spells are kept."""
import os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis")]
import capture                                                        # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

F = """struct ops { int (*fci)(char *, int); };
static const struct ops *iso_ops = 0;
static int table[4];
int F(char *buf, int n) {
    table[0] = n;
    return iso_ops ? iso_ops->fci(buf, n) : buf[n];
}
"""
obj = {"array": None, "enclosing": False, "size": 8}
rules = [{"root": {"param": 0}, "hops": [], "object": dict(obj, size=16), "role": "target", "why": "sink"},
         {"root": {"global": "closure_iso_ops"}, "hops": [{"off": 0, "size": 8}], "object": obj,
          "role": "path", "why": "dominates"},
         {"root": {"global": "table"}, "hops": [], "object": dict(obj, size=16), "role": "path",
          "why": "dominates"}]
fn = getattr(capture, "spliceable_rules", None)
check("capture.spliceable_rules exists", fn is not None)
kept = fn(rules, F) if fn else rules
check("the rule on a global the file never spells is left out",
      not any((r["root"].get("global") == "closure_iso_ops") for r in kept), str(kept))
check("the parameter rule and the spelled global's rule are kept",
      [r["root"] for r in kept] == [{"param": 0}, {"global": "table"}], str(kept))
check("no rules given stays None", (fn(None, F) if fn else 0) is None)

if shutil.which("clang-14"):
    probed, _a, _b = capture.instrument(F, "F", [("char *", "buf"), ("int", "n")], ["table"], rules=kept)
    d = tempfile.mkdtemp(prefix="vp_splice_rules_")
    open(os.path.join(d, "p.c"), "w").write(probed.replace("%%", "%"))
    r = subprocess.run(["clang-14", "-fsyntax-only", "-w", os.path.join(d, "p.c")], capture_output=True, text=True)
    check("the probe built from the kept rules compiles", r.returncode == 0, r.stderr[-300:])
    shutil.rmtree(d, ignore_errors=True)
else:
    print("  skip: no clang-14")

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
