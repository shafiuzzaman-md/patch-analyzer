#!/usr/bin/env python3
"""A candidate whose branch leads to a different existing block is not matched by shape alone: a shape ranks a
branch's targets among its own targets only, so the code behind the retargeted edge would go unprobed. region()
moves every pair aligned_differences reports into R_v and R_p. Checked on a toy pair of functions whose entry branch
is retargeted from y to z (same relative order); and that identical functions and a plain inserted block are
unchanged. Ends with ALL TESTS PASSED."""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common"))
import regiondiff as rd                                                  # noqa: E402

fails = []
def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name + (f"   {str(detail)[:600]}" if detail and not ok else ""))
    if not ok:
        fails.append(name)

def fn(entry_target, extra=""):
    return f"""define i32 @f(i32 %c, i32* %p) {{
entry:
  %t = icmp eq i32 %c, 0
  br i1 %t, label %x, label %{entry_target}
x:
  store i32 1, i32* %p
  br label %end
y:
  store i32 2, i32* %p
  br label %end
z:
  store i32 3, i32* %p
  br label %end
{extra}end:
  ret i32 0
}}
"""

vul = fn("y")
cnd = fn("z")
d = rd.region(vul, cnd, "f")
labels_v = sorted(b.label for b in d.R_v)
labels_p = sorted(b.label for b in d.R_p)
check("the retargeted pair is in the modified region (vulnerable y, candidate z)",
      labels_v == ["y"] and labels_p == ["z"], (labels_v, labels_p))
check("no unprobed pair is left", rd.aligned_differences(vul, cnd, "f", d) == [], rd.aligned_differences(vul, cnd, "f", d))
same = rd.region(vul, vul, "f")
check("identical functions: no change", same.R_v == [] and same.R_p == [], (same.R_v, same.R_p))
ins = fn("y", extra="w:\n  store i32 4, i32* %p\n  br label %end\n")
di = rd.region(vul, ins, "f")
check("an inserted unreachable block is the change, and nothing else moves",
      [b.label for b in di.R_v] == [] and [b.label for b in di.R_p] == ["w"], ([b.label for b in di.R_v], [b.label for b in di.R_p]))

print("ALL TESTS PASSED" if not fails else "FAILED: %d" % len(fails))
sys.exit(1 if fails else 0)
