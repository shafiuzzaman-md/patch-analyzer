# An inverted condition, `if (!x)` for `if (x)`, differs from the original only in
# the order of a branch's two targets. The region diff must report it.
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "common"))
import regiondiff as rd

LL = """define i32 @f(i32 %a) {
entry:
  %c = icmp eq i32 %a, 0
  br i1 %c, label %then, label %else
then:
  %x = add i32 %a, 1
  br label %join
else:
  %y = add i32 %a, 2
  br label %join
join:
  %r = phi i32 [ %x, %then ], [ %y, %else ]
  ret i32 %r
}
"""
INV = LL.replace("br i1 %c, label %then, label %else", "br i1 %c, label %else, label %then")

r = rd.region(LL, INV, "f")
same = rd.region(LL, LL, "f")
print(f"inverted condition: R_v={len(r.R_v)} R_p={len(r.R_p)}; identical: R_v={len(same.R_v)} R_p={len(same.R_p)}")
ok = (len(r.R_v) == 1 and len(r.R_p) == 1 and r.R_v[0].label == "entry"
      and not same.R_v and not same.R_p)
print("RESULT: PASS -- swapped successors are a changed block" if ok else "RESULT: FAIL")
sys.exit(0 if ok else 1)
