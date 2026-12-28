"""splice_block_coverage leaves out a block no input can reach.

At -O0 clang leaves a block after a noreturn call in a branch, which LLVM prints with
"No predecessors!". Such a block is not counted in the reported coverage.
"""
import os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common"))
import probes                                                              # noqa: E402

# entry, one branch, a block reached only by a phi, and one nothing names
LL = """define i32 @f(i32 %0) {
  %2 = icmp slt i32 %0, 4
  br i1 %2, label %3, label %4

3:                                                ; preds = %1
  br label %5

4:                                                ; preds = %1
  call void @abort()
  unreachable

6:                                                ; No predecessors!
  br label %5

5:                                                ; preds = %3, %6
  %7 = phi i32 [ 1, %3 ], [ 2, %6 ]
  ret i32 %7
}

declare void @abort()
"""


def check(name, got, want, fails):
    if got != want:
        fails.append(f"{name}: got {got!r}, wanted {want!r}")
    print(("  ok:   " if got == want else "  FAIL: ") + name)


def main():
    fails = []
    text, n = probes.splice_block_coverage(LL, "f")
    check("the block nothing names is out of the count", n, 4, fails)
    check("and is left unprobed", "6:                                                ; No predecessors!\n  br label %5" in text, True, fails)
    check("every other block is probed", text.count("call void @vp_cov_hit"), 4, fails)
    check("the numbering stays dense, so the bitmap has no gap",
          sorted(int(x) for x in __import__("re").findall(r"@vp_cov_hit\(i32 (\d+)\)", text)),
          [0, 1, 2, 3], fails)
    check("a block named only by a phi is still reached, so it is counted",
          "%7 = phi" in text, True, fails)
    check("the declaration is spliced in once", text.count("declare void @vp_cov_hit(i32)"), 1, fails)

    _, m = probes.splice_block_coverage(LL, "nosuch")
    check("a function that is not there counts nothing", m, 0, fails)

    print("FAILURES" if fails else "ALL TESTS PASSED")
    for f in fails:
        print(" -", f)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
