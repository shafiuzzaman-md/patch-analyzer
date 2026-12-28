"""probes.strip_local_stores takes each name's first assignment from a table built once per function, so
a function of n pointer reloads through getelementptrs is stripped in time linear in n, not n^2 (one scan
from the function's first line per reload). The table does not change what is stripped."""
import os, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis")]
import probes                                                          # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


def module(n):
    """One function: n pointer reloads through getelementptrs off a parameter, each stored into a
    local whose store callback is the call's own, and one store through the parameter."""
    body = ["define void @fix(i8** %t, i8* %o) {", "entry:", "  %q = alloca i8*, align 8",
            "  %qc = bitcast i8** %q to i64*", "  %tc = bitcast i8** %t to i64*"]
    for i in range(n):
        body += ["  %%p%d = getelementptr inbounds i8*, i8** %%t, i64 %d" % (i, i),
                 "  %%v%d = load i8*, i8** %%p%d, align 8" % (i, i),
                 "  call void @__sanitizer_cov_store8(i64* %qc)",
                 "  store i8* %%v%d, i8** %%q, align 8" % i]
    body += ["  call void @__sanitizer_cov_store8(i64* %tc)", "  store i8* %o, i8** %t, align 8",
             "  ret void", "}", "declare void @__sanitizer_cov_store8(i64*)"]
    return "\n".join(body) + "\n"


small, k = probes.strip_local_stores(module(3), entry=("fix",))
check("the local's store callbacks go, the one through the parameter stays",
      k == 3 and small.count("@__sanitizer_cov_store8(i64* %qc)") == 0
      and small.count("@__sanitizer_cov_store8(i64* %tc)") == 1, small)
n = 6000
t = time.time()
_out, k = probes.strip_local_stores(module(n), entry=("fix",))
dt = time.time() - t
check("%d reloads through getelementptrs are stripped in linear time (under 5 s)" % n,
      k == n and dt < 5.0, "%d removed in %.1fs" % (k, dt))
print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
