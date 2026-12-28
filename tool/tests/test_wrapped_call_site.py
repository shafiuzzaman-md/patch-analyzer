#!/usr/bin/env python3
"""A wrapped call site the build's errors name is left unwrapped alone, and F's other calls keep their
recording (capture.unbuilt_sites, wrap_calls' "unbuilt"). The shape is a call through a function pointer
inside a macro: the IR places the call at the macro's name, and a wrapper that takes the name for the callee
expression does not build.
Needs clang-14. Ends with ALL TESTS PASSED."""
import os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis")]
import capture                                                         # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name)
    if not ok:
        fails.append(f"{name}: {str(detail)[:1200]}")


if not shutil.which("clang-14"):
    print("SKIPPED: no clang-14"); sys.exit(0)

F = """struct dbg { void (*copy)(void *, const void *, unsigned long); int n; };
extern int helper(int);
#define READ_CK(d, dest, src, len) do { unsigned long vt = 0; (d)->copy(&vt, (src), (len)); (dest) = (int) vt; } while (0)
int F(struct dbg *d, const unsigned char *p) {
    int a = 0, b;
    READ_CK(d, a, p, 2);
    b = helper(a);
    d->copy(&b, p, 1);
    return a + b;
}
"""
tmp = tempfile.mkdtemp(prefix="vp_test_wrapped_call_site_", dir=os.environ.get("TMPDIR"))
def path(n): return os.path.join(tmp, n)
def run(*a, **k): return subprocess.run(list(a), capture_output=True, text=True, **k)
open(path("f.c"), "w").write(F)
ll = run("clang-14", "-S", "-emit-llvm", "-g", "-O0", path("f.c"), "-o", "-").stdout
sites = capture.call_sites(ll, "F")
ind = sorted((k for k, v in sites.items() if v.get("indirect")), key=lambda k: sites[k]["locs"][0])
check("F's two calls through d->copy are indirect sites, the first at the macro's name",
      len(ind) == 2 and tuple(sites[ind[0]]["locs"][0]) == (6, 5), {k: sites[k].get("locs") for k in sites})
hid, plain = ind[0], ind[1]

PRE = (r"""
struct vpc_hop { long off; unsigned long size; long each; long lo; };
static int vpc_follow;
""" + capture.carver_c() + r"""
int __asan_address_is_poisoned(void const volatile *p) { (void)p; return 0; }
int __sanitizer_get_ownership(const void *p) { (void)p; return 0; }
unsigned long __sanitizer_get_allocated_size(const void *p) { (void)p; return 0; }
""").replace("%%", "%")
open(path("pre.h"), "w").write(PRE)
MAIN = r"""
int helper(int v) { return v + 1; }
static void cp(void *d, const void *s, unsigned long n) { __builtin_memcpy(d, s, n); }
int main(void) {
    struct dbg dd; unsigned char in[2] = {3, 0};
    dd.copy = cp; dd.n = 0;
    vpc_rr_on = 1;
    return F(&dd, in) == 6 ? 0 : 1;
}
"""


def build(text):
    """The wrapped F as the capture builds it: its lines keep their numbers, the probe's code comes by -include."""
    open(path("w.c"), "w").write(text + MAIN)
    return run("clang-14", "-O0", "-g", "-Wno-everything", "-include", path("pre.h"), path("w.c"), "-o", path("w"))


start = F.index("int F")
w1, ids1 = capture.wrap_calls(F, start, len(F), sites)
check("the finding: the macro's name is taken for the callee expression", "vpf = (READ_CK)" in w1 and hid in ids1, w1)
b1 = build(w1)
check("the finding: that wrapped call does not build", b1.returncode != 0 and "READ_CK" in b1.stderr, b1.stderr[-600:])
left = capture.unbuilt_sites(b1.stderr, path("w.c"), capture.wrap_calls.lines)
check("the errors name the macro's site and no other", sorted(left) == [hid], (left, b1.stderr[-600:]))
check("with the error's own text", "READ_CK" in (left.get(hid) or ""), left)

for nm, why in left.items():
    sites[nm]["unbuilt"] = "its wrapped call does not build: " + why
w2, ids2 = capture.wrap_calls(F, start, len(F), sites)
check("the site is left as the program spells it", w2.split("\n")[5] == F.split("\n")[5], w2.split("\n")[5])
check("it is not recorded, with its reason", hid not in ids2
      and capture.wrap_calls.skipped.get(hid, "").startswith("its wrapped call does not build"),
      (ids2, capture.wrap_calls.skipped))
check("the other call through the pointer and the direct call stay wrapped", plain in ids2 and "helper" in ids2
      and "vpc_rr_i(%d," % ids2.get(plain, -1) in w2, (ids2, w2))
check("no line moves", len(w2.split("\n")) == len(F.split("\n")))
b2 = build(w2)
check("the probe builds", b2.returncode == 0, b2.stderr[-600:])
pr = run(path("w")) if b2.returncode == 0 else None
check("the probed F computes what it computes unwrapped", pr is not None and pr.returncode == 0,
      pr and (pr.returncode, pr.stderr[-300:]))
out = "\n".join(ln for ln in (pr.stderr if pr else "").split("\n") if ln.startswith("VPR"))
recs = capture.parse_calls(out, ids2)
check("the two wrapped calls are recorded once each", len(recs.get(plain) or []) == 1 and len(recs.get("helper") or []) == 1,
      {k: len(v) for k, v in recs.items()})
check("the unwrapped call ran the program's function: helper got the value it read (3)",
      ((recs.get("helper") or [{}])[0].get("ret") or "").startswith("04"), recs.get("helper"))

# unbuilt_sites alone
E = "/src/p/lib/f.h:%d:9: error: use of undeclared identifier 'M'\n"
spans = {"outer": [(10, 14)], "inner": [(12, 12)], "next": [(20, 20)]}
check("an error on a line of two nested wrapped calls names the inner one",
      capture.unbuilt_sites(E % 12, "/src/p/lib/f.h", spans) == {"inner": "use of undeclared identifier 'M'"})
check("an error on a line only the outer call spans names the outer one",
      sorted(capture.unbuilt_sites(E % 13, "/src/p/lib/f.h", spans)) == ["outer"])
check("an error on a line no wrapped call spans names none", capture.unbuilt_sites(E % 17, "/src/p/lib/f.h", spans) == {})
check("an error in another file names none", capture.unbuilt_sites(E % 12, "/src/p/lib/g.h", spans) == {})
check("a warning names none",
      capture.unbuilt_sites((E % 12).replace("error:", "warning:"), "/src/p/lib/f.h", spans) == {})
check("two errors name two sites", sorted(capture.unbuilt_sites(E % 12 + E % 20, "/src/p/lib/f.h", spans)) == ["inner", "next"])
check("no wrapped call, no site", capture.unbuilt_sites(E % 12, "/src/p/lib/f.h", None) == {})

# a direct callee whose wrapped call does not build is left alike
sites3 = capture.call_sites(ll, "F")
sites3["helper"]["unbuilt"] = "its wrapped call does not build: x"
w3, ids3 = capture.wrap_calls(F, start, len(F), sites3)
check("a direct callee marked unbuilt is left unwrapped, the others stay",
      "helper" not in ids3 and w3.split("\n")[6] == F.split("\n")[6] and plain in ids3, (ids3, w3))

shutil.rmtree(tmp, ignore_errors=True)
if fails:
    print("FAILURES: " + "; ".join(fails)); sys.exit(1)
print("ALL TESTS PASSED")
