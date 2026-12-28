#!/usr/bin/env python3
"""A call through a function pointer gets the carved regions' snapshot as a direct call does (the
indirect wrapper with vpc_rr_snap / vpc_rr_diff).

  F calls get(r, out) twice through r->get; get writes through out (its argument: a VPR W line),
  bumps r->pos (inside its other argument's span) and writes the global g, a carved region F reads.
  Between the calls F writes g itself. Each indirect call is wrapped with vpc_rr_snap right before
  it, so its VPR RW lines hold only what that call wrote outside its arguments: g's new byte, measured
  against the state just before the call (F's own write is not the callee's). split_indirect keeps
  the RW lines in the (site, target) record.
clang-14 for the native part. Ends with ALL TESTS PASSED.
"""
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

F = """struct rd { int (*get)(struct rd *, short *); int pos; };
extern int g;
int F(struct rd *r, short *out) {
    int t = r->get(r, out);
    g = 5;
    t += r->get(r, out);
    return t + *out + g;
}
"""
tmp = tempfile.mkdtemp(prefix="vp_test_indirect_writes_", dir=os.environ.get("TMPDIR"))
def path(n): return os.path.join(tmp, n)
def run(*a, **k): return subprocess.run(list(a), capture_output=True, text=True, **k)
open(path("f.c"), "w").write(F)
ll = run("clang-14", "-S", "-emit-llvm", "-g", "-O0", path("f.c"), "-o", "-").stdout
sites = capture.call_sites(ll, "F")
ind = sorted(k for k, v in sites.items() if v.get("indirect"))
check("F's two calls through r->get are indirect sites", len(ind) == 2, str(sorted(sites)))
wrapped, ids = capture.wrap_calls(F, F.index("int F"), len(F), sites)


def snap_before_call(text, sid):
    """Whether the wrapper of the indirect site `sid` takes the snapshot after the pointer and the
    arguments are evaluated and before the call, and diffs after recording it."""
    at = text.find("vpc_rr_i(%d," % sid)
    if at < 0:
        return False
    w0 = text.rfind("({", 0, at)
    w1 = text.find("})", at)
    w = text[w0:w1]
    return (w.find("__auto_type vpf") < w.find("vpc_rr_snap();") < w.find("vpf(")
            and w.find("vpc_rr_i(") < w.find("vpc_rr_diff(%d," % sid))


check("each indirect call is wrapped with the regions' snapshot right before it and the diff after it",
      ind and all(snap_before_call(wrapped, ids.get(s, -1)) for s in ind), wrapped)

probe = (r"""
struct vpc_hop { long off; unsigned long size; long each; long lo; };
static int vpc_follow;
""" + capture.carver_c() + r"""
int __asan_address_is_poisoned(void const volatile *p) { (void)p; return 0; }
int __sanitizer_get_ownership(const void *p) { (void)p; return 0; }
unsigned long __sanitizer_get_allocated_size(const void *p) { (void)p; return 0; }
""" + wrapped + r"""
int g = 1;
short sv;
struct rd rr;
static int get_a(struct rd *r, short *s) { *s = 8; g = g == 5 ? 43 : 42; return r->pos += 10; }
int main(void) {
    rr.get = get_a; rr.pos = 0;
    vpc_base[0] = (unsigned long)&g;  vpc_size[0] = 4;
    vpc_base[1] = (unsigned long)&sv; vpc_size[1] = 2;
    vpc_base[2] = (unsigned long)&rr; vpc_size[2] = sizeof rr;
    vpc_nreg = 3;
    vpc_rr_on = 1;
    return F(&rr, &sv) == 81 ? 0 : 1;
}
""")
open(path("p.c"), "w").write(probe.replace("%%", "%"))
b = run("clang-14", "-O0", "-g", "-Wno-everything", path("p.c"), "-o", path("p"))
check("the probe builds", b.returncode == 0, b.stderr[-600:])
pr = run(path("p")) if b.returncode == 0 else None
check("the probed F computes what it computes unwrapped", pr is not None and pr.returncode == 0,
      pr and (pr.returncode, pr.stderr[-300:]))
out = "\n".join(ln for ln in (pr.stderr if pr else "").split("\n") if ln.startswith("VPR"))
recs = capture.parse_calls(out, ids)
first = (recs.get(ind[0]) or [{}])[0] if ind else {}
second = (recs.get(ind[1]) or [{}])[0] if len(ind) > 1 else {}
gbase = None
for ln in out.split("\n"):
    p = ln.split()
    if len(p) >= 7 and p[1] == "RW":
        gbase = gbase or int(p[4])
check("the first call's RW line is g's new byte (42), nothing of its arguments' spans",
      [(w["off"], w["hex"]) for w in first.get("rwrites") or []] == [(0, "2a")], out)
check("the second call's RW line is g's byte against F's own write before it (5 -> 43)",
      [(w["off"], w["hex"]) for w in second.get("rwrites") or []] == [(0, "2b")], out)
check("both RW lines name g's region by its base", gbase is not None
      and all(int(w["base"]) == gbase for w in (first.get("rwrites") or []) + (second.get("rwrites") or [])), out)
check("the out-parameter's write is the call's own VPR W line (argument 1)",
      any(w["arg"] == 1 and w["hex"] == "0800" for w in first.get("writes") or []), str(first))
fn = first.get("fn")
by, info = capture.split_indirect(recs, {s: dict(sites[s]) for s in ind}, {int(fn): "get_a"} if fn else {})
check("split_indirect keeps the RW lines in the (site, target) record",
      [(w["off"], w["hex"]) for w in ((by.get(ind[0] + ":get_a") or [{}])[0].get("rwrites") or [])] == [(0, "2a")]
      if ind else False, str(sorted(by)))
shutil.rmtree(tmp, ignore_errors=True)
print("\nALL TESTS PASSED" if not fails else "\nFAILURES:\n" + "\n".join(fails))
sys.exit(1 if fails else 0)
