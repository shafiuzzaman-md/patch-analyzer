"""Recording F's calls through function pointers (capture.call_sites, wrap_calls, the carver's
vpc_rr_i, parse_calls, split_indirect): each call site through a pointer gets its own recorder,
named by its debug location (vpic:line:col, the callee expression's first character); every
recorded call carries its target's address on the RET line; the records are split per (site,
resolved target). A toy F calls a reader's methods (defined in another file, as a program's are
outside the analysed module) through a struct of function pointers, with an out-parameter, and
calls one site with two different targets."""
import os, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis")]
import capture                                                         # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

if not shutil.which("clang-14"):
    print("SKIPPED: no clang-14"); sys.exit(0)

F = """struct rd { int (*get)(struct rd *, int, short *); int (*tell)(struct rd *); int pos; };
int F(struct rd *r, int n) {
    short side = 0;
    int t = 0, i;
    if (r->get(r, n, &side) < 0)
        return -1;
    for (i = 0; i < 2; i++)
        t += (*r->get)(r, i, &side) + side;
    return t + r->tell(r);
}
"""
LIB = """#include <stdlib.h>
struct rd { int (*get)(struct rd *, int, short *); int (*tell)(struct rd *); int pos; };
int F(struct rd *r, int n);
static int get_a(struct rd *r, int n, short *s) { *s = (short)(n + 7); return r->pos += 10; }
static int get_b(struct rd *r, int n, short *s) { *s = 100; (void)n; return 1000; }
static int tell(struct rd *r) { return r->pos; }
int main(void) {
    struct rd *r = malloc(sizeof *r);
    r->get = get_a; r->tell = tell; r->pos = 0;
    int a = F(r, 1);
    r->get = get_b;
    return F(r, 2) == a ? 1 : 0;
}
"""
tmp = tempfile.mkdtemp(prefix="vp_test_indirect_record_")
def path(n): return os.path.join(tmp, n)
def run(*a, **k): return subprocess.run(list(a), capture_output=True, text=True, **k)
open(path("f.c"), "w").write(F)
open(path("lib.c"), "w").write(LIB)
ll = run("clang-14", "-S", "-emit-llvm", "-g", "-O0", path("f.c"), "-o", "-").stdout

sites = capture.call_sites(ll, "F")
ind = {k: v for k, v in sites.items() if v.get("indirect")}
check("the IR's three calls through a pointer are sites, named by line and column",
      set(ind) == {"vpic:5:9", "vpic:8:14", "vpic:9:16"}, str(sorted(sites)))
g = ind.get("vpic:5:9") or {}
check("a site knows where the pointer is loaded from and its out-parameter's 2-byte pointee",
      g.get("slot") == "%struct.rd.0" and g.get("ptr_bytes") == [capture._RR_SPAN, 0, 2] and not g.get("void"), str(g))
check("(*r->get)(..) and r->get(..) load the same slot",
      (ind.get("vpic:8:14") or {}).get("slot") == "%struct.rd.0", str(ind.get("vpic:8:14")))

probed, _a, _b = capture.instrument(F, "F", [("struct rd *", "r"), ("int", "n")], [], calls=sites)
ids = capture.instrument.ids
check("every site is wrapped, through the pointer it evaluates to, with no line moved",
      all(("vpc_rr_i(%d," % ids.get(s, -1)) in probed for s in ind)
      and "__auto_type vpf = ((*r->get));" in probed
      and len(probed.split(capture.PROBE_MARK)[0].rstrip("\n").split("\n")) == len(F.rstrip("\n").split("\n")),
      probed[:900])
check("no site is skipped", not capture.wrap_calls.skipped, str(capture.wrap_calls.skipped))
open(path("probed.c"), "w").write(probed.replace("%%", "%"))
r = run("clang-14", "-fsanitize=address", "-g", "-w", path("probed.c"), path("lib.c"), "-o", path("fx"))
check("the probed file builds under the sanitizer", r.returncode == 0, r.stderr[:400])
if r.returncode == 0:
    norand = ["setarch", os.uname().machine, "-R"] if shutil.which("setarch") else []
    rr = run(*norand, path("fx"), env=dict(os.environ, VPC_MODE="carve", VPC_K="1", ASAN_OPTIONS="detect_leaks=0"))
    if rr.returncode != 0 and norand:
        rr = run(path("fx"), env=dict(os.environ, VPC_MODE="carve", VPC_K="1", ASAN_OPTIONS="detect_leaks=0"))
    out = rr.stderr
    check("the probed program runs as before (the recording changes nothing it computes)",
          rr.returncode == 0, str(rr.returncode) + out[-300:])
    rets = [ln.split() for ln in out.splitlines() if ln.startswith("VPR RET")]
    check("each call through a pointer prints its target on the RET line",
          rets and all(len(p) == 7 for p in rets if int(p[2]) in {ids[s] for s in ind}), str(rets[:4]))
    recs = capture.parse_calls(out, ids)
    first = (recs.get("vpic:5:9") or [{}])[0]
    check("parse_calls keeps the target address and the out-parameter's write",
          first.get("fn") and any(w["arg"] == 2 and w["hex"] == "0800" for w in first.get("writes") or []), str(first))
    # the addresses named as the symbolizer would name them
    addrs = sorted({r_["fn"] for v in recs.values() for r_ in v if r_.get("fn")})
    nm = run("nm", path("fx")).stdout
    sym = {}
    for ln in nm.splitlines():
        p = ln.split()
        if len(p) == 3 and p[2] in ("get_a", "get_b", "tell"):
            sym[p[2]] = int(p[0], 16)
    names = {}
    for a in addrs:
        for s, v in sym.items():
            if (a & 0xfff) == (v & 0xfff):
                names[a] = s
    by, info = capture.split_indirect(recs, {s: dict(ind[s]) for s in ind}, names)
    check("records split per (site, target): the site called with two targets has two keys",
          "vpic:5:9:get_a" in by and "vpic:8:14:get_a" in by and "vpic:8:14:get_b" in by
          and "vpic:9:16:tell" in by and "vpic:8:14" not in by, str(sorted(by)))
    check("each key numbered from 0, keeping its seq at the site",
          [x["seq"] for x in by.get("vpic:8:14:get_b", [])] == [0, 1]
          and [x["site_seq"] for x in by.get("vpic:8:14:get_b", [])] == [2, 3], str(by.get("vpic:8:14:get_b")))
    check("calls.sites counts calls and targets per site",
          info["vpic:8:14"]["calls"] == 4 and info["vpic:8:14"]["targets"] == {"get_a": 2, "get_b": 2}
          and info["vpic:5:9"]["slot"] == "%struct.rd.0", str(info))
    by2, info2 = capture.split_indirect(recs, {s: dict(ind[s]) for s in ind}, {})
    check("a call whose target has no name is no record (the boundary), counted",
          not any(k.startswith("vpic:") for k in by2) and info2["vpic:9:16"]["unnamed"] == 2, str(info2))

# a callee expression holding a call is not wrapped, and is reported
G = "struct o { int (*f)(int); };\nstruct o *get(void);\nint G(int n) {\n    return get()->f(n);\n}\n"
open(path("g.c"), "w").write(G)
gl = run("clang-14", "-S", "-emit-llvm", "-g", "-O0", path("g.c"), "-o", "-").stdout
gs = capture.call_sites(gl, "G")
gsrc, gids = capture.wrap_calls(G, G.index("int G"), len(G), gs)
check("a site whose callee expression holds a call is skipped, with the reason",
      any(k.startswith("vpic:") for k in gs) and set(capture.wrap_calls.skipped) == {k for k in gs if k.startswith("vpic:")}
      and "vpc_rr_i" not in gsrc, str(capture.wrap_calls.skipped) + gsrc)
shutil.rmtree(tmp, ignore_errors=True)
print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
