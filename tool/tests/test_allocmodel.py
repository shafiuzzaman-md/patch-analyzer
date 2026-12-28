#!/usr/bin/env python3
"""The task's real allocator, read from its run environment (common/allocmodel.py), how the run's
reasons name the allocation model's losses (kleefacts), and the target's allocation site in a
candidate's source (allocmodel.map_site, engine.candidate_site). Host only. Ends with ALL TESTS PASSED."""
import os, sys, tempfile, types
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402,F401
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
import allocmodel, kleefacts                                                     # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

ARVO_CRASH = ("+ run_fuzzer fuzz_x /testcase\n/out/fuzz_x -rss_limit_mb=2560 -timeout=25 /testcase\n"
              "    #11 0x55 in fuzzer::Fuzzer::ExecuteCallback(unsigned char const*, unsigned long)\n")
MATIO_CRASH = ("INFO: reproducer oss-fuzz testcase 1, matio_fuzzer, clang -fsanitize=address,fuzzer -g, run "
               "with -rss_limit_mb=16000 -malloc_limit_mb=64000 (the 32 GiB dims allocation must succeed)\n")

print("[the rule from the task's run environment]")
r = allocmodel.rule_from(allocmodel.family_asan("arvo29769"), ARVO_CRASH)
check("an ARVO task runs with allocator_may_return_null=1 (arvo run's ASAN_OPTIONS)", r["may_return_null"], r)
check("... ASan's maximum is its default 1 TiB", r["asan_max"] == 1 << 40, r)
check("... libFuzzer exits at -rss_limit_mb=2560 MiB", r["fuzzer_limit_mb"] == 2560, r)
r = allocmodel.rule_from(allocmodel.family_asan("recentmatiomcos"), MATIO_CRASH)
check("a task with no image family: ASan's defaults (no NULL)", not r["may_return_null"], r)
check("... -malloc_limit_mb wins over -rss_limit_mb (64000 MiB: 32 GiB succeeds)",
      r["fuzzer_limit_mb"] == 64000 and 32 << 30 < r["fuzzer_limit_mb"] << 20, r)
r = allocmodel.rule_from({}, "ASAN_OPTIONS=allocator_may_return_null=1:max_allocation_size_mb=100 ./prog\n")
check("ASAN_OPTIONS the report prints: may_return_null and max_allocation_size_mb", r["may_return_null"]
      and r["asan_max"] == 100 << 20 and r["fuzzer_limit_mb"] == 0, r)
r = allocmodel.rule_from({}, "fuzzer::Fuzzer::RunOne\n")
check("a libFuzzer run with no flags: libFuzzer's default 2048 MiB", r["fuzzer_limit_mb"] == 2048, r)
r = allocmodel.rule_from({}, "/out/x -rss_limit_mb=0 /t\n")
check("-rss_limit_mb=0 disables the limit", r["fuzzer_limit_mb"] == 0, r)
d = allocmodel.defines(allocmodel.rule_from({"allocator_may_return_null": "1"}, ARVO_CRASH))
check("the runtime's defines", "VP_ALLOC_NULL=1" in d and f"VP_ALLOC_EXIT={2560 << 20}ULL" in d
      and f"VP_SYM_CAP={allocmodel.VP_SYM_CAP}" in d, d)
check("describe names the outcome above the maximum and the limit",
      "NULL" in allocmodel.describe(allocmodel.rule_from({"allocator_may_return_null": "1"}, ARVO_CRASH))
      and "2560 MiB" in allocmodel.describe(allocmodel.rule_from({}, ARVO_CRASH)))
check("the shared constants", allocmodel.VP_SYM_CAP == 65536 and allocmodel.VP_SYM_CAP_MAX == 16 << 20)

print("\n[the run's reasons: vpcap apart from a request that fails in the real run]")
out = tempfile.mkdtemp(prefix="vp_am_")
open(os.path.join(out, "info"), "w").write("x")
for i, (k, msg) in enumerate([("vpcap", "of a block of symbolic size"), ("vpcap", "the target object's extent"),
                              ("vpoom", "libFuzzer"), ("vpabort", "ASan")]):
    open(os.path.join(out, f"test{i:06d}.{k}.err"), "w").write(f"Error: not explored: {msg}\n")
f = kleefacts.facts(out, "", sym_caps={"block": 65536, "target": 4096})
check("any of them makes the exploration incomplete with loss", not f["exploration_completed"] and f["path_loss"])
check("cap_lost by owner", f["cap_lost"] == {"block": 1, "target": 1}, f["cap_lost"])
rs = " | ".join(f["reasons"])
check("the block's cap is named", "symbolic-size block (B = 65536 bytes" in rs, rs)
check("the target's cap is named", "target object's symbolic extent (B = 4096 bytes" in rs, rs)
check("a request the real run fails is named apart, per kind",
      "request itself fails in the real run (libFuzzer" in rs and "request itself fails in the real run (ASan" in rs, rs)
check("the four kinds are engine limits, never a version's path",
      all(k in kleefacts.ENGINE_LIMIT for k in ("vpcap", "vpoom", "vpabort")))

print("\n[the target's allocation site in a candidate's source]")
vul = "int f(int n) {\n  char *p;\n  p = malloc(n);\n  return p[0];\n}\n"
site = {"function": "f", "line": 3, "seq": 0}
check("unchanged source: the same site", allocmodel.map_site(site, vul, vul) == site)
above = vul.replace("  char *p;\n", "  char *p;\n  if (n < 0) return 0;\n")
check("a line added above the allocation moves the site down by one",
      allocmodel.map_site(site, vul, above) == dict(site, line=4), allocmodel.map_site(site, vul, above))
below = vul.replace("  return p[0];\n", "  if (!p) return 0;\n  return p[0];\n")
check("a line added below leaves it", allocmodel.map_site(site, vul, below) == site)
changed = vul.replace("malloc(n)", "malloc(n + 1)")
check("the allocation's own line changed: not mapped", allocmodel.map_site(site, vul, changed) is None)
try:
    import engine
    tdir = tempfile.mkdtemp(prefix="vp_site_")
    open(os.path.join(tdir, "vul.c"), "w").write(vul)
    open(os.path.join(tdir, "cand.c"), "w").write(above)
    open(os.path.join(tdir, "bad.c"), "w").write(changed)
    t = types.SimpleNamespace(object_extent={"alloc_site": site}, vulnerable="vul.c",
                              path=lambda f: os.path.join(tdir, f))
    engine._CANDIDATE_C = os.path.join(tdir, "cand.c")
    check("engine.candidate_site maps through the candidate's own source",
          engine.candidate_site(t) == dict(site, line=4))
    engine._CANDIDATE_C = os.path.join(tdir, "bad.c")
    try:
        engine.candidate_site(t)
        check("an unmappable site is TARGET_SITE_UNMAPPED (no verdict)", False)
    except engine.BuildError as e:
        check("an unmappable site is TARGET_SITE_UNMAPPED (no verdict)", "TARGET_SITE_UNMAPPED" in str(e))
    t.own_alloc_site = dict(site, line=9)
    check("the candidate's own site (its own run) wins", engine.candidate_site(t)["line"] == 9)
    engine._CANDIDATE_C = None
except ImportError as e:
    print(f"  skip engine checks: {e}")

print("\n[natively under ASan: the bytes past the declared extent report (vp_sink_extent)]")
import shutil, subprocess                                                       # noqa: E402
CC = shutil.which("clang-14") or shutil.which("clang")
RT = os.path.join(os.path.dirname(HERE), "runtime")
DRV = r"""
#include <stddef.h>
void vp_sink_configure(size_t, size_t); void *vp_sink_object(void); void vp_sink_extent(size_t);
int main(int argc, char **argv) {
    vp_sink_configure(16, 8);
    volatile unsigned char *o = vp_sink_object();
    vp_sink_extent(1);
    if (argv[1][0] == 'a') o[0] = 1;            /* inside the extent */
    if (argv[1][0] == 'b') o[1] = 1;            /* one past: the report's write */
    vp_sink_extent(4);                           /* a later declaration replaces it */
    if (argv[1][0] == 'c') o[3] = 1;
    if (argv[1][0] == 'd') o[4] = 1;
    return 0;
}
"""
if not CC:
    print("  skip: no clang")
else:
    tdir = tempfile.mkdtemp(prefix="vp_asan_")
    open(os.path.join(tdir, "d.c"), "w").write(DRV)
    exe = os.path.join(tdir, "d")
    r = subprocess.run([CC, "-g", "-fsanitize=address", "-DVP_ASAN=1", "-DVP_SINK_OBJECT=1", f"-I{RT}",
                        os.path.join(tdir, "d.c"), os.path.join(RT, "vp_probes.c"),
                        os.path.join(RT, "vp_undolog.c"), "-o", exe], capture_output=True, text=True)
    check("the native ASan build links", r.returncode == 0, r.stderr[-400:])
    if r.returncode == 0:
        env = dict(os.environ, ASAN_OPTIONS="detect_leaks=0")
        got = {c: subprocess.run([exe, c], capture_output=True, text=True, env=env) for c in "abcd"}
        rep = {c: "AddressSanitizer" in g.stderr for c, g in got.items()}
        check("a write inside the extent is quiet", not rep["a"], got["a"].stderr[-300:])
        check("a write at base + n reports", rep["b"], got["b"].stderr[-300:])
        check("after a later, larger declaration its last byte is quiet", not rep["c"], got["c"].stderr[-300:])
        check("... and base + the new n reports", rep["d"], got["d"].stderr[-300:])

print("\n[natively, no ASan (the guard-page oracle, mode 1): an access at base + n faults]")
GDRV = r"""
#include <stddef.h>
#include <stdint.h>
#include <sys/mman.h>
void vp_sink_configure(size_t, size_t); void *vp_sink_object(void); void vp_sink_extent(size_t);
void vp__sink_set_hooks(void *(*)(size_t), void (*)(unsigned char *, size_t));
void vp_base(const void *); void vp_bound_check_w(int, const void *, uint64_t); void vp_probe_running(int);
/* the replay's placement: the allocation ends where a guard page begins */
static void *place(size_t n) {
    unsigned char *m = mmap(0, 2 * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    mprotect(m + 4096, 4096, PROT_NONE);
    return m + 4096 - n;
}
static void fill(unsigned char *p, size_t n) { for (size_t i = 0; i < n; i++) p[i] = 0; }
int main(int argc, char **argv) {
    vp__sink_set_hooks(place, fill);
    vp_sink_configure(16, 8);
    unsigned char *o = vp_sink_object();
    vp_sink_extent(1);
    vp_probe_running(0);
    vp_base(o);
    vp_bound_check_w(0, o + (argv[1][0] == 'a' ? 0 : 1), 1);
    return 0;
}
"""
if CC:
    tdir = tempfile.mkdtemp(prefix="vp_guard_")
    open(os.path.join(tdir, "g.c"), "w").write(GDRV)
    exe = os.path.join(tdir, "g")
    r = subprocess.run([CC, "-g", "-DVP_SINK_OBJECT=1", f"-I{RT}", os.path.join(tdir, "g.c"),
                        os.path.join(RT, "vp_probes.c"), os.path.join(RT, "vp_undolog.c"), "-o", exe],
                       capture_output=True, text=True)
    check("the native build links", r.returncode == 0, r.stderr[-400:])
    if r.returncode == 0:
        ga, gb = (subprocess.run([exe, c], capture_output=True) for c in "ab")
        check("an access inside the extent does not fault", ga.returncode == 0, ga.returncode)
        check("an access at base + n faults on the guard page past the allocation", gb.returncode == -11,
              gb.returncode)

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
