"""test_promoted_warnings_build.py -- a build that fails only on promoted warnings, and libiberty's x-allocators.

A patched PoC build that fails only on warnings its project promotes to errors (-Werror,-Wformat) is repeated
with only those warnings demoted, so the harness has a PoC outcome to check against. The x-allocators
(closure.h's hz_xrealloc) are allocators, and the call that handed F the target object returns the engine's
object at the size it asks, not the PoC run's block whatever size each call asks. Ends with ALL TESTS PASSED."""
import json, os, re, sys, tempfile, types
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import capture, probes, allocmodel, kleefacts                                    # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:400]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


print("[a build that fails only on warnings it promotes to errors]")
CLANG = ("dwarf2dbg.c:687:44: error: format specifies type 'unsigned int' but the argument has type "
         "'unsigned long' [-Werror,-Wformat]")
GCC = "x.c:3:5: error: format '%d' expects argument of type 'int' [-Werror=format=]"
REAL = "x.c:9:1: error: use of undeclared identifier 'pdf_ps_name_cmp'"
check("clang's promoted warning is named", capture.werror_only(CLANG) == ["format"])
check("gcc's promoted warning is named", capture.werror_only(GCC) == ["format"])
check("make's own Error line is not an error line", capture.werror_only("make: *** [all] Error 2\n" + CLANG) == ["format"])
check("a real error beside it: nothing is demoted", capture.werror_only(CLANG + "\n" + REAL) == [])
check("a link error beside it: nothing is demoted", capture.werror_only(CLANG + "\nx.c:(.text+0x1): undefined reference to `f'") == [])
env = capture.demoted_env(["format"])
check("the demotion reaches clang through CCC_OVERRIDE_OPTIONS", "CCC_OVERRIDE_OPTIONS='# +-Wno-error=format'" in env, env)
check("... and any compiler through CFLAGS", 'CFLAGS="${CFLAGS:-} -Wno-error=format"' in env, env)
check("nothing demoted, no prefix", capture.demoted_env([]) == "")

builds = []


def fake_sh(fail_on):
    """sh_in for _patched_poc: the build fails while one of fail_on's warnings is not demoted."""
    def sh(remote, container, script, timeout=7200, stdin=None):
        out = ""
        if script.startswith("cat > "):
            out = ""
        elif script.startswith("cat "):
            out = "int f(void) { return 0; }\n"
        elif "echo EXIT" in script:
            builds.append(script)
            left = [w for w in fail_on if f"-Wno-error={w}" not in script]
            out = "EXIT=1\n" if left else "EXIT=0\n"
        elif "head -200" in script or "grep -m5" in script:
            left = [w for w in fail_on if f"-Wno-error={w}" not in builds[-1]]
            out = "\n".join(REAL if w == "REAL" else f"a.c:1:1: error: x [-Werror,-W{w}]" for w in left)
        return types.SimpleNamespace(stdout=out, returncode=0)
    return sh


saved = {k: getattr(capture, k) for k in ("sh_in", "dk", "task_image", "image_available", "in_image_path",
                                          "splice_candidate", "_base_text")}
capture.dk = lambda remote, args, **kw: types.SimpleNamespace(returncode=0, stdout="", stderr="")
capture.task_image = lambda remote, t: ("img", "BUILD", "RUN")
capture.image_available = lambda remote, img: True
capture.in_image_path = lambda *a, **k: "/src/a.c"
capture.splice_candidate = lambda src, cand, fn, base=None: src
capture._base_text = lambda *a, **k: None
try:
    builds.clear(); capture.sh_in = fake_sh(["format"])
    r = capture._patched_poc("arvo1", "x", fn="f")
    check("a build failing only on -Wformat is repeated with it demoted, and the PoC runs",
          r.get("status") == "ok" and r.get("werror_demoted") == ["format"] and len(builds) == 2, (r, builds))
    check("the first build is the project's own, unchanged", "Wno-error" not in builds[0], builds[0])
    check("the error lines it demoted are recorded", "-Wformat" in (r.get("werror_errors") or ""), r)
    builds.clear(); capture.sh_in = fake_sh(["format", "REAL"])
    r = capture._patched_poc("arvo1", "x", fn="f")
    check("a real error beside a promoted warning: no-build, built once", r.get("status") == "no-build"
          and len(builds) == 1 and "werror_demoted" not in r, (r, builds))
    builds.clear()

    def staged(remote, container, script, timeout=7200, stdin=None):
        if "echo EXIT" in script:
            builds.append(script)
            return types.SimpleNamespace(stdout="EXIT=1\n", returncode=0)
        if "head -200" in script or "grep -m5" in script:
            n = len(builds)
            return types.SimpleNamespace(stdout=f"a.c:1:1: error: x [-Werror,-Ww{n}]", returncode=0)
        return types.SimpleNamespace(stdout="int f(void){return 0;}\n" if script.startswith("cat /") else "", returncode=0)
    capture.sh_in = staged
    r = capture._patched_poc("arvo1", "x", fn="f")
    check(f"a new promoted warning each time stops after {capture.WERROR_ROUNDS} builds",
          r.get("status") == "no-build" and len(builds) == capture.WERROR_ROUNDS, (r, len(builds)))
finally:
    for k, v in saved.items():
        setattr(capture, k, v)

print("\n[libiberty's x-allocators are allocators]")
IR = """define dso_local zeroext i1 @F(i64 noundef %0) #0 !dbg !5 {
entry:
  %1 = load i8*, i8** @files, align 8
  %2 = call i8* @hz_xrealloc(i8* noundef %1, i64 noundef %0), !dbg !10
  ret i1 true
}
declare i8* @hz_xrealloc(i8* noundef, i64 noundef)
!10 = !DILocation(line: 689, column: 15, scope: !5)
"""
ll, done = probes.interpose_allocator(IR)
check("closure.h's hz_xrealloc becomes the runtime's vp_xrealloc", "@vp_xrealloc(" in ll and "@hz_xrealloc" not in ll
      and "hz_xrealloc" in done, ll)
own = IR.replace("declare i8* @hz_xrealloc(i8* noundef, i64 noundef)",
                 "define i8* @hz_xrealloc(i8* %p, i64 %n) {\nentry:\n  ret i8* %p\n}")
check("a module's own xrealloc is left alone", "@hz_xrealloc(" in probes.interpose_allocator(own)[0])
site = {"function": "F", "line": 689, "seq": 0, "callee": "hz_xrealloc"}
b, n = probes.bind_target_alloc(ll, site)
check("the site's call returns the engine's object at the size it asks (vp_target_xrealloc, call 0)",
      n == 1 and "@vp_target_xrealloc(i8* noundef %1, i64 noundef %0, i32 0)" in b
      and "declare i8* @vp_target_xrealloc(i8*, i64, i32)" in b, b)
b, n = probes.bind_target_alloc(ll, dict(site, line=None))
check("a site without a line binds F's only call of its callee", n == 1 and "@vp_target_xrealloc(" in b, b)
two = ll.replace("  ret i1 true", "  %3 = call i8* @vp_xrealloc(i8* noundef %2, i64 noundef 8), !dbg !10\n  ret i1 true")
check("... and none where F has two", probes.bind_target_alloc(two, dict(site, line=None))[1] == 0)
moved = dict(site, line=687)
check("a moved line with no call in the module falls back to F's only call where the vulnerable F has one",
      probes.bind_target_site(ll, dict(moved, unique=True))[1] == 1 and probes.bind_target_site(ll, moved)[1] == 0)
check("... and binds the line where the module holds the call there", probes.bind_target_site(ll, dict(site, unique=True))[1] == 1)
check("allocmodel.alloc_calls counts F's calls under either name",
      allocmodel.alloc_calls(IR, "F", "hz_xrealloc") == 1 and allocmodel.alloc_calls(two, "F", "hz_xrealloc") == 2)

print("\n[the target's allocation site, from the PoC run's carve]")
tdir = tempfile.mkdtemp(prefix="vp_promoted_warnings_build_")
carve = {"target_region": 3, "regions": [{"id": 0}, {"id": 3, "callee": {"name": "hz_xrealloc", "seq": 0}}],
         "calls": {"records": {"hz_xrealloc": [{"seq": 0, "line": 689}]}}}
json.dump(carve, open(os.path.join(tdir, "carve.json"), "w"))
t = types.SimpleNamespace(directory=tdir, function="F", object_extent={}, vulnerable="vul.c",
                          path=lambda f: os.path.join(tdir, f))
check("an allocator's return that handed F the target names the site",
      allocmodel.carve_site(t) == {"function": "F", "line": 689, "seq": 0, "callee": "hz_xrealloc"},
      allocmodel.carve_site(t))
carve["regions"][1]["callee"] = {"name": "get_entry", "seq": 0}
json.dump(carve, open(os.path.join(tdir, "carve.json"), "w"))
check("a block another callee hands F is no allocation site", allocmodel.carve_site(t) is None)
carve["regions"][1]["callee"] = {"name": "hz_xrealloc", "seq": 0}
json.dump(carve, open(os.path.join(tdir, "carve.json"), "w"))

try:
    import engine                                                                # noqa: E402
    vul = "\n".join(f"line{i}" for i in range(1, 700)) + "\n"
    cnd = vul.replace("line689\n", "line689 changed\n")
    open(os.path.join(tdir, "vul.c"), "w").write(vul)
    open(os.path.join(tdir, "cand.c"), "w").write(cnd)
    engine._CANDIDATE_C = os.path.join(tdir, "cand.c")
    check("a changed call line is bound by F's only call of the allocator",
          engine.candidate_site(t, IR) == {"function": "F", "line": None, "seq": 0, "callee": "hz_xrealloc",
                                           "unique": True}, engine.candidate_site(t, IR))
    try:
        engine.candidate_site(t, two)
        check("... and stays TARGET_SITE_UNMAPPED where the vulnerable F has two", False)
    except engine.BuildError as e:
        check("... and stays TARGET_SITE_UNMAPPED where the vulnerable F has two", "TARGET_SITE_UNMAPPED" in str(e))
    open(os.path.join(tdir, "cand.c"), "w").write("added\n" + vul)
    got = engine.candidate_site(t, IR)
    check("an unchanged call line moves with the lines added above it", got["line"] == 690 and got["unique"], got)
    engine._CANDIDATE_C = None
except ImportError as e:
    print(f"  skip engine checks: {e}")

check("an x-allocator's exit is a request the real run fails (never clean)",
      "vpxexit" in kleefacts.REQUEST_FAILS and "vpxexit" in kleefacts.ENGINE_LIMIT)

print("\n[natively: the runtime's x-allocators]")
import shutil, subprocess                                                       # noqa: E402
CC = shutil.which("clang-14") or shutil.which("clang")
RT = os.path.join(SRC, "runtime")
DRV = r"""
#include <stddef.h>
void vp_sink_configure(size_t, size_t); void *vp_sink_object(void); void vp_probe_running(int);
void *vp_target_xrealloc(void *, size_t, int); void *vp_xrealloc(void *, size_t); void *vp_xmalloc(size_t);
int main(int argc, char **argv) {
    vp_sink_configure(800, 8);
    unsigned char *o = vp_sink_object();
    vp_probe_running(0);
    unsigned char *p = vp_target_xrealloc(0, 4096, 0);     /* the site's first call */
    if (argv[1][0] == 'a') return p == o ? 0 : 3;
    if (argv[1][0] == 'b') { unsigned char *q = vp_target_xrealloc(0, 16, 0); return q && q != o ? 0 : 4; }
    if (argv[1][0] == 'c') return vp_xmalloc(0) ? 0 : 5;    /* a zero size is one byte, never NULL */
    if (argv[1][0] == 'd') { vp_xrealloc(0, (size_t)1 << 62); return 0; }   /* fails: the program exits */
    return 0;
}
"""
if not CC:
    print("  skip: no clang")
else:
    exe = os.path.join(tdir, "x")
    open(os.path.join(tdir, "x.c"), "w").write(DRV)
    r = subprocess.run([CC, "-g", "-DVP_SINK_OBJECT=1", f"-I{RT}", os.path.join(tdir, "x.c"),
                        os.path.join(RT, "vp_probes.c"), os.path.join(RT, "vp_undolog.c"), "-o", exe],
                       capture_output=True, text=True)
    check("the native build links", r.returncode == 0, r.stderr[-600:])
    if r.returncode == 0:
        got = {c: subprocess.run([exe, c], capture_output=True, text=True).returncode for c in "abcd"}
        check("the site's first call returns the engine's object", got["a"] == 0, got)
        check("its next call is the allocator's own block", got["b"] == 0, got)
        check("xmalloc(0) is one byte, not NULL", got["c"] == 0, got)
        check("a failed xrealloc exits the program with status 1", got["d"] == 1, got)

print()
print("ALL TESTS PASSED" if not fails else f"{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
