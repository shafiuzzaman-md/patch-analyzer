#!/usr/bin/env python3
"""test_arena_request_object.py -- an arena request is M's object at the size requested, and a local target is read from F's module.

Part A: an arena allocator (bfd_alloc carving from objalloc) and a request of F that is not a constant. Checked:
the engine, verify.py and synthesize.py carry no TARGET_ALLOC_UNMODELED refusal; engine.bind_program_alloc binds a non-constant arena request in both versions, the size operand
passed through; natively the object ends at the request; run.py flags the verdict OBJECT_IS_ARENA_REQUEST.
Part B: a candidate grows `char buf[64]` to 65, and the harness's setup names the object
(`vp_obj = (unsigned char *)vp_sink_object();`). Checked: local_target reads F's module, own_extent shifts by the declarations'
difference, and extent_is_free leaves a local's size to its declaration. Ends with ALL TESTS PASSED."""
import json, os, shutil, subprocess, sys, tempfile, types
os.environ.setdefault("VP_CANDIDATE_HARNESS", "shared")
os.environ.setdefault("VP_STUB_MODE", "off")
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
HERE = os.path.dirname(os.path.abspath(__file__)); SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"),
                os.path.join(SRC, "differential_analysis"), SRC]
import vp_layout as L                                           # noqa: E402,F401
import allocmodel, engine, probes                               # noqa: E402
fails = []


def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name + (f"   {str(detail)[:500]}" if detail and not ok else ""))
    if not ok:
        fails.append(name)


def text(*rel):
    with open(os.path.join(SRC, *rel)) as fh:
        return fh.read()


print("[A: the arena refusal is gone]")
check("engine has no arena gate", not hasattr(engine, "arena_unmodeled") and not hasattr(engine, "ARENA_UNMODELED"))
for rel in (("verify.py",), ("contract_synthesis", "synthesize.py"), ("common", "engine.py"), ("record_run.py",)):
    t = text(*rel)
    check(f"{rel[-1]} names neither the gate nor its signal",
          "arena_unmodeled" not in t and "TARGET_ALLOC_UNMODELED" not in t)

print("\n[A: a non-constant arena request is bound, the request passed through]")
CARVE = {"target_region": 4, "regions": [
    {"id": 4, "callee": {"name": "bfd_alloc", "seq": 0}, "alloc_kind": "heap", "ownership": True, "alloc_size": 2320}],
    "calls": {"records": {"bfd_alloc": [
        {"seq": 0, "line": 174, "args": {"0": "4000000020610000", "1": "00090000"}, "block": {"off": 16, "size": 2320}}]}}}
CRASH = ("ERROR: AddressSanitizer: heap-buffer-overflow\n0x61d is located 0 bytes to the right of 2320-byte "
         "region\nallocated by thread T0 here:\n  #0 __interceptor_malloc\n  #1 _objalloc_alloc objalloc.c:143"
         "\n  #2 bfd_alloc opncls.c:1032\n\n")
IR = ("define dso_local zeroext i1 @F(%struct.bfd* noundef %0, i64 noundef %1) #0 !dbg !4 {\n"
      "  %3 = call i8* @bfd_alloc(%struct.bfd* noundef %0, i64 noundef %1), !dbg !7\n"
      "  ret i1 true\n}\n"
      "declare i8* @bfd_alloc(%struct.bfd* noundef, i64 noundef)\n"
      "!4 = distinct !DISubprogram(name: \"F\")\n"
      "!7 = !DILocation(line: 174, column: 9, scope: !4)\n")
d = tempfile.mkdtemp(prefix="vp_arena_request_object_")
os.makedirs(os.path.join(d, "task"))
json.dump(CARVE, open(os.path.join(d, "carve.json"), "w"))
open(os.path.join(d, "task", "crash.txt"), "w").write(CRASH)
tgt = types.SimpleNamespace(directory=d, function="F")
site = allocmodel.program_alloc_site(tgt)
check("the site is an arena's", (site or {}).get("model") == "arena" and (site or {}).get("callee") == "bfd_alloc", site)
_ll, nb, nc = probes.bind_target_sized(IR, site)
check("its request is not a constant", nb == 1 and nc == 0, (nb, nc))
engine._CANDIDATE_C = None
try:
    v, c = engine.bind_program_alloc(tgt, IR, IR)
    want = "call i8* @vp_target_sized(i64 %1, i32 16, i32 0, i32 0)"
    check("both versions are bound at their own request", want in v and want in c, v[:300])
    check("the program's call is gone from F", "call i8* @bfd_alloc(" not in v and "call i8* @bfd_alloc(" not in c)
except engine.BuildError as e:
    check("both versions are bound at their own request", False, str(e))
try:
    engine.bind_program_alloc(tgt, IR, IR.replace("@bfd_alloc(%struct.bfd* noundef %0", "@other(%struct.bfd* noundef %0"))
    check("a candidate without the call is still TARGET_SITE_UNMAPPED", False)
except engine.BuildError as e:
    check("a candidate without the call is still TARGET_SITE_UNMAPPED", "TARGET_SITE_UNMAPPED" in str(e), str(e))

print("\n[A: natively the object ends at the request]")
CC = shutil.which("clang-14") or shutil.which("clang"); RT = os.path.join(SRC, "runtime")
DRV = r"""
#include <stddef.h>
#include <stdint.h>
void vp_sink_configure(size_t, size_t); void *vp_sink_object(void); void vp_probe_running(int);
void *vp_target_sized(size_t, int, int, int); void vp_bound_check(int, const void *); int vp_probe_viol(int);
int main(int argc, char **argv) {
    vp_sink_configure(64, 8);
    unsigned char *o = vp_sink_object(); vp_probe_running(0);
    size_t n = (size_t)(argv[1][1] - '0') * 8;            /* a request the program computes */
    unsigned char *p = vp_target_sized(n, 0, 0, 0);
    if (p != o) return 3;
    vp_bound_check(0, p + (argv[1][0] == 'i' ? n - 1 : n));
    return vp_probe_viol(0) ? 1 : 0;
}
"""
if not CC:
    print("  skip: no clang")
else:
    exe = os.path.join(d, "x")
    open(os.path.join(d, "x.c"), "w").write(DRV)
    r = subprocess.run([CC, "-g", "-DVP_SINK_OBJECT=1", f"-I{RT}", os.path.join(d, "x.c"),
                        os.path.join(RT, "vp_probes.c"), os.path.join(RT, "vp_undolog.c"), "-o", exe],
                       capture_output=True, text=True)
    check("the native build links", r.returncode == 0, r.stderr[-500:])
    if r.returncode == 0:
        for k in (2, 5):
            check(f"a request of {8 * k}: the last byte is inside", subprocess.run([exe, f"i{k}"]).returncode == 0)
            check(f"a request of {8 * k}: the byte at the request is a violation",
                  subprocess.run([exe, f"o{k}"]).returncode == 1)

print("\n[A: the verdict says its object is an arena request]")
rt = text("differential_analysis", "run.py")
check("run.py flags OBJECT_IS_ARENA_REQUEST from the site's model",
      'C.add_flag(v, "OBJECT_IS_ARENA_REQUEST")' in rt and '_asite.get("model") == "arena"' in rt)

print("\n[B: a local target is read from F's module]")
import own_harness, own_edit                                    # noqa: E402
LOCAL_H = "void vp_harness_setup(void)\n{\n    (void)vp_sink_object();   /* a local of F that F fills */\n}\n"
NAMED_H = "void vp_harness_setup(void)\n{\n    unsigned char *vp_obj = (unsigned char *)vp_sink_object();\n}\n"
MOD = ("static int g(void) { return 0; }\n"
       "int F(const char *s)\n{\n"
       "    void *vp_sink_local(void);\n"
       "    char (*const ext_local_buf)[%d] = (char (*)[%d])vp_sink_local();\n"
       "    (*ext_local_buf)[0] = s[0];\n    return g();\n}\n")
HEAP = "int F(const char *s)\n{\n    char *b = (char *)s;\n    return b[0];\n}\n"


def target(mod):
    td = tempfile.mkdtemp(prefix="vp_arena_request_object_t_")
    open(os.path.join(td, "vul.c"), "w").write(mod)
    return types.SimpleNamespace(directory=td, function="F", vulnerable="vul.c",
                                 path=lambda p, td=td: os.path.join(td, p))


tl, th = target(MOD % (64, 64)), target(HEAP)
check("H's setup still says it", own_harness.local_target(LOCAL_H) and own_harness.local_target(LOCAL_H, th))
check("a setup that names the object does not hide F's local", own_harness.local_target(NAMED_H, tl))
check("a module with no local of the engine's is no local target", not own_harness.local_target(NAMED_H, th))
check("without the target the answer is the setup's, as before", not own_harness.local_target(NAMED_H))
vreg = types.SimpleNamespace(target_region=0, regions={0: {}})
check("the local's extent is not the agent's to set",
      not own_edit.extent_is_free(NAMED_H, {}, vreg, types.SimpleNamespace(regions={}), tl))
check("a carved target its own run gave no object for is free, as before",
      own_edit.extent_is_free(NAMED_H, {}, vreg, types.SimpleNamespace(regions={}), th))

print("\n[B: the candidate's object is its own declaration]")
import extend                                                   # noqa: E402
IRL = ("define i32 @F(i8* %%0) {\n  %%2 = call i8* @vp_sink_local()\n  %%3 = bitcast i8* %%2 to [%d x i8]*\n  ret i32 0\n}\n")
real_emit = extend.emit_plain
extend.emit_plain = lambda t, src, out: IRL % (65 if src.endswith("cand.c") else 64)
try:
    vc = types.SimpleNamespace(target_region=7, regions={7: {"size": 32856}})
    pc = types.SimpleNamespace(target_region=7, regions={7: {"size": 32856}})
    got = own_harness.own_extent(tl, vc, pc, 64, NAMED_H, tempfile.mkdtemp(), os.path.join(tl.directory, "cand.c"))
    check("a local grown from 64 to 65 is judged at 65, a neighbouring block's size aside", got == 65, got)
    got = own_harness.own_extent(tl, vc, pc, 64, NAMED_H, tempfile.mkdtemp(), os.path.join(tl.directory, "vul.c"))
    check("a candidate that keeps the declaration keeps the shared size", got == 64, got)
finally:
    extend.emit_plain = real_emit
print()
print("ALL TESTS PASSED" if not fails else f"{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
