"""test_program_allocator_sized.py -- a program-specific allocator the carve shows handed F the target block is sized per
version, an arena allocator alike. The engine's object is the whole block, so F's pointer is the
header's length into it.

flb_sds_create_len(str, len) mallocs a 16-byte header + len + 1, a direct wrapper, so the object
ends at a real boundary for any len (sound to size). bfd_alloc(abfd, size) carves from objalloc, an
arena; its object is the request, n bytes, for any n. Ends with ALL
TESTS PASSED."""
import os, re, sys, tempfile, json, types
HERE = os.path.dirname(os.path.abspath(__file__)); SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import probes, allocmodel
fails = []
def check(n, c, d=""):
    print(f"  {'ok:  ' if c else 'FAIL:'} {n}" + (f"   {str(d)[:300]}" if d and not c else ""))
    if not c: fails.append(n)

print("[program_alloc_site from carve evidence]")
def mk(tmp, carve, crash):
    os.makedirs(os.path.join(tmp, "task"), exist_ok=True)
    json.dump(carve, open(os.path.join(tmp, "carve.json"), "w"))
    open(os.path.join(tmp, "task", "crash.txt"), "w").write(crash)
    return types.SimpleNamespace(directory=tmp, function="F")

SDS_CARVE = {"target_region": 1, "regions": [
    {"id": 1, "callee": {"name": "flb_sds_create_len", "seq": 0}, "alloc_kind": "heap",
     "ownership": True, "alloc_size": 21}],
    "calls": {"records": {"flb_sds_create_len": [
        {"seq": 0, "line": 138, "args": {"0": "2000000060600000", "1": "0400000000000000"},
         "block": {"off": 16, "size": 21}}]}}}
SDS_CRASH = ("ERROR: AddressSanitizer: heap-buffer-overflow\n0x603 is located 0 bytes to the right of 21-byte "
             "region\nallocated by thread T0 here:\n  #0 malloc\n  #1 flb_malloc\n  #2 sds_alloc\n\n")
BFD_CARVE = {"target_region": 4, "regions": [
    {"id": 4, "callee": {"name": "bfd_alloc", "seq": 0}, "alloc_kind": "heap",
     "ownership": True, "alloc_size": 2320}],
    "calls": {"records": {"bfd_alloc": [
        {"seq": 0, "line": 174, "args": {"0": "4000000020610000", "1": "00090000"},
         "block": {"off": 16, "size": 2320}}]}}}
BFD_CRASH = ("ERROR: AddressSanitizer: heap-buffer-overflow\n0x61d is located 0 bytes to the right of 2320-byte "
             "region\nallocated by thread T0 here:\n  #0 __interceptor_malloc\n  #1 _objalloc_alloc objalloc.c:143"
             "\n  #2 bfd_alloc opncls.c:1032\n\n")

t1 = tempfile.mkdtemp(prefix="vp_sds_"); s = allocmodel.program_alloc_site(mk(t1, SDS_CARVE, SDS_CRASH))
check("sds: size_arg=1, head=16, tail=1 (len + nul), model=direct",
      s == {"function": "F", "line": 138, "seq": 0, "callee": "flb_sds_create_len",
            "size_arg": 1, "head": 16, "tail": 1, "model": "direct"}, s)
t2 = tempfile.mkdtemp(prefix="vp_bfd_"); b = allocmodel.program_alloc_site(mk(t2, BFD_CARVE, BFD_CRASH))
check("bfd: size_arg=1, head=16, tail=0, model=arena (objalloc backtrace)",
      b == {"function": "F", "line": 174, "seq": 0, "callee": "bfd_alloc",
            "size_arg": 1, "head": 16, "tail": 0, "model": "arena"}, b)
# a libc allocator is left to carve_site; an ambiguous/unowned region is None
c = dict(BFD_CARVE); c["regions"] = [dict(BFD_CARVE["regions"][0], callee={"name": "malloc", "seq": 0})]
check("a libc allocator callee is not a program site", allocmodel.program_alloc_site(mk(tempfile.mkdtemp(), c, BFD_CRASH)) is None)
c2 = dict(BFD_CARVE); c2["regions"] = [dict(BFD_CARVE["regions"][0], ownership=False)]
check("an unowned region is no program site", allocmodel.program_alloc_site(mk(tempfile.mkdtemp(), c2, BFD_CRASH)) is None)
# a large tail (object far from the allocation end: an arena sub-object) is not evidenced
c3 = json.loads(json.dumps(BFD_CARVE)); c3["regions"][0]["alloc_size"] = 4096
check("a large tail (arena slack after the object) is not a sound mapping",
      allocmodel.program_alloc_site(mk(tempfile.mkdtemp(), c3, BFD_CRASH)) is None)

print("\n[bind_target_sized rewrites the call, before replay]")
BFD_IR = ("""define dso_local i1 @F(i32 %0) !dbg !5 {
entry:
  %246 = load %struct.bfd*, %struct.bfd** @abfd
  %251 = sext i32 %0 to i64, !dbg !556
  %252 = call i8* @bfd_alloc(%struct.bfd* noundef %246, i64 noundef %251), !dbg !558
  ret i1 true
}
!558 = !DILocation(line: 174, column: 2, scope: !5)
""")
ll, nb, nc = probes.bind_target_sized(BFD_IR, b)
check("bfd call rewritten to vp_target_sized with the i64 size, head 16, tail 0, seq 0",
      "call i8* @vp_target_sized(i64 %251, i32 16, i32 0, i32 0), !dbg !558" in ll and "@bfd_alloc(" not in ll
      and nb == 1, ll)
check("a non-constant request is counted non-const (nc=0)", nc == 0, nc)
check("the declaration is added", "declare i8* @vp_target_sized(i64, i32, i32, i32)" in ll)

SDS_IR = ("""define dso_local i1 @F(i8* %0) !dbg !5 {
entry:
  %23 = load i8*, i8** @s
  %25 = load i32, i32* @n
  %26 = call i8* @flb_sds_create_len(i8* noundef %23, i32 noundef %25), !dbg !308
  ret i1 true
}
!308 = !DILocation(line: 138, column: 9, scope: !5)
""")
ll2, nb2, nc2 = probes.bind_target_sized(SDS_IR, s)
check("sds i32 size is zext to i64 then passed, head 16 (the header before F's buffer), tail 1",
      "%vpsz0 = zext i32 %25 to i64" in ll2
      and "call i8* @vp_target_sized(i64 %vpsz0, i32 16, i32 1, i32 0), !dbg !308" in ll2 and nb2 == 1, ll2)
# a constant request counts const (the arena gate would allow it)
CONST_IR = BFD_IR.replace("i64 noundef %251", "i64 noundef 160")
_l, _nb, _nc = probes.bind_target_sized(CONST_IR, b)
check("a constant request is counted const (nc=1)", _nb == 1 and _nc == 1, (_nb, _nc))
# a call at another line is not bound; only the site line
OTHER = BFD_IR.replace("!DILocation(line: 174", "!DILocation(line: 999")
_l2, _nb2, _nc2 = probes.bind_target_sized(OTHER, b)
check("no call at the site line binds nothing", _nb2 == 0, _nb2)
# line None binds F's only call
_l3, _nb3, _nc3 = probes.bind_target_sized(OTHER, dict(b, line=None))
check("line None binds F's only call of the callee", _nb3 == 1, _nb3)
TWO = OTHER.replace("  ret i1 true", "  %253 = call i8* @bfd_alloc(%struct.bfd* noundef %246, i64 noundef 8), !dbg !558\n"
                    "  ret i1 true")
_l4, _nb4, _nc4 = probes.bind_target_sized(TWO, dict(b, line=None))
check("line None binds none where F has two calls of it", _nb4 == 0 and "@vp_target_sized(" not in _l4, _nb4)

print("\n[engine: an arena and a direct allocator are bound alike]")
try:
    import engine
    engine._CANDIDATE_C = None
    v, c = engine.bind_program_alloc(mk(tempfile.mkdtemp(), SDS_CARVE, SDS_CRASH), SDS_IR, SDS_IR)
    check("a direct allocator binds both versions", "@vp_target_sized(" in v and "@vp_target_sized(" in c)
    v1, c1 = engine.bind_program_alloc(mk(tempfile.mkdtemp(), BFD_CARVE, BFD_CRASH), BFD_IR, BFD_IR)
    check("an arena allocator with a non-constant request is bound in both versions",
          "@vp_target_sized(" in v1 and "@vp_target_sized(" in c1)
    v2, c2 = engine.bind_program_alloc(mk(tempfile.mkdtemp(), BFD_CARVE, BFD_CRASH), CONST_IR, CONST_IR)
    check("an arena allocator with a constant request is bound", "@vp_target_sized(" in v2)
    # A candidate that changed the call's own line binds its F's only call, the vulnerable F's calls being
    # counted before the rewrite removes them (counting after it gives TARGET_SITE_UNMAPPED)
    tu = mk(tempfile.mkdtemp(), SDS_CARVE, SDS_CRASH)
    src = ["/* l%d */" % i for i in range(1, 201)]
    src[137] = "    out = flb_sds_create_len(uri, len);"
    vc, cc = os.path.join(tu.directory, "vul.c"), os.path.join(tu.directory, "cand.c")
    open(vc, "w").write("\n".join(src))
    open(cc, "w").write("\n".join(src[:137] + ["    out = flb_sds_create_len(uri, n);"] + src[138:]))
    tu.vulnerable, tu.path = "vul.c", (lambda p, d=tu.directory: os.path.join(d, p))
    engine._CANDIDATE_C = cc
    MOVED = SDS_IR.replace("!DILocation(line: 138", "!DILocation(line: 140")
    try:
        v3, c3 = engine.bind_program_alloc(tu, SDS_IR, MOVED)
        check("a changed call line binds the candidate's only call (unique)", "@vp_target_sized(" in c3, c3)
    except engine.BuildError as e:
        check("a changed call line binds the candidate's only call (unique)", False, str(e))
    try:
        engine.bind_program_alloc(tu, SDS_IR, MOVED.replace("@flb_sds_create_len(", "@other_alloc("))
        check("a candidate with no call of it is TARGET_SITE_UNMAPPED", False)
    except engine.BuildError as e:
        check("a candidate with no call of it is TARGET_SITE_UNMAPPED", "TARGET_SITE_UNMAPPED" in str(e), str(e))
    TWO_C = MOVED.replace("  ret i1 true", "  %27 = call i8* @flb_sds_create_len(i8* noundef %23, i32 noundef 4), "
                          "!dbg !308\n  ret i1 true")
    try:
        engine.bind_program_alloc(tu, SDS_IR, TWO_C)
        check("two calls in the candidate's F name no site, and the refusal says so", False)
    except engine.BuildError as e:
        check("two calls in the candidate's F name no site, and the refusal says so",
              "makes 2 call(s) of flb_sds_create_len" in str(e), str(e))
    engine._CANDIDATE_C = None

    check("the bound call is the engine's own, not control leaving the module (module_escapes)",
          not [k for k, _ in probes.module_escapes(ll2)[0] if "vp_target_sized" in k], probes.module_escapes(ll2)[0])
except ImportError as e:
    print(f"  skip engine checks: {e}")

print("\n[natively: vp_target_sized returns the engine object, head bytes in, at extent head + size + tail]")
import shutil, subprocess
CC = shutil.which("clang-14") or shutil.which("clang"); RT = os.path.join(SRC, "runtime")
DRV = r"""
#include <stddef.h>
#include <stdint.h>
void vp_sink_configure(size_t, size_t); void *vp_sink_object(void); void vp_probe_running(int);
void *vp_target_sized(size_t, int, int, int); uintptr_t vp__cut_limit(int);
int main(int argc, char **argv) {
    vp_sink_configure(64, 8);
    unsigned char *o = vp_sink_object(); vp_probe_running(0);
    unsigned char *p = vp_target_sized(20, 16, 1, 0); /* the site's first call: a 16-byte header, len 20 + nul */
    if (argv[1][0]=='a') return p==o+16 ? 0 : 3;      /* F's pointer is the header's length into the object */
    if (argv[1][0]=='c') return vp__cut_limit(0)==37 ? 0 : 5;   /* the extent is the whole block */
    if (argv[1][0]=='b') { unsigned char *q = vp_target_sized(8, 16, 0, 0); return q ? 0 : 4; }
    return 0;
}
"""
if not CC:
    print("  skip: no clang")
else:
    td = tempfile.mkdtemp(prefix="vp_program_allocator_sized_"); exe = os.path.join(td, "x")
    open(os.path.join(td, "x.c"), "w").write(DRV)
    r = subprocess.run([CC, "-g", "-DVP_SINK_OBJECT=1", f"-I{RT}", os.path.join(td, "x.c"),
                        os.path.join(RT, "vp_probes.c"), os.path.join(RT, "vp_undolog.c"), "-o", exe],
                       capture_output=True, text=True)
    check("the native build links", r.returncode == 0, r.stderr[-500:])
    if r.returncode == 0:
        check("the sized call returns the engine object, past its header", subprocess.run([exe, "a"]).returncode == 0)
        check("its extent is head + size + tail", subprocess.run([exe, "c"]).returncode == 0)
        check("a later call is the allocator's", subprocess.run([exe, "b"]).returncode == 0)
print("\n[record_run labels a site refusal as its signal, not a tool error]")
import record_run
tr = "refusing to judge patched.c: TARGET_SITE_UNMAPPED: no call of bfd_alloc in the candidate's F\n"
check("TARGET_SITE_UNMAPPED is the run's status", (record_run.verdict_line(tr) or {}).get("status") == "TARGET_SITE_UNMAPPED",
      record_run.verdict_line(tr))
check("an unrelated refusal is still no status here", record_run.verdict_line("refusing to judge x.c: other\n") is None)
print()
print("ALL TESTS PASSED" if not fails else f"{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
