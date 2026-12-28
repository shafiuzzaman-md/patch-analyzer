"""Replaying F's calls through function pointers (stubs.redirect_indirect, probes.program_functions'
tokens, materialize.replay_runtime's vp_rr_left): F's indirect calls go through a dispatcher per
call site. A pointer equal to a target recorded at that site returns that (site, target)'s
recorded results and applies its writes; a module function whose run stays in the module is
called; an unseen (site, target), a call past the recording, and a null pointer end the path at
the boundary: a read of stubs.icall_cut(k), published first as a cut (vp_cut / vp_cut_end). A
module whose carve recorded no indirect call is left as it was. Native, host clang."""
import os, re, shutil, subprocess, sys, tempfile, zlib

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis")]
import capture, materialize, probes, stubs                            # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

if not shutil.which("clang-14"):
    print("SKIPPED: no clang-14"); sys.exit(0)

F = """struct rd { int (*get)(struct rd *, int, short *); int (*tell)(struct rd *); int pos; };
int tell_m(struct rd *r) { return r->pos; }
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
tmp = tempfile.mkdtemp(prefix="vp_test_indirect_replay_")
def path(n): return os.path.join(tmp, n)
def run(*a, **k): return subprocess.run(list(a), capture_output=True, text=True, **k)
open(path("f.c"), "w").write(F)
ll = run("clang-14", "-S", "-emit-llvm", "-g", "-O0", path("f.c"), "-o", "-").stdout
ms = {m["site"]: m for m in stubs.indirect_sites(ll, "F")}
check("the module's sites", set(ms) == {"vpic:6:9", "vpic:9:14", "vpic:10:16"}, str(sorted(ms)))

def site(nm, targets):
    m = ms[nm]
    return {"line": m["line"], "col": m["col"], "slot": m["slot"], "ftype": m["ftype"],
            "calls": sum(targets.values()), "targets": targets, "unnamed": 0}
SITES = {"vpic:6:9": site("vpic:6:9", {"get_a": 1}),
         "vpic:9:14": site("vpic:9:14", {"get_a": 2, "get_b": 1}),
         "vpic:10:16": site("vpic:10:16", {"tell_m": 1})}
def rec(seq, ret, pos, side):
    return {"seq": seq, "line": 0, "ret": ret, "writes": [{"arg": 0, "off": 16, "hex": pos},
                                                         {"arg": 2, "off": 0, "hex": side}]}
RECS = {"vpic:6:9:get_a": [rec(0, "0a000000", "0a000000", "0800")],
        "vpic:9:14:get_a": [rec(0, "14000000", "14000000", "0700"), rec(1, "1e000000", "1e000000", "0800")],
        "vpic:9:14:get_b": [rec(0, "e8030000", "e8030000", "6400")],
        "vpic:10:16:tell_m": [{"seq": 0, "line": 10, "ret": "1e000000", "writes": []}]}

class Carve: pass
c = Carve(); c.target_region = 0; c.regions = {0: {"base_addr": "4096", "size": 64}}
c.d = {"calls": {"records": RECS, "sites": SITES}}
defs, regs, names = materialize.replay_runtime(c)
check("the harness counts each key's records (vp_rr_left)", any("int vp_rr_left(int c)" in d for d in defs))

rll, n = stubs.redirect_indirect(ll, "F", SITES, names)
check("every site of F is rewritten to its dispatcher, no other line touched",
      n == 3 and len(re.findall(r"call [^\n]*@vpic\.\d\(", rll)) == 3
      and not re.search(r"call i32 %\d+\(%struct\.rd\*", rll.split("define internal")[0]), "")
fll = probes.program_functions(rll, ["tell_m"], "vul", stubs.recorded_targets(SITES))
check("a recorded target outside the module stands for a token, never null",
      "inttoptr (i64 %d to i8*)" % stubs.icall_token(0) in fll and "@tell_m to i8*" in fll, "")
open(path("m.ll"), "w").write(fll)

def harness(get, calls, null_get=False):
    k = lambda s: "0x%08xu" % (zlib.crc32(s.encode()) & 0xffffffff)
    return "\n".join([
        "#include <string.h>", "#include <stdlib.h>", "#include <signal.h>", "#include <stdio.h>",
        "#include <unistd.h>",
        "struct rd { int (*get)(struct rd *, int, short *); int (*tell)(struct rd *); int pos; };",
        "int F(struct rd *r, int n);", "void *vp_program_function(unsigned key, const char *name);",
        "void klee_print_expr(const char *m, ...) { (void)m; }"] + defs + [
        "static void vp_track(void *p, unsigned long n) { (void)p; (void)n; }",
        "static void seg(int s, siginfo_t *si, void *u) { (void)s; (void)u;",
        "  printf(\"SEGV %lu\\n\", (unsigned long)si->si_addr); fflush(stdout); _exit(3); }",
        "int main(void) {",
        "  struct sigaction sa; memset(&sa, 0, sizeof sa); sa.sa_sigaction = seg; sa.sa_flags = SA_SIGINFO;",
        "  sigaction(SIGSEGV, &sa, 0);",
        "  unsigned char *vp_obj = calloc(1, 64);"] + regs + [
        "  struct rd *r = (struct rd *)vp_obj;",
        "  r->get = %s;" % ("0" if null_get else "vp_program_function(%s, \"%s\")" % (k(get), get)),
        "  r->tell = vp_program_function(%s, \"tell_m\");" % k("tell_m"),
        "  int v = 0;"] + ["  v = F(r, 1);"] * calls + [
        "  printf(\"RET %d\\n\", v); return 0; }"])

def build_run(tag, src):
    open(path(tag + ".c"), "w").write(src)
    b = run("clang-14", "-O0", "-w", path("m.ll"), path(tag + ".c"), "-o", path(tag))
    if b.returncode:
        return "BUILD " + b.stderr[:400]
    return run(path(tag)).stdout.strip()

out = build_run("ok", harness("get_a", 1))
check("a recorded (site, target) replays its results and writes; the module's tell_m runs on them (95)",
      out == "RET 95", out)
cut = lambda k: "SEGV %d" % stubs.icall_cut(k)
out = build_run("unseen", harness("get_b", 1))
check("a target recorded at another site but not this one ends the path at this site's cut",
      out == cut(0), out)
out = build_run("past", harness("get_a", 2))
check("a call past the recording ends the path at the cut, not a zero", out == cut(0), out)
out = build_run("null", harness("get_a", 1, null_get=True))
check("a null pointer at a site is the boundary too", out == cut(0), out)
check("the cut is published before it is read",
      re.search(r'call void \(i8\*, \.\.\.\) @klee_print_expr\([^\n]*@vpic\.cut\.lo[^\n]*i64 %d\)' % stubs.icall_cut(0), fll)
      is not None and "@vpic.cut.hi" in fll, "")

same, n0 = stubs.redirect_indirect(ll, "F", {}, names)
check("a carve with no indirect records leaves the module as it was", same == ll and n0 == 0)
check("and program_functions with no tokens is as before",
      probes.program_functions(ll, ["tell_m"], "vul") == probes.program_functions(ll, ["tell_m"], "vul", ()))

# a module whose lines moved (a candidate under the shared harness): the same slot at the same ordinal
moved = ll.replace("line: 6,", "line: 7,")
mm, nmv = stubs.redirect_indirect(moved, "F", SITES, names)
check("a site whose line moved is matched by its slot and ordinal", nmv == 3 and "@vpic.0(" in mm, str(nmv))

# leaves_module: a defined callee calling through a pointer leaves the module only with indirect=True
L2 = F + "int via(struct rd *r) { return r->tell(r); }\n"
open(path("l2.c"), "w").write(L2)
l2 = run("clang-14", "-S", "-emit-llvm", "-O0", path("l2.c"), "-o", "-").stdout
check("a callee calling through a pointer leaves the module where the carve recorded indirect calls",
      stubs.leaves_module(l2, "via") == [] and stubs.leaves_module(l2, "via", indirect=True) == ["<indirect>"],
      str(stubs.leaves_module(l2, "via", indirect=True)))
# under KLEE (in the image): the unseen target's cut is a "ptr" error at a published cut, which the
# error loop counts as unrecorded (engine.cut_table / unrecorded), and the recorded path returns 95
try:
    import engine
    klee = engine.KLEE if os.path.exists(engine.KLEE or "") else None
except Exception:
    klee = None
if klee:
    for tag, get, want in (("kok", "get_a", "ok"), ("kcut", "get_b", "cut")):
        src = harness(get, 1).replace("#include <signal.h>", "#include <signal.h>\nvoid klee_print_expr(const char *, ...);") \
            .replace("void klee_print_expr(const char *m, ...) { (void)m; }", "")
        src = re.sub(r"  struct sigaction sa;[^\n]*\n  sigaction\(SIGSEGV, &sa, 0\);\n", "", src)
        src = src.replace('printf(\"RET %d\\n\", v); return 0;', "return v == 95 ? 0 : 1;")
        open(path(tag + ".c"), "w").write(src)
        run("clang-14", "-O0", "-g", "-c", "-emit-llvm", "-w", path(tag + ".c"), "-o", path(tag + ".bc"))
        run("llvm-as-14", path("m.ll"), "-o", path("m.bc"))
        run("llvm-link-14", path("m.bc"), path(tag + ".bc"), "-o", path(tag + "_l.bc"))
        kr = run(klee, "--output-dir=" + path(tag + "_out"), path(tag + "_l.bc"))
        errs = [open(os.path.join(path(tag + "_out"), f)).read() for f in os.listdir(path(tag + "_out"))
                if f.endswith(".err")] if os.path.isdir(path(tag + "_out")) else []
        cuts = engine.cut_table(kr.stderr)
        if want == "ok":
            check("KLEE: the recorded (site, target) path ends without an error", not errs and "KLEE: done" in kr.stderr, (errs or [kr.stderr[-300:]])[0][:300])
        else:
            check("KLEE: the unseen target is a ptr error at a published cut (unrecorded)",
                  cuts[0] == [(stubs.icall_cut(0), stubs.icall_cut(0) + 1)] and len(errs) == 1
                  and engine.unrecorded(errs[0], cuts), str(cuts) + (errs or [kr.stderr[-400:]])[0][:400])
else:
    print("  (KLEE part skipped: no KLEE here)")
shutil.rmtree(tmp, ignore_errors=True)
print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
