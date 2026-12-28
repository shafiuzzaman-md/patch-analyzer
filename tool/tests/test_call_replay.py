"""Test carving of F's callees: the capture wraps F's calls in place (no line moves) so the
probe records their results and the bytes they write through pointer arguments, and the
harness replays them for a callee the module does not define (materialize.replay_runtime,
stubs.ir_stubs_replay). A toy F computes from a callee's result and out-parameter: with the
recorded results it computes what the PoC run computed (44), with zero stubs it does not (0)."""
import os, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis")]
import capture, materialize, stubs                                    # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

if not shutil.which("clang-14"):
    print("SKIPPED: no clang-14"); sys.exit(0)

F = """int helper(int x, int *out);
static int sq(int v)
{
    return v * v;
}

int F(int *buf, int n) {
    int t = 0;
    int r = helper(n,
                   &t);
    int s = sq(r) + t;
    (void)buf;
    return s;
}
"""
tmp = tempfile.mkdtemp(prefix="vp_test_call_replay_")
def path(n): return os.path.join(tmp, n)
def run(*a): return subprocess.run(list(a), capture_output=True, text=True)
open(path("f.c"), "w").write(F)
run("clang-14", "-S", "-emit-llvm", "-g", "-O0", path("f.c"), "-o", path("f.ll"))
ll = open(path("f.ll")).read()

sites = capture.call_sites(ll, "F")
check("the IR names F's two callees, helper's second parameter a 4-byte pointee",
      set(sites) == {"helper", "sq"} and sites["helper"]["ptr_bytes"] == [0, 4]
      and not sites["helper"]["void"], str(sites))

# a pointer word out-parameter is compared as a word, so the block it hands back is recorded;
# a byte buffer or a struct as far as it is addressable
G = """struct st { int a; char b[40]; };
int get(int n, char **out);
void fill(char *buf, struct st *s);
int G(int n) {
    char *p = 0, buf[16];
    struct st s;
    fill(buf, &s);
    return get(n, &p) + buf[1] + s.a;
}
"""
open(path("g.c"), "w").write(G)
gl = run("clang-14", "-S", "-emit-llvm", "-g", "-O0", path("g.c"), "-o", "-").stdout
gs = capture.call_sites(gl, "G")
check("a char ** out-parameter is compared as a pointer word, a buffer and a struct as spans",
      gs.get("get", {}).get("ptr_bytes") == [0, 8]
      and gs.get("fill", {}).get("ptr_bytes") == [capture._RR_SPAN, capture._RR_SPAN], str(gs))

probed, a, b = capture.instrument(F, "F", [("int *", "buf"), ("int", "n")], [], calls=sites)
ids = capture.instrument.ids
check("wrapping moves no line", probed.split("\n")[:F.count("\n")] != [] and
      len(probed.split(capture.PROBE_MARK)[0].rstrip("\n").split("\n")) == len(F.rstrip("\n").split("\n")),
      "")
check("both calls are wrapped, each with its source line",
      "vpc_rr(%d, 9," % ids["helper"] in probed and "vpc_rr(%d, 11," % ids["sq"] in probed)
open(path("probed.c"), "w").write(probed)
r = run("clang-14", "-fsyntax-only", "-w", path("probed.c"))
check("the probed file compiles", r.returncode == 0, r.stderr[:300])
open(path("probed_et.c"), "w").write("extern char etext;\n" + probed)
r = run("clang-14", "-fsyntax-only", "-w", path("probed_et.c"))
check("and so it does where the project declares etext its own way", r.returncode == 0, r.stderr[:300])

text = ("VPC BEGIN 1\nVPC END\nVPR RET %d 0 9 06000000\nVPR W %d 0 1 0 08\nVPR RET %d 0 11 24000000\n"
        % (ids["helper"], ids["helper"], ids["sq"]))
rec = capture.parse_calls(text, ids)
check("the records parse: helper returned 6 and wrote 8 through its second argument",
      rec.get("helper") == [{"seq": 0, "line": 9, "ret": "06000000",
                             "writes": [{"arg": 1, "off": 0, "hex": "08"}]}],
      str(rec))

class Carve: pass
c = Carve(); c.target_region = 0; c.regions = {0: {"base_addr": "4096", "size": 64}}
c.d = {"calls": {"records": rec}}
defs, regs, _names = materialize.replay_runtime(c)
main = ["#include <string.h>", "#include <stdlib.h>", "int F(int *buf, int n);"] + defs + [
        "static void vp_track(void *p, unsigned long n) { (void)p; (void)n; }", "int main(void) { unsigned char *vp_obj = malloc(64);"] + regs + ["  return F((int *)vp_obj, 3); }"]
open(path("h.c"), "w").write("\n".join(main) + "\n")
for f in ("f", "h"):
    run("clang-14", "-O0", "-c", "-emit-llvm", path(f + ".c"), "-o", path(f + ".bc"))
run("llvm-link-14", path("f.bc"), path("h.bc"), "-o", path("linked.bc"))
lt = run("llvm-dis-14", path("linked.bc"), "-o", "-").stdout
und = stubs.undefined_functions(lt)
check("the stub generator reads the harness's replay list", stubs.replay_names_in_ll(lt)[:1] == ["helper"],
      str(stubs.replay_names_in_ll(lt)))
results = {}
for kind, unit in (("replay", stubs.ir_stubs_replay(lt, und, stubs.replay_names_in_ll(lt))),
                   ("zero", stubs.ir_stubs(lt, und))):
    open(path(kind + ".ll"), "w").write(unit)
    run("llvm-as-14", path(kind + ".ll"), "-o", path(kind + ".bc"))
    run("llvm-link-14", path("linked.bc"), path(kind + ".bc"), "-o", path(kind + "_all.bc"))
    run("clang-14", path(kind + "_all.bc"), "-o", path(kind))
    results[kind] = subprocess.run([path(kind)]).returncode
check("with the recorded results F computes what the PoC run computed (44)", results.get("replay") == 44,
      str(results))
check("with zero stubs it does not (0)", results.get("zero") == 0, str(results))

# a call past the recording (an input that calls more often than the PoC did) returns zero, as a
# stub does on both sides, and does not kill the path
past = ["#include <string.h>", "#include <stdlib.h>"] + defs + [
        "static void vp_track(void *p, unsigned long n) { (void)p; (void)n; }",
        "int main(void) { unsigned char *vp_obj = malloc(64);"] + regs + [
        "  unsigned long long a = vp_rr_ret(0), b = vp_rr_ret(0);",
        "  return a == 6 && b == 0 ? 0 : 1; }"]
open(path("past.c"), "w").write("\n".join(past) + "\n")
run("clang-14", "-O0", "-w", path("past.c"), "-o", path("past"))
rp = subprocess.run([path("past")])
check("a call past the recording returns zero and the run goes on", rp.returncode == 0
      and "vp_rr_boundary" not in "\n".join(defs), str(rp.returncode))

# a call nested in another's arguments: both wrapped, the outer one's arguments kept whole
NS = "int outer(int a, int b);\nint inner(int x);\nint N(int t) {\n    return outer(1,\n                 inner(t) + 2);\n}\n"
nsrc, nids = capture.wrap_calls(NS, NS.index("int N"), len(NS),
                                {"outer": {"void": False, "ptr_bytes": [0, 0]},
                                 "inner": {"void": False, "ptr_bytes": [0]}})
open(path("nest.c"), "w").write(nsrc.replace("vpc_rr(", "(void)(").replace(", &vpr, sizeof vpr)", ")"))
r = run("clang-14", "-fsyntax-only", "-w", path("nest.c"))
check("a call nested in another's arguments is wrapped inside it, and the file compiles",
      r.returncode == 0 and nsrc.count("\n") == NS.count("\n") and "outer(vpa0, vpa1)" in nsrc,
      r.stderr[:300] + nsrc)

# a callee a macro also calls is not recorded: the replay would run past the recording
MS = "int get(int x);\n#define GET2(v) get(v)\nint M(int t) {\n    return get(t) + GET2(t);\n}\n"
open(path("m.c"), "w").write(MS)
ml = run("clang-14", "-S", "-emit-llvm", "-O0", path("m.c"), "-o", "-").stdout
msites = capture.call_sites(ml, "M")
msrc, mids = capture.wrap_calls(MS, MS.index("int M"), len(MS), msites)
check("a callee a macro hides a call of is left unwrapped", msites["get"]["calls"] == 2 and not mids
      and "vpc_rr" not in msrc, str(msites) + msrc)

# a callee that hands back a heap block it allocated: the replay hands back a copy of its
# recorded bytes, which F reads and frees, never the PoC run's address
G = """#include <stdlib.h>
char *mk(int n);
int G(int n) {
    char *p = mk(n);
    int v = p[2];
    free(p);
    return v;
}
"""
open(path("g.c"), "w").write(G)
gl = run("clang-14", "-S", "-emit-llvm", "-g", "-O0", path("g.c"), "-o", "-").stdout
gids = {"mk": 0}
text = "VPR RET 0 0 4 0010aa5500600000\nVPR B 0 0 4\nVPR BH 0 0 0 0a0b2a0c\n"
grec = capture.parse_calls(text, gids)
check("a returned heap block's bytes parse", (grec.get("mk") or [{}])[0].get("block") ==
      {"size": 4, "hex": "0a0b2a0c"}, str(grec))
c.d = {"calls": {"records": grec}}
defs, regs, _names = materialize.replay_runtime(c)
main = ["#include <string.h>", "#include <stdlib.h>", "int G(int n);"] + defs + [
        "static void vp_track(void *p, unsigned long n) { (void)p; (void)n; }",
        "int main(void) { unsigned char *vp_obj = malloc(64);"] + regs + ["  return G(3); }"]
open(path("hg.c"), "w").write("\n".join(main) + "\n")
open(path("g.ll"), "w").write(gl)
run("clang-14", "-O0", "-c", "-emit-llvm", path("hg.c"), "-o", path("hg.bc"))
run("llvm-as-14", path("g.ll"), "-o", path("g.bc"))
run("llvm-link-14", path("g.bc"), path("hg.bc"), "-o", path("glinked.bc"))
glt = run("llvm-dis-14", path("glinked.bc"), "-o", "-").stdout
open(path("gs.ll"), "w").write(stubs.ir_stubs_replay(glt, stubs.undefined_functions(glt), stubs.replay_names_in_ll(glt)))
run("llvm-as-14", path("gs.ll"), "-o", path("gs.bc"))
run("llvm-link-14", path("glinked.bc"), path("gs.bc"), "-o", path("g_all.bc"))
r = run("clang-14", path("g_all.bc"), "-o", path("g"))
rc = subprocess.run([path("g")]).returncode if r.returncode == 0 else r.stderr[:300]
check("F reads the replayed block's third byte (42) and frees it", rc == 42, str(rc))

# a callee that returns a struct through the IR's hidden first argument: the capture shifts
# the C arguments by one and records the struct as bytes written through that argument
H = """struct S { long a, b, c; };
struct S mk2(int n, int *out);
int H(int n) {
    int t = 0;
    struct S s = mk2(n, &t);
    return (int)s.b + t;
}
"""
open(path("hs.c"), "w").write(H)
hl = run("clang-14", "-S", "-emit-llvm", "-g", "-O0", path("hs.c"), "-o", "-").stdout
hsites = capture.call_sites(hl, "H")
check("a struct return is a value, its C arguments shifted past the hidden one",
      hsites.get("mk2", {}).get("sret") and not hsites["mk2"]["void"] and hsites["mk2"]["ptr_bytes"] == [0, 4],
      str(hsites))
hprobed, _a, _b = capture.instrument(H, "H", [("int", "n")], [], calls=hsites)
hid = capture.instrument.ids["mk2"]
check("the struct is recorded through argument 0 and the out-parameter through argument 2",
      "vpc_rr_sret(%d, &vpr" % hid in hprobed and "vpc_rr_post(%d, 2," % hid in hprobed, "")
open(path("hprobed.c"), "w").write(hprobed)
r = run("clang-14", "-fsyntax-only", "-w", path("hprobed.c"))
check("the probed file compiles", r.returncode == 0, r.stderr[:300])
text = "VPR RET 0 0 5 -\nVPR W 0 0 0 0 %s\nVPR W 0 0 2 0 05000000\n" % (
    (1).to_bytes(8, "little") + (37).to_bytes(8, "little") + (3).to_bytes(8, "little")).hex()
c.d = {"calls": {"records": capture.parse_calls(text, {"mk2": 0})}}
defs, regs, _names = materialize.replay_runtime(c)
main = ["#include <string.h>", "#include <stdlib.h>", "int H(int n);"] + defs + [
        "static void vp_track(void *p, unsigned long n) { (void)p; (void)n; }",
        "int main(void) { unsigned char *vp_obj = malloc(64);"] + regs + ["  return H(3); }"]
open(path("hh.c"), "w").write("\n".join(main) + "\n")
open(path("hs.ll"), "w").write(hl)
run("clang-14", "-O0", "-c", "-emit-llvm", path("hh.c"), "-o", path("hh.bc"))
run("llvm-as-14", path("hs.ll"), "-o", path("hs.bc"))
run("llvm-link-14", path("hs.bc"), path("hh.bc"), "-o", path("hlinked.bc"))
hlt = run("llvm-dis-14", path("hlinked.bc"), "-o", "-").stdout
open(path("hst.ll"), "w").write(stubs.ir_stubs_replay(hlt, stubs.undefined_functions(hlt), stubs.replay_names_in_ll(hlt)))
run("llvm-as-14", path("hst.ll"), "-o", path("hst.bc"))
run("llvm-link-14", path("hlinked.bc"), path("hst.bc"), "-o", path("h_all.bc"))
r = run("clang-14", path("h_all.bc"), "-o", path("hx"))
rc = subprocess.run([path("hx")]).returncode if r.returncode == 0 else r.stderr[:300]
check("F reads the replayed struct's field and out-parameter (37 + 5)", rc == 42, str(rc))

# a callee that hands back a heap block through an out-parameter: the replay writes a pointer
# to a fresh copy of its recorded bytes there
K = """#include <stdlib.h>
int get(int n, char **out);
int K(int n) {
    char *p = 0;
    int r = get(n, &p);
    int v = p[1] + r;
    free(p);
    return v;
}
"""
open(path("k.c"), "w").write(K)
kl = run("clang-14", "-S", "-emit-llvm", "-g", "-O0", path("k.c"), "-o", "-").stdout
ksites = capture.call_sites(kl, "K")
check("a pointer-to-pointer out-parameter is recorded as a word",
      ksites.get("get", {}).get("ptr_bytes") == [0, 8], str(ksites))
text = ("VPR RET 0 0 5 02000000\nVPR W 0 0 1 0 0010aa5500600000\nVPR WB 0 0 1 0 3\n"
        "VPR WBH 0 0 1 0 0 052807\n")
krec = capture.parse_calls(text, {"get": 0})
check("a heap block written through an argument parses",
      (krec.get("get") or [{}])[0].get("blocks") == [{"arg": 1, "off": 0, "size": 3, "hex": "052807"}], str(krec))
c.d = {"calls": {"records": krec}}
defs, regs, _names = materialize.replay_runtime(c)
main = ["#include <string.h>", "#include <stdlib.h>", "int K(int n);"] + defs + [
        "static void vp_track(void *p, unsigned long n) { (void)p; (void)n; }",
        "int main(void) { unsigned char *vp_obj = malloc(64);"] + regs + ["  return K(3); }"]
open(path("hk.c"), "w").write("\n".join(main) + "\n")
open(path("k.ll"), "w").write(kl)
run("clang-14", "-O0", "-c", "-emit-llvm", path("hk.c"), "-o", path("hk.bc"))
run("llvm-as-14", path("k.ll"), "-o", path("k.bc"))
run("llvm-link-14", path("k.bc"), path("hk.bc"), "-o", path("klinked.bc"))
klt = run("llvm-dis-14", path("klinked.bc"), "-o", "-").stdout
open(path("ks.ll"), "w").write(stubs.ir_stubs_replay(klt, stubs.undefined_functions(klt), stubs.replay_names_in_ll(klt)))
run("llvm-as-14", path("ks.ll"), "-o", path("ks.bc"))
run("llvm-link-14", path("klinked.bc"), path("ks.bc"), "-o", path("k_all.bc"))
r = run("clang-14", path("k_all.bc"), "-o", path("kx"))
rc = subprocess.run([path("kx")]).returncode if r.returncode == 0 else r.stderr[:300]
check("F reads the block written through its out-parameter (40 + 2) and frees it", rc == 42, str(rc))

# A call in another's arguments: both are wrapped and the outer keeps every argument.
N = F.replace("helper(n,", "helper(sq(n),")
nprobed, _a, _b = capture.instrument(N, "F", [("int *", "buf"), ("int", "n")], [], calls=sites)
nid = capture.instrument.ids
open(path("nested.c"), "w").write(nprobed)
r = run("clang-14", "-fsyntax-only", "-w", path("nested.c"))
check("a nested call is wrapped inside its caller's argument, which compiles",
      r.returncode == 0 and "helper(vpa0, vpa1)" in nprobed and "vpc_rr(%d, 9," % nid["sq"] in nprobed,
      r.stderr[:300])

# A call the source spells through a macro is found by the position the IR gives it; a
# macro whose arguments are not the callee's is left alone.
MC = """int get(int n, char **out);
void logit(int lvl, const char *f, int n);
#define RD(a, b) get(a, b)
#define LOG(n) logit(1, "x", n)
#define SET(d, s) do { cp(d, s); } while (0)
void cp(char **d, char **s);
int M(int n) {
    char *p = 0, *q = 0;
    int r = RD(n, &p);
    LOG(r);
    SET(&q, &p);
    return r + p[0];
}
"""
open(path("mc.c"), "w").write(MC)
ml = run("clang-14", "-S", "-emit-llvm", "-g", "-O0", path("mc.c"), "-o", "-").stdout
mprobed, _a, _b = capture.instrument(MC, "M", [("int", "n")], [], calls=capture.call_sites(ml, "M"))
mid = capture.instrument.ids
check("a macro spelling the call is wrapped and recorded as the callee",
      "RD(vpa0, vpa1); vpc_rr(%d, 9," % mid["get"] in mprobed and "LOG(r)" in mprobed
      and "SET(&q, &p)" in mprobed, mprobed[:600])
open(path("mprobed.c"), "w").write(mprobed)
r = run("clang-14", "-fsyntax-only", "-w", path("mprobed.c"))
check("and the probed file compiles", r.returncode == 0, r.stderr[:300])

# A macro whose arguments are not the callee's (binutils' XRESIZEVEC(T, p, n) for xrealloc(p,
# n)) and whose value is used: its value is recorded as the callee's result, so the
# block F reallocates is a recorded block
RS = """void *grow(void *p, unsigned long n);
#define RESIZE(T, p, n) ((T *) grow((void *) (p), sizeof (T) * (n)))
#define NOTE(a, b, c) note(a)
void note(int a);
int *files;
int R(unsigned long n) {
    files = RESIZE(int, files, n);
    return files[0];
}
"""
open(path("rs.c"), "w").write(RS)
rl = run("clang-14", "-S", "-emit-llvm", "-g", "-O0", path("rs.c"), "-o", "-").stdout
rprobed, _a, _b = capture.instrument(RS, "R", [("unsigned long", "n")], [], calls=capture.call_sites(rl, "R"))
rid = capture.instrument.ids
check("a macro of other arguments whose value is used records its value as the callee's",
      # the region snapshot around the call (vpc_rr_snap / vpc_rr_diff)
      "vpc_rr_snap(); __auto_type vpr = RESIZE(int, files, n); vpc_rr(%d, 7, &vpr, sizeof vpr); "
      "vpc_rr_diff(%d, 0u); vpr;" % (rid.get("grow", -1), rid.get("grow", -1))
      in rprobed, rprobed[-900:])
open(path("rprobed.c"), "w").write(rprobed)
r = run("clang-14", "-fsyntax-only", "-w", path("rprobed.c"))
check("and that probed file compiles", r.returncode == 0, r.stderr[:300])

# Under the sanitizer the recorder reads nothing a call freed, so the calls after a free are
# recorded too, and a block handed back through a char ** out-parameter is.
U = """#include <stdlib.h>
int get(int n, char **out);
int U(int n) {
    char *p = 0;
    int r = get(n, &p);
    int v = p[1] + r;
    free(p);
    return v + get(n, &p);
}
"""
UL = """#include <stdlib.h>
int get(int n, char **out) { char *b = malloc(3); b[0] = 5; b[1] = 40; b[2] = 7; *out = b; return n; }
int U(int n);
int main(void) { return U(2) == 44 ? 0 : 1; }
"""
open(path("u.c"), "w").write(U)
open(path("ulib.c"), "w").write(UL)
ul = run("clang-14", "-S", "-emit-llvm", "-g", "-O0", path("u.c"), "-o", "-").stdout
uprobed, _a, _b = capture.instrument(U, "U", [("int", "n")], [], calls=capture.call_sites(ul, "U"))
uid = capture.instrument.ids
open(path("uprobed.c"), "w").write(uprobed.replace("%%", "%"))
r = run("clang-14", "-fsanitize=address", "-g", "-w", path("uprobed.c"), path("ulib.c"), "-o", path("ux"))
if r.returncode == 0:
    # without address randomization: clang-14's sanitizer runtime fails to start on some
    # kernels' layouts, which is no fault of the recorder
    norand = ["setarch", os.uname().machine, "-R"] if shutil.which("setarch") else []
    out = subprocess.run(norand + [path("ux")], capture_output=True, text=True,
                         env=dict(os.environ, VPC_MODE="carve", VPC_K="1",
                                  ASAN_OPTIONS="detect_leaks=0")).stderr
    recs = capture.parse_calls(out, uid)
    check("the recorder survives the free and records the call after it",
          "AddressSanitizer" not in out and len(recs.get("get") or []) == 2, out[-400:])
    check("the block get hands back through its char ** is recorded",
          ((recs.get("get") or [{}])[0].get("blocks") or [{}])[0].get("hex") == "052807", str(recs))
else:
    check("the probed file builds under the sanitizer", False, r.stderr[:300])

# An out-parameter in F's own frame the call leaves as it was (g_match_info_fetch_pos's
# start_pos = 0) is recorded whole: the harness's local holds no PoC value of its own.
SP = """int pos(int n, int *s, int *e);
int peek(const unsigned char *b);
int SP(int n) {
    int s = 0, e = 0;
    unsigned char buf[32] = {0};
    buf[26] = 9;
    pos(n, &s, &e);
    return s + e + peek(buf + 26);
}
"""
SPL = """int pos(int n, int *s, int *e) { (void)s; *e = n; return 1; }
int peek(const unsigned char *b) { return b[0] - 9; }
int SP(int n);
int main(void) { return SP(3) == 3 ? 0 : 1; }
"""
open(path("sp.c"), "w").write(SP)
open(path("splib.c"), "w").write(SPL)
spl = run("clang-14", "-S", "-emit-llvm", "-g", "-O0", path("sp.c"), "-o", "-").stdout
spprobed, _a, _b = capture.instrument(SP, "SP", [("int", "n")], [], calls=capture.call_sites(spl, "SP"))
spid = capture.instrument.ids
open(path("spprobed.c"), "w").write(spprobed.replace("%%", "%"))
r = run("clang-14", "-fsanitize=address", "-g", "-w", path("spprobed.c"), path("splib.c"), "-o", path("spx"))
if r.returncode == 0:
    norand = ["setarch", os.uname().machine, "-R"] if shutil.which("setarch") else []
    out = subprocess.run(norand + [path("spx")], capture_output=True, text=True,
                         env=dict(os.environ, VPC_MODE="carve", VPC_K="1",
                                  ASAN_OPTIONS="detect_leaks=0")).stderr
    w = ((capture.parse_calls(out, spid).get("pos") or [{}])[0]).get("writes")
    check("an untouched out-parameter in F's frame is recorded whole, the written one too",
          w is not None and {"arg": 1, "off": 0, "hex": "00000000"} in w
          and {"arg": 2, "off": 0, "hex": "03000000"} in w, out[-400:])
    # a pointer into a stack buffer the callee only reads, 6 bytes before its end, is no write
    pk = (capture.parse_calls(out, spid).get("peek") or [{}])[0]
    check("a read-only pointer into a stack buffer records no write", "seq" in pk and not pk.get("writes"),
          str(pk) + out[-400:])
else:
    check("the stack out-parameter probe builds under the sanitizer", False, r.stderr[:300])

# A callee that returns a pointer into a heap block (a read-ahead buffer): the recorder keeps the
# block's size, the pointer's offset and the bytes from it on.
RA = """const unsigned char *ahead(int n);
int RA(int n) {
    const unsigned char *b = ahead(n);
    return b[0] + b[1];
}
"""
RAL = """#include <stdlib.h>
static unsigned char *buf;
const unsigned char *ahead(int n) { buf = malloc(100); for (int i = 0; i < 100; i++) buf[i] = i; return buf + n; }
int RA(int n);
int main(void) { return RA(90) == 181 ? 0 : 1; }
"""
open(path("ra.c"), "w").write(RA)
open(path("ralib.c"), "w").write(RAL)
ral = run("clang-14", "-S", "-emit-llvm", "-g", "-O0", path("ra.c"), "-o", "-").stdout
raprobed, _a, _b = capture.instrument(RA, "RA", [("int", "n")], [], calls=capture.call_sites(ral, "RA"))
raid = capture.instrument.ids
open(path("raprobed.c"), "w").write(raprobed.replace("%%", "%"))
r = run("clang-14", "-fsanitize=address", "-g", "-w", path("raprobed.c"), path("ralib.c"), "-o", path("rax"))
if r.returncode == 0:
    norand = ["setarch", os.uname().machine, "-R"] if shutil.which("setarch") else []
    out = subprocess.run(norand + [path("rax")], capture_output=True, text=True,
                         env=dict(os.environ, VPC_MODE="carve", VPC_K="1",
                                  ASAN_OPTIONS="detect_leaks=0")).stderr
    blk = ((capture.parse_calls(out, raid).get("ahead") or [{}])[0]).get("block")
    check("a pointer 90 bytes into a 100-byte block: size, offset and the 10 bytes from it",
          {k: v for k, v in (blk or {}).items() if k != "pre"}
          == {"size": 100, "off": 90, "hex": bytes(range(90, 100)).hex()}, out[-400:])
    check("and the 90 bytes before it, from the chunk's start",
          (blk or {}).get("pre") == bytes(range(90)).hex(), out[-400:])
else:
    check("the interior-pointer probe builds under the sanitizer", False, r.stderr[:300])

# a pointer the callee advanced through an out-parameter, into a carved region: relocated
c.regions = {0: {"base_addr": "4096", "size": 64}}
c.d = {"calls": {"records": capture.parse_calls(
    "VPR RET 0 0 5 00000000\nVPR W 0 0 0 0 %s\n" % (4096 + 9).to_bytes(8, "little").hex(), {"adv": 0})}}
defs, regs, _names = materialize.replay_runtime(c)
check("an advanced pointer is relocated into its region", "vp_rr_reg[0] + 9" in "\n".join(defs), "\n".join(defs))

shutil.rmtree(tmp, ignore_errors=True)
print("ALL TESTS PASSED" if not fails else f"{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
