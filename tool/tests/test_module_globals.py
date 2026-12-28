#!/usr/bin/env python3
"""A carved region that is one of the module's own file-scope objects is bound to the module's storage. The
capture carves the statics a recorded callee assigns (callee_written_globals), records a moved pointer word as its
move (VPR RWP) and a result pointing into a program global by name (VPR RG); the replay writes a bound region's
recorded writes into the running variant's own storage (vp_rr_at), repeats the move, and hands back the module's own
table entry (vp_rr_mod); the harness writes the pre-state into each variant's storage (vp_bind_global); the runtime
finds a registered global by its pairing key (vp_module_storage). The fixture has the shape of ckprefix's
last_repz_prefix = -1 and codep += 2. Native parts need clang. Ends with ALL TESTS PASSED."""
import os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import materialize, capture, probes                                                   # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name + (f"   {str(detail)[:400]}" if detail and not ok else ""))
    if not ok:
        fails.append(name)


K = {n: probes.global_key(n) for n in ("codep", "last_repz_prefix", "dis386_twobyte")} if hasattr(probes, "global_key") \
    else {}
check("probes.global_key pairs a module global by its name", bool(K) and K["codep"] == __import__("zlib").crc32(b"codep") & 0x7fffffff)

print("[the recorder's records, parsed]")
TEXT = "\n".join([
    "VPR RET 2 0 9585 01000000",
    "VPR RW 2 0 85435232 0 66",
    "VPR RWP 2 0 85435328 0 2 aa00000000000000",
    "VPR RW 2 0 85435392 0 ffffffff",
    "VPR RET 6 0 9663 e0aab80200000000",
    "VPR RG 6 0 dis386_twobyte 1248 24576",
])
rec = capture.parse_calls(TEXT, {"ckprefix": 2, "get_valid_dis386": 6})
ck, gv = rec.get("ckprefix", [{}])[0], rec.get("get_valid_dis386", [{}])[0]
check("a moved pointer word is a write with its delta and its bytes",
      ck.get("rwrites", [None, None])[1] == {"base": 85435328, "off": 0, "delta": 2, "hex": "aa00000000000000"}, ck)
check("the byte writes are as before", ck.get("rwrites", [None])[0] == {"base": 85435232, "off": 0, "hex": "66"})
check("a result into a program global carries its name, offset and size",
      gv.get("ret_global") == {"name": "dis386_twobyte", "off": 1248, "size": 24576}, gv)
check("the moved word counts its 8 bytes among the recorded writes", capture.unreplayed_writes(rec)[0] == 13,
      capture.unreplayed_writes(rec))

print("[the statics a recorded callee assigns]")
MOD = """static int rex;
static int last_repz_prefix;
static unsigned char *codep;
static char obuf[100];
static char *obufp;
static int the_other;
static int limit;
static int
ckprefix (void)
{
  rex = 0;
  last_repz_prefix = -1;
  if (the_other == 3 || limit >= 2) return 1;
  codep++;
  return 0;
}
static void
putop (const char *t)
{
  *obufp++ = *t;
  obuf[0] = 1;
}
int print_insn (int pc)
{
  the_other = pc;
  putop ("x");
  return ckprefix ();
}
"""
lines = MOD.split("\n")
gl = capture.file_globals(lines)
check("the fixture's file-scope objects are found", {"rex", "codep", "obufp", "obuf", "the_other", "limit"} <= gl, gl)
got = capture.callee_written_globals(lines, {"ckprefix": {}, "putop": {}, "shim_strlen": {}}, gl) \
    if hasattr(capture, "callee_written_globals") else None
check("the statics ckprefix and putop assign, not the ones compared or assigned by F alone",
      got == ["codep", "last_repz_prefix", "obuf", "obufp", "rex"], got)
try:
    probed, _a, _b = capture.instrument(MOD, "print_insn", [("int", "pc")], [], rules=[], state_globals=got or ())
    check("the probe carves each as a global root", all('vpc_arg_global("%s", (unsigned long)(void*)&(%s));' % (g, g)
                                                          in probed for g in got or ["-"]), probed[-600:])
    cc0 = shutil.which("clang-14") or shutil.which("clang")
    if cc0:
        d0 = tempfile.mkdtemp(prefix="vp_module_globals_"); p0 = os.path.join(d0, "m.c"); open(p0, "w").write(probed)
        r0 = subprocess.run([cc0, "-fsyntax-only", "-fsanitize=address", "-w", p0], capture_output=True, text=True)
        check("the recorder, with the moved-word and global-result lines, is well-formed C", r0.returncode == 0, r0.stderr[:600])
except Exception as e:  # noqa: BLE001
    check("instrument takes the module state", False, repr(e))

print("[the replay and the harness on a carve holding module statics]")
R = lambda rid, role, name, size, base, hexb: {"id": rid, "role": role, "global_name": name, "size": size,   # noqa: E731
                                                "base_addr": str(base), "bytes_inline": hexb, "pointers": [],
                                                "unresolved_pointers": [], "functions": []}
CARVE = {"format": "carve/v1", "target": "t", "function": "print_insn", "target_region": 1, "pointer_bytes": 8,
         "crash": {"line": 9786, "object_size": 56, "object_kind": "global", "object_name": "all_prefixes"},
         "args": [{"index": 0, "name": "pc", "kind": "int", "value": 4096},
                  {"index": 1, "name": "info", "kind": "ptr", "to_region": 0, "to_off": 0}],
         "criteria": [{"root": {"global": "all_prefixes"}, "hops": [], "object": {"size": 56, "enclosing": True, "array": None},
                       "role": "target", "why": "index"},
                      {"root": {"global": "codep"}, "hops": [{"off": 0, "size": 8}], "object": {"size": 8, "enclosing": False,
                                                                                               "array": None},
                       "role": "path", "why": "loads_through"},
                      {"root": {"param": 1}, "hops": [], "object": {"size": 248, "enclosing": True, "array": None},
                       "role": "arg", "why": "sink.origin"}],
         "calls": {"ids": {"ckprefix": 2, "get_valid_dis386": 6}, "records": rec, "params": {}, "sites": {}},
         "regions": [R(0, "arg", "info", 248, 139770353215840, "00" * 248),
                     R(1, "target", "all_prefixes", 56, 85435232, "00" * 56),
                     R(2, "path", "codep", 8, 85435328, "00" * 8),
                     R(3, "global", "last_repz_prefix", 4, 85435392, "00" * 4),
                     R(4, "path", "stray", 8, 85435456, "00" * 8)]}
carve = materialize.Carve(CARVE, "/nonexistent")
bound = materialize.bound_globals(carve) if hasattr(materialize, "bound_globals") else {}
check("the regions rooted at a global, and the capture's state regions, are bound; the argument's, the target and a"
      " region of no such root are not", sorted(bound) == [2, 3] and bound[2][0] == "codep" and bound[3][0] == "last_repz_prefix", bound)
defs, regs, names = materialize.replay_runtime(carve)
text = "\n".join(defs)
ic, ig = names.index("ckprefix"), names.index("get_valid_dis386")
check("the harness carries the bound regions' keys and sizes",
      "static const unsigned vp_rr_gkey[5] = {0U, 0U, 0x%xU, 0x%xU, 0U};" % (K.get("codep", 0), K.get("last_repz_prefix", 0)) in text
      and "static const unsigned long vp_rr_gsz[5] = {0UL, 0UL, 8UL, 4UL, 0UL};" in text, text[:1500])
check("a write into a bound region goes to the module's own storage, the target's to the engine's object",
      "memcpy(vp_rr_at(3) + 0, w, 4);" in text and "memcpy(vp_rr_reg[1] + 0, w, 1);" in text, text)
check("the moved pointer is moved by as much in the module's own storage",
      "memcpy(&vp_pw, vp_rr_at(2) + 0, 8); vp_pw += (unsigned long)(2L); memcpy(vp_rr_at(2) + 0, &vp_pw, 8);" in text, text)
check("the result into a program global is the module's own entry at the recorded offset",
      "return vp_rr_mod(0x%xU, 1248, 0x2b8aae0ULL);" % K.get("dis386_twobyte", 0) in text, text)
PLAN = {"layout": "OWN", "n": 2, "decide_region": 0, "decide_off": 0, "reason": "module globals test"}
SIG = {"ret": "int", "params": [["int", "pc"], ["struct disassemble_info *", "info"]], "tags": ["struct disassemble_info;"]}
try:
    h = materialize.emit_harness(carve, PLAN, "", SIG)
    check("the harness names the bound globals", "/* vp_bound_globals: codep, last_repz_prefix */" in h, h[:800])
    check("the setup writes each bound region's pre-state into the module's storage, after the input is placed",
          "if (vp_bind_global) vp_bind_global(0x%xU, vp_r2, 8);   /* codep */" % K.get("codep", 0) in h
          and "vp_bind_global(0x%xU, vp_r3, 4);   /* last_repz_prefix */" % K.get("last_repz_prefix", 0) in h
          and h.find("vp_bind_global(0x") > h.find("memcpy((char *)vp_r0 + 0, vp_in, vp_input_size());"), h[-1800:])
except Exception as e:  # noqa: BLE001
    check("emit_harness with bound globals", False, repr(e))

print("[the agent may not drop the binding]")
import harness_check                                                                   # noqa: E402
D0 = ("int f(int);\nvoid vp_harness_setup(void)\n{\n    if (vp_bind_global) vp_bind_global(0x7ca490f7U, vp_r2, 8);   /* codep */\n"
      "    if (vp_bind_global) vp_bind_global(0xec1a18U, vp_r3, 4);   /* last_repz_prefix */\n}\nint vp_harness_call(void)\n{\n    return f(1);\n}\n")
A0 = D0.replace("    if (vp_bind_global) vp_bind_global(0xec1a18U, vp_r3, 4);   /* last_repz_prefix */\n", "")
msgs = [o for o in harness_check.locked_check(D0, A0, "f") if "vp_bind_global" in o]
check("C3 names a binding line the agent dropped", len(msgs) == 1 and "vp_bind_global(0xec1a18U, vp_r3, 4);" in msgs[0], msgs)
check("the draft's own lines pass", not [o for o in harness_check.locked_check(D0, D0, "f") if "vp_bind_global" in o])

cc = shutil.which("clang-14") or shutil.which("clang")
check("clang is at hand", bool(cc))
if cc and bound:
    print("[the replay, run natively against two variants' storage]")
    MAIN = r"""
#include <stdio.h>
static unsigned char vul_codep[8], pat_codep[8]; static int vul_lrp = 7, pat_lrp = 7;
static unsigned char vul_tab[4096], pat_tab[4096];
static int running;
void *vp_module_storage_cur(unsigned key, unsigned long n, int ro_ok) {
    if (key == 0x%xU && n <= 8) return running ? (void *)pat_codep : (void *)vul_codep;
    if (key == 0x%xU && n <= 4) return running ? (void *)&pat_lrp : (void *)&vul_lrp;
    if (key == 0x%xU && ro_ok && n <= 4096) return running ? (void *)pat_tab : (void *)vul_tab;
    return 0;
}
int main(void) {
    unsigned char *r[5]; unsigned long w = 0x1000, pw;
    for (int i = 0; i < 5; i++) { r[i] = calloc(1, 256); vp_rr_reg[i] = r[i]; }
    memcpy(vul_codep, &w, 8); w = 0x2000; memcpy(pat_codep, &w, 8);
    running = 0; memset(vp_rr_seq, 0, sizeof vp_rr_seq);
    unsigned long long a = vp_rr_ret(%d), g0 = vp_rr_ret(%d);
    memcpy(&pw, vul_codep, 8);
    printf("%%llu %%lx %%d %%d %%d %%d ", a, pw, vul_lrp, pat_lrp, r[1][0], r[2][0]);
    running = 1; memset(vp_rr_seq, 0, sizeof vp_rr_seq);
    a = vp_rr_ret(%d); unsigned long long g1 = vp_rr_ret(%d);
    memcpy(&pw, pat_codep, 8);
    printf("%%lx %%d %%d %%d\n", pw, pat_lrp, g0 == (unsigned long long)(unsigned long)(vul_tab + 1248),
           g1 == (unsigned long long)(unsigned long)(pat_tab + 1248));
    return 0;
}
""" % (K["codep"], K["last_repz_prefix"], K["dis386_twobyte"], ic, ig, ic, ig)
    d = tempfile.mkdtemp(prefix="vp_module_globals_")
    c = os.path.join(d, "r.c")
    open(c, "w").write("\n".join(["#include <stdlib.h>", "#include <string.h>"] + defs) + MAIN)
    r = subprocess.run([cc, "-g", "-w", c, "-o", c[:-2]], capture_output=True, text=True)
    check("the replay runtime builds with a stand-in for the module's storage", r.returncode == 0, r.stderr[:600])
    if r.returncode == 0:
        p = subprocess.run([c[:-2]], capture_output=True, text=True)
        # ckprefix returned 1; the vulnerable variant's codep moved 0x1000 -> 0x1002 and its last_repz_prefix is -1,
        # the patched variant's untouched; the target's byte 0x66 landed in the engine's object (region 1); the
        # harness's copy of codep (region 2) stayed zero; then the patched variant's own moved and set alike
        check("the writes land in the running variant's own storage, the move by its delta",
              p.stdout.split() == ["1", "1002", "-1", "7", "102", "0", "2002", "-1", "1", "1"], p.stdout + p.stderr[:300])

    print("[the runtime: a registered global found by its key, the pre-state bound into both variants]")
    RT = os.path.join(os.path.dirname(HERE), "runtime")
    RMAIN = r"""
#include <stdio.h>
#include <string.h>
#include "vp_undolog.h"
static unsigned char g0[8], g1[8], tab[16];
void vp_module_globals_vul(void) { vp_module_global(g0, 8, 11, 0); vp_module_symbol(tab, 16, 12, 0); }
void vp_module_globals_patched(void) { vp_module_global(g1, 8, 11, 1); }
int main(void) {
    static const unsigned char pre[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    vp_module_globals_vul(); vp_module_globals_patched();
    int n = vp_bind_global(11, pre, 8);
    printf("%d %d %d %d %d %d %d\n", n, memcmp(g0, pre, 8) == 0, memcmp(g1, pre, 8) == 0,
           vp_module_storage_cur(11, 8, 0) == (void *)g0, vp_module_storage(11, 1, 8, 0) == (void *)g1,
           vp_module_storage(12, 0, 16, 1) == (void *)tab, vp_module_storage(12, 0, 16, 0) == 0);
    printf("%d %d\n", vp_module_storage(11, 0, 9, 0) == 0, vp_bind_global(99, pre, 8));
    return 0;
}
"""
    c2 = os.path.join(d, "u.c")
    open(c2, "w").write(RMAIN)
    r = subprocess.run([cc, "-g", "-w", f"-I{RT}", os.path.join(RT, "vp_undolog.c"), c2, "-o", c2[:-2]],
                       capture_output=True, text=True)
    check("vp_undolog.c builds natively with the new entries", r.returncode == 0, r.stderr[:600])
    if r.returncode == 0:
        p = subprocess.run([c2[:-2]], capture_output=True, text=True)
        check("both variants hold the bound pre-state; the key finds each variant's own, a constant only where allowed,"
              " nothing too small or unregistered", p.stdout.split() == ["2", "1", "1", "1", "1", "1", "1", "1", "0"],
              p.stdout + p.stderr[:300])

print("ALL TESTS PASSED" if not fails else f"FAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
