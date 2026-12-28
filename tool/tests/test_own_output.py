#!/usr/bin/env python3
"""test_own_output.py -- F's own output local is recorded whole at the first call that receives it.

F declares `EXTR internal_esym;`, never writes it, and hands `&internal_esym` to
(*swap_ext_in), which fills it. Where the callee writes zeros over a stack slot that already holds zeros,
a recorder that diffs memory around the call sees no change, and the replay would leave the object to
the harness's stack, whose bytes differ between builds. So
an argument `&NAME`, NAME a local F's own code never writes and gives to recorded calls only, is recorded whole at
its first call (VPR W for the changed bytes, VPR WK for the rest), and a harness function under vprr_<name> that
nothing calls is named to the agent as dead code. Ends with ALL TESTS PASSED."""
import os, re, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import capture                                                        # noqa: E402
import harness_check as HC                                            # noqa: E402

fails = []
def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name + ("" if ok else f"   {str(detail)[:700]}"))
    if not ok:
        fails.append(name)

has = hasattr(capture, "own_outputs")
d = tempfile.mkdtemp(prefix="vp_own_output_", dir=os.environ.get("TMPDIR"))

# ---------------------------------------------------------------- which locals are F's own outputs
print("[A: the locals of F that are outputs of its recorded calls and nothing else]")
def found_of(body, names):
    out = []
    for m in re.finditer(r"\b(%s)\s*\(" % "|".join(map(re.escape, names)), body):
        out.append((m.start(), m.end() - 1, None, m.group(1), m.group(1), False))
    return out
def own(body, names=("cb", "cb2")):
    return sorted(capture.own_outputs(body, found_of(body, names))) if has else None
check("capture.own_outputs exists", has)
B0 = "{\n  EXTR e;\n  int n = 0;\n  cb (abfd, (void *) raw, &e);\n  if (e.asym.iss >= max) return 0;\n  cb2 (abfd, &e.asym, &n);\n  return e.ifd;\n}\n"
check("`EXTR e;` given to recorded calls only, never written by F: an own output", own(B0) == ["e"], own(B0))
check("a cast before the address is read through", own(B0.replace("&e);", "(EXTR *) &e);")) == ["e"])
check("a local with an initializer is F's to define", own(B0.replace("EXTR e;", "EXTR e = { 0 };")) == [])
check("a member F assigns", own(B0.replace("return e.ifd;", "e.ifd = 3; return e.ifd;")) == [])
check("an element F assigns", own(B0.replace("return e.ifd;", "e.tab[2].x |= 1; return e.ifd;")) == [])
check("an increment through it", own(B0.replace("return e.ifd;", "e.n++; return e.ifd;")) == [])
check("its address given to a call that is not recorded (memset)", own(B0.replace("cb (abfd", "memset (&e, 0, sizeof e); cb (abfd")) == [])
check("its address kept in a pointer", own(B0.replace("int n = 0;", "int n = 0; EXTR *p = &e;")) == [])
check("a static local is not on F's stack", own(B0.replace("EXTR e;", "static EXTR e;")) == [])
check("an array is not taken (its pointee size is one element)", own("{ char b[8]; cb (a, &b); return b[0]; }") == [])
check("a comparison is no assignment", own(B0.replace("return e.ifd;", "if (e.ifd == 2 || e.ifd <= 1 || e.ifd != 0) return 1; return e.ifd;")) == ["e"])
check("a parameter of F (not declared in the body) is not taken", own("{ cb (a, &e); return 0; }") == [])

# ---------------------------------------------------------------- the wrapped call
print("[B: the wrapped call records such an argument through vpc_rr_post_own]")
src = ("typedef struct { int iss; int ifd; long v[6]; } EXTR;\nvoid cb(void *, void *, EXTR *);\nint g(int *);\n"
       "int F(void *abfd, void *raw, int max) {\n  EXTR e;\n  int n;\n  cb (abfd, raw, &e);\n  n = max;\n  g (&n);\n"
       "  if (e.iss >= max) return 0;\n  return e.ifd + n;\n}\n")
sites = {"cb": {"void": True, "ptr_bytes": [0, 0, 64]}, "g": {"void": False, "ptr_bytes": [4]}}
w, ids = capture.wrap_calls(src, src.index("int F"), len(src), sites)
check("the output local's post is vpc_rr_post_own", "vpc_rr_post_own(%d, 2, (const void *)vpa2, 64);" % ids["cb"] in w, w)
check("a local F assigns keeps vpc_rr_post", "vpc_rr_post(%d, 0, (const void *)vpa0, 4);" % ids["g"] in w
      and w.count("vpc_rr_post_own(") == 1, w)
check("wrap_calls names what it took", getattr(capture.wrap_calls, "own", None) == ["e"], getattr(capture.wrap_calls, "own", None))
if shutil.which("clang-14"):
    p = os.path.join(d, "w.c")
    open(p, "w").write(capture.RR_DECL.replace("static ", "") + "\n" + w)
    r = subprocess.run(["clang-14", "-fsyntax-only", "-Werror", "-Wall", "-Wno-unused-value", p], capture_output=True, text=True)
    check("the wrapped source builds", r.returncode == 0, r.stderr[:500])

# ---------------------------------------------------------------- the recorder
print("[C: the recorder keeps the whole object at its first call, and only the changes afterwards]")
if shutil.which("clang-14") and has:
    probe = (r"""
struct vpc_hop { long off; unsigned long size; long each; long lo; };
static int vpc_follow;
""" + capture.carver_c() + r"""
int __asan_address_is_poisoned(void const volatile *p) { (void)p; return 0; }
int __sanitizer_get_ownership(const void *p) { (void)p; return 0; }
unsigned long __sanitizer_get_allocated_size(const void *p) { (void)p; return 0; }
static unsigned long stk_lo, stk_n;          /* the one object the stand-in sanitizer calls a stack variable */
const char *__asan_locate_address(void *a, char *name, unsigned long nsz, void **ra, unsigned long *rs) {
    (void)name; (void)nsz;
    if ((unsigned long)a >= stk_lo && (unsigned long)a < stk_lo + stk_n) { *ra = (void *)stk_lo; *rs = stk_n; return "stack"; }
    *ra = 0; *rs = 0; return "heap";
}
static unsigned char e1[40], e2[40], e3[40], e4[48];
int main(void) {
    vpc_base[0] = (unsigned long)e4; vpc_size[0] = 8; vpc_nreg = 1;
    vpc_rr_on = 1;
    /* seq 0: the callee writes zeros over the zero slot and 5 into one int: only the 5 changes */
    stk_lo = (unsigned long)e1; stk_n = 40;
    vpc_rr_pre(2, e1, 40); vpc_rr_snap(); e1[12] = 5; vpc_rr(0, 7, 0, 0); vpc_rr_post_own(0, 2, e1, 40);
    /* seq 1: the same object again: its changes only */
    vpc_rr_pre(2, e1, 40); vpc_rr_snap(); e1[13] = 9; vpc_rr(0, 8, 0, 0); vpc_rr_post_own(0, 2, e1, 40);
    /* seq 2: another fresh object, through the plain recorder: the changes only, as before */
    stk_lo = (unsigned long)e2; stk_n = 40;
    vpc_rr_pre(2, e2, 40); vpc_rr_snap(); e2[12] = 5; vpc_rr(0, 9, 0, 0); vpc_rr_post(0, 2, e2, 40);
    /* seq 3: an object the sanitizer does not call a stack variable: the changes only */
    stk_lo = 0; stk_n = 0;
    vpc_rr_pre(2, e3, 40); vpc_rr_snap(); e3[12] = 5; vpc_rr(0, 10, 0, 0); vpc_rr_post_own(0, 2, e3, 40);
    /* seq 4: a pointer into the middle of a stack variable is not the variable: the changes only */
    stk_lo = (unsigned long)e4; stk_n = 48;
    vpc_rr_pre(2, e4 + 8, 40); vpc_rr_snap(); e4[20] = 5; vpc_rr(0, 11, 0, 0); vpc_rr_post_own(0, 2, e4 + 8, 40);
    return 0;
}
""")
    open(f"{d}/p.c", "w").write(probe.replace("%%", "%"))
    b = subprocess.run(["clang-14", "-O0", "-Wno-everything", f"{d}/p.c", "-o", f"{d}/p"], capture_output=True, text=True)
    check("the probe builds", b.returncode == 0, b.stderr[-800:])
    pr = subprocess.run([f"{d}/p"], capture_output=True, text=True) if b.returncode == 0 else None
    text = "\n".join(ln for ln in (pr.stderr if pr else "").split("\n") if ln.startswith("VPR"))
    recs = {r["seq"]: r for r in (capture.parse_calls(text, {"cb": 0}).get("cb") or [])}
    def cover(seq):
        got = {}
        for wr in (recs.get(seq) or {}).get("writes") or []:
            for i in range(len(wr["hex"]) // 2):
                got[wr["off"] + i] = (int(wr["hex"][2 * i:2 * i + 2], 16), bool(wr.get("kept")))
        return got
    c0 = cover(0)
    check("the first call's record covers the whole 40-byte object", sorted(c0) == list(range(40)), (sorted(c0), text[:600]))
    check("the changed byte is a plain write, the rest are kept bytes with the PoC run's values (zero)",
          c0.get(12) == (5, False) and all(v == (0, True) for o, v in c0.items() if o != 12), c0)
    c1 = cover(1)
    # (the run 9 extends to the zero byte after it, the terminator rule; no kept byte)
    check("the second call to the same object records its change only", sorted(c1) == [13, 14] and c1[13] == (9, False)
          and not any(k for _v, k in c1.values()), c1)
    check("the plain recorder keeps to the changes", sorted(cover(2)) == [12, 13] and not any(k for _v, k in cover(2).values()), cover(2))
    check("an object that is no stack variable keeps to the changes", sorted(cover(3)) == [12, 13] and not any(k for _v, k in cover(3).values()), cover(3))
    check("a pointer into the middle of a variable keeps to the changes", sorted(cover(4)) == [12, 13] and not any(k for _v, k in cover(4).values()), cover(4))
    check("the lines are VPR WK", text.count("VPR WK ") >= 1 and "VPR WK 0 0 2 0 " in text, text[:400])
else:
    check("clang-14 and own_outputs are at hand for the recorder", False)

# ---------------------------------------------------------------- the parser alone
print("[D: VPR WK lines join the record's writes, marked kept]")
t = "VPR RET 0 0 7 -\nVPR W 0 0 2 12 05\nVPR WK 0 0 2 0 000000000000000000000000\nVPR WK 0 0 2 13 0000\n"
r = (capture.parse_calls(t, {"cb": 0}).get("cb") or [{}])[0]
check("three writes, two kept", [(w["off"], bool(w.get("kept"))) for w in r.get("writes") or []] == [(12, False), (0, True), (13, True)],
      r.get("writes"))

# ---------------------------------------------------------------- the advice
print("[E: a vprr_<name> function nothing calls is named to the agent]")
hasadv = hasattr(HC, "dead_leaf_advice")
check("harness_check.dead_leaf_advice exists", hasadv)
if hasadv:
    H = ('const char vp_rr_names[] = "vpic:896:7,ecoff_set_symbol_info";\n'
         "static void vprr_vpic_896_7_ecoff_swap_ext_in(void *a, void *b, void *out) { memset(out, 0, 64); }\n"
         "int vprr_ecoff_set_symbol_info(void *a, void *b) { return 1; }\n"
         "long vprr__ecoff_set_symbol_info(void *a, void *b) { return (long)vp_rr_ret(1); }\n"
         "/* vprr_commented_out(void) { } */\n"
         "static int vprr_used(int x) { return x; }\nint helper(void) { return vprr_used(3); }\n")
    adv = HC.dead_leaf_advice(H, "")
    check("one advice line", len(adv) == 1 and adv[0].startswith("ADVICE: "), adv)
    a = adv[0] if adv else ""
    check("it names the two dead functions", "vprr_vpic_896_7_ecoff_swap_ext_in" in a and "vprr_ecoff_set_symbol_info" in a, a)
    check("the real leaf (two underscores) and a called helper are not named", "vprr__ecoff_set_symbol_info" not in a.split(" are defined")[0]
          and "vprr_used" not in a, a)
    check("it says where the calls go", "vprr__<callee>" in a and "vp_rr_out" in a, a)
    check("a harness without such a function gets none", HC.dead_leaf_advice("int f(void) { return 0; }\n", None) == [])
    check("a function called from the closure is not dead",
          HC.dead_leaf_advice("int vprr_x(int a) { return a; }\n", "static int y(void) { return vprr_x(1); }\n") == [])

print("\n%s (%d failures)" % ("FAILURES: " + ", ".join(fails) if fails else "ALL TESTS PASSED", len(fails)))
sys.exit(1 if fails else 0)
