#!/usr/bin/env python3
"""Pointers inside recorded results are followed, relinked and, past the recording, cut.

  A callee hands F a circular list head (flb_utils_split's mk_list); its node is the
  _head member 24 bytes into a 40-byte entry {char *value; int len; long last_pos; mk_list _head},
  and value is a string 16 bytes into its chunk (an sds header first). F reaches the entry with
  container_of and reads len and *value. The recorder must keep the whole entry chunk (not only
  the 16 bytes from the pointer on), the string's chunk, the links back to the head (a cycle, not
  a raw PoC-run address), and mark an address word it does not record (here a stack address) so
  the replay points it at a cut address, never at zero or the PoC run's address.

  (a) the recorder, natively with mocked sanitizer queries: NB inner, NL links, NC cut;
  (b) parse_calls + replay_runtime, natively: the replayed list walks, closes on the head copy,
      the cut word is rr_cut(0), the harness publishes the cut range;
  (c) the engine: a KLEE pointer error at a published cut, or 8 bytes past a window copy
      (vp_rr_part), is "unrecorded" (never a version's, never "shared"); an unpublished address in
      the range is not; under KLEE (when the image's klee is there) the real .err texts agree.
clang-14 for the native parts. Ends with ALL TESTS PASSED.
"""
import glob, os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import capture, materialize, engine                                    # noqa: E402

fails = []
# fallbacks, so the test reports (not crashes) on a tree without these names
rr_cut = getattr(materialize, "rr_cut", lambda k: 0x100000000 + (k << 16))
for _n in ("cut_table", "unrecorded"):
    if not hasattr(engine, _n):
        setattr(engine, _n, lambda *a, _n=_n, **k: ([], set(), []) if _n == "cut_table" else False)


def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name)
    if not ok:
        fails.append(f"{name}: {str(detail)[:1500]}")


if not shutil.which("clang-14"):
    print("SKIPPED: no clang-14"); sys.exit(0)
d = tempfile.mkdtemp(prefix="vp_rptr_", dir=os.environ.get("TMPDIR"))


def run(*a, **k):
    return subprocess.run(list(a), capture_output=True, text=True, **k)


# (a) the recorder
probe = (r"""
struct vpc_hop { long off; unsigned long size; long each; long lo; };
static int vpc_follow;
""" + capture.carver_c() + r"""
static unsigned char head[16] __attribute__((aligned(16)));
static unsigned char pad1[64];
static unsigned char entry[40] __attribute__((aligned(16)));
static unsigned char pad2[64];
static unsigned char str[32] __attribute__((aligned(16)));
static long local_word;                 /* stands for a stack address */
int __asan_address_is_poisoned(void const volatile *p) { (void)p; return 0; }
int __sanitizer_get_ownership(const void *p) { return p == head; }
unsigned long __sanitizer_get_allocated_size(const void *p) { return p == head ? 16 : 0; }
const char *__asan_locate_address(void *a, char *name, unsigned long n, void **ra, unsigned long *rs) {
    unsigned char *x = (unsigned char *)a; (void)name; (void)n;
    if (x >= entry && x < entry + 40) { *ra = entry; *rs = 40; return "heap"; }
    if (x >= str && x < str + 32) { *ra = str; *rs = 32; return "heap"; }
    if (x == (unsigned char *)&local_word) { *ra = &local_word; *rs = 8; return "stack"; }
    return 0;
}
int main(void) {
    void *r = head;
    *(void **)head = entry + 24; *(void **)(head + 8) = entry + 24;          /* next, prev */
    *(void **)entry = str + 16; *(int *)(entry + 8) = 3;                     /* value, len */
    *(void **)(entry + 16) = &local_word;                                    /* an address word */
    *(void **)(entry + 24) = head; *(void **)(entry + 32) = head;            /* _head: next, prev */
    *(unsigned long *)str = 3; *(unsigned long *)(str + 8) = 3;
    __builtin_memcpy(str + 16, "abc", 4);
    vpc_rr_on = 1;
    vpc_rr(0, 1, &r, sizeof r);
    return 0;
}
""")
open(f"{d}/p.c", "w").write(probe.replace("%%", "%"))
b = run("clang-14", "-O0", "-Wno-everything", f"{d}/p.c", "-o", f"{d}/p")
pr = run(f"{d}/p") if b.returncode == 0 else None
lines = [ln for ln in (pr.stderr if pr else "").split("\n") if ln.startswith("VPR")]
recs = capture.parse_calls("\n".join(lines), {"split": 0})
blk = ((recs.get("split") or [{}])[0].get("block") or {})
nb = blk.get("nested") or []
check("the recorder keeps the whole entry chunk around its _head (inner 24) and the string's chunk "
      "with its header (inner 16)",
      [(x["idx"], x["parent"], x["off"], x["size"], x.get("inner")) for x in nb]
      == [(1, 0, 0, 40, 24), (2, 1, 0, 32, 16)]
      and bytes.fromhex(nb[0]["hex"])[8:12] == b"\x03\x00\x00\x00"
      and bytes.fromhex(nb[1]["hex"])[16:19] == b"abc", (b.stderr[-500:], lines))
check("the head's prev and the node's next/prev are links to the copies, not raw addresses",
      sorted((x["parent"], x["off"], x["to"], x["to_off"]) for x in blk.get("links") or [])
      == [(0, 8, 1, 24), (1, 24, 0, 0), (1, 32, 0, 0)], lines)
check("the stack address word is cut (VPR NC ... stack)",
      [(x["parent"], x["off"], x["why"]) for x in blk.get("cuts") or []] == [(1, 16, "stack")], lines)

# (b) the replay
cv = materialize.Carve({"format": "carve/v1", "target": "t", "function": "f", "target_region": 0,
                        "pointer_bytes": 8, "crash": {}, "args": [],
                        "regions": [{"id": 0, "size": 8, "base_addr": "4096", "role": "target",
                                     "bytes_inline": "00" * 8}],
                        "calls": {"records": recs}}, "/nonexistent")
defs, regs, names = materialize.replay_runtime(cv)
txt = "\n".join(defs)
check("the window copies come from vp_rr_part (exactly their recorded bytes)",
      "vp_rr_part(vp_rr_b0_0_n1, sizeof vp_rr_b0_0_n1)" in txt
      and "vp_rr_part(vp_rr_b0_0_n2, sizeof vp_rr_b0_0_n2)" in txt, txt[-1500:])
check("the harness publishes its cut range under KLEE",
      any('klee_print_expr("vp_cut", 0x100000000UL)' in x for x in regs)
      and any("VP_UNDER_KLEE" in x for x in regs), regs)
# every table the replay writes during F's run is registered pre-state (else HARNESS_UNSOUND:
# "store outside the registered pre-state"): vp_rr_seq and each tree's copy table
import re as _re
tabs = _re.findall(r"^static unsigned char \*(\w+_t)\[\d+\];$", txt, _re.M)
check("each tree's copy table is tracked (vp_track) beside vp_rr_seq, so no store is outside "
      "the registered pre-state",
      tabs and all(any("vp_track(%s, sizeof %s);" % (t, t) in x for x in regs) for t in tabs), (tabs, regs))
walk = r"""
struct mk_list { struct mk_list *next, *prev; };
struct entry { char *value; int len; long last_pos; struct mk_list _head; };
int main(int argc, char **argv) {
""" + "\n".join(regs).replace("vp_obj", "malloc(8)") + r"""
    struct mk_list *h = (struct mk_list *)(unsigned long)vp_rr_ret(0);
    struct mk_list *n = h->next;
    struct entry *e = (struct entry *)((char *)n - 24);
    int ok = h->prev == n && n->next == h && n->prev == h && e->len == 3
             && !memcmp(e->value, "abc", 4) && ((unsigned long *)e->value)[-2] == 3
             && (unsigned long)e->last_pos == %dUL;
    printf("%%d\n", ok);
    if (argc > 1) return ((char *)e)[48];          /* 8 bytes past the window copy */
    if (argc > 2) return *(char *)e->last_pos;
    return 0;
}
""" % rr_cut(0)
main = ("#include <stdio.h>\n#include <string.h>\n#include <stdlib.h>\n"
        "void vp_track(void *p, unsigned long n) { (void)p; (void)n; }\n" + txt + walk)
open(f"{d}/m.c", "w").write(main)
b = run("clang-14", "-O0", "-w", f"{d}/m.c", "-o", f"{d}/m")
rr = run(f"{d}/m") if b.returncode == 0 else None
check("natively the replayed list walks: entry len and value through container_of, the cycle "
      "closes on the head copy, the stack word is the cut address",
      rr is not None and rr.returncode == 0 and rr.stdout.split() == ["1"],
      (b.stderr[-800:], rr and (rr.returncode, rr.stdout, rr.stderr[-300:])))

# (c) the engine's attribution
cut = rr_cut(0)
table = engine.cut_table("vp_cut: %d\nvp_cut_end: %d\n" % (cut, cut + 65536))
err_cut = ("Error: memory error: out of bound pointer\nFile: f.c\nLine: 9\nStack: \n"
           "\t#000000010 in f_vul() at f.c:9\nInfo: \n\taddress: %d\n" % (cut + 3))
check("a read at a published cut address is unrecorded, and attribute_error says so",
      engine.unrecorded(err_cut, table, "f")
      and engine.attribute_error(err_cut, [], "f", "t", "ptr", None, False, table)[1] == "unrecorded",
      table)
check("an address in the range that the harness did not publish is not",
      not engine.unrecorded(err_cut.replace(str(cut + 3), str(cut + 5 * 65536)), table, "f"))
base = 21193913159680
err_win = ("Error: memory error: out of bound pointer\nFile: f.c\nLine: 9\nStack: \n"
           "\t#000000010 in f_patched() at f.c:9\nInfo: \n\taddress: %d\n" % (base + 48))
wt = engine.cut_table("vp_win: %d\nvp_win_end: %d\n" % (base, base + 40))
check("a read 8 bytes past a published window copy is unrecorded, never the candidate's",
      engine.unrecorded(err_win, wt, "f")
      and engine.attribute_error(err_win, [], "f", "t", "ptr", None, True, wt)[1] == "unrecorded", wt)
check("the same read with no window published there is not",
      not engine.unrecorded(err_win, ([], set(), []), "f"))
check("nor one based on the target object (M decides that one)",
      not engine.unrecorded(err_win, wt, "f", (base + 40, base + 100)))

# under KLEE, where the image has it: the real error texts
klee = getattr(L, "klee", lambda: None)()
if klee and os.path.exists(klee):
    for arg, what in ((["w"], "8 bytes past the window copy"), (["w", "c"], "through the cut word")):
        kd = f"{d}/k{len(arg)}"
        kmain = main.replace("int main(int argc, char **argv) {",
                             "int main(void) { int argc = %d;" % (len(arg) + 1)).replace(
            'printf("%d\\n", ok);', "(void)ok;").replace("#include <stdio.h>\n", "")
        kmain = kmain.replace("if (argc > 1) return", "if (argc == 2) return")
        open(f"{kd}.c", "w").write(kmain)
        b = run("clang-14", "-O0", "-g", "-w", "-c", "-emit-llvm", "-DVP_UNDER_KLEE", f"{kd}.c", "-o", f"{kd}.bc")
        kr = run(klee, f"--output-dir={kd}", "--emit-all-errors", f"{kd}.bc") if b.returncode == 0 else None
        errs = glob.glob(f"{kd}/*.ptr.err")
        etext = open(errs[0]).read() if errs else ""
        check(f"KLEE: a read {what} ends unrecorded",
              bool(errs) and engine.unrecorded(etext, engine.cut_table(kr.stderr), "f"),
              (b.stderr[-400:], kr and kr.stderr[-800:], etext[-600:]))
else:
    print("  skip: no klee (run in the image for the KLEE part)")

shutil.rmtree(d, ignore_errors=True)
print("\nALL TESTS PASSED" if not fails else "\nFAILURES:\n" + "\n".join(fails))
sys.exit(1 if fails else 0)
