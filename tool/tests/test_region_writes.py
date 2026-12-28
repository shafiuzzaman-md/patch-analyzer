#!/usr/bin/env python3
"""Writes a recorded call makes into the carved regions that no other line restores.

  F calls an external callee that writes a global g F reads afterwards, a field two pointers deep
  in F's argument (a->b->x), its argument's own pointee (a VPR W line already) and a global h F
  never reads (not carved). The recorder snapshots the carved regions around the call and writes
  each changed byte outside the call's argument spans as "VPR RW id seq base off hex": g and
  a->b->x, not the argument's pointee, not h. The replay applies them when the call returns, in
  recorded order; the count (unreplayed_writes) names the callee; a byte on the harness's input is
  left to the input and counted as rw_on_input.
clang-14 for the native parts. Ends with ALL TESTS PASSED.
"""
import json, os, re, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import capture, materialize                                            # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name)
    if not ok:
        fails.append(f"{name}: {str(detail)[:1500]}")


if not shutil.which("clang-14"):
    print("SKIPPED: no clang-14"); sys.exit(0)
d = tempfile.mkdtemp(prefix="vp_rw_", dir=os.environ.get("TMPDIR"))

# (a) the recorder: regions g (4 bytes), B (the struct a->b points to, 16 bytes) and A (a's own
# pointee, 8 bytes: the argument span) are carved; h is not
probe = (r"""
struct vpc_hop { long off; unsigned long size; long each; long lo; };
static int vpc_follow;
""" + capture.carver_c() + r"""
int __asan_address_is_poisoned(void const volatile *p) { (void)p; return 0; }
int __sanitizer_get_ownership(const void *p) { (void)p; return 0; }
unsigned long __sanitizer_get_allocated_size(const void *p) { (void)p; return 0; }
struct B { long x; long y; };
struct A { struct B *b; };
int g = 1, h = 1;
static struct B bb = {5, 6};
static struct A aa = {&bb};
void callee(struct A *a) { g = 42; a->b->x = 77; h = 9; a->b = a->b; ((unsigned char *)a)[0] ^= 0; }
int main(void) {
    vpc_base[0] = (unsigned long)&g;  vpc_size[0] = 4;
    vpc_base[1] = (unsigned long)&bb; vpc_size[1] = 16;
    vpc_base[2] = (unsigned long)&aa; vpc_size[2] = 8;
    vpc_nreg = 3;
    vpc_rr_on = 1;
    /* as wrap_calls emits it: the argument span, the snapshot, the call, the result, the diff */
    struct A *vpa0 = &aa; vpc_rr_pre(0, (const void *)vpa0, 8);
    vpc_rr_snap(); callee(vpa0); vpc_rr(0, 7, 0, 0); vpc_rr_post(0, 0, (const void *)vpa0, 8);
    aa.b = &bb;
    vpc_rr_diff(0, 1u);
    return 0;
}
""")
open(f"{d}/p.c", "w").write(probe.replace("%%", "%"))
b = subprocess.run(["clang-14", "-O0", "-Wno-everything", f"{d}/p.c", "-o", f"{d}/p"], capture_output=True, text=True)
pr = subprocess.run([f"{d}/p"], capture_output=True, text=True) if b.returncode == 0 else None
lines = [ln for ln in (pr.stderr if pr else "").split("\n") if ln.startswith("VPR")]
recs = capture.parse_calls("\n".join(lines), {"callee": 0})
rw = ((recs.get("callee") or [{}])[0]).get("rwrites") or []
offs = [(w["off"], bytes.fromhex(w["hex"])) for w in rw]
check("the recorder writes g's and a->b->x's new bytes as VPR RW", len(rw) == 2
      and offs[0] == (0, (42).to_bytes(4, "little")[:1]) and offs[1] == (0, bytes([77])), (b.stderr[-400:], lines))
check("not the argument's own pointee (a VPR W line), not h (no region)",
      len({w["base"] for w in rw}) == 2, lines)
n, who, unch = capture.unreplayed_writes(recs) if hasattr(capture, "unreplayed_writes") else (0, [], 0)
check("unreplayed_writes counts them and names the callee", n == 2 and who == ["callee"] and unch == 0,
      (n, who, unch))
regions = [{"id": 0, "base_addr": str(rw[0]["base"]) if rw else "4096"},
           {"id": 1, "base_addr": str(rw[1]["base"]) if len(rw) > 1 else "8192"}]
check("region_writes gives the havoc stubs the callee's bytes by region",
      hasattr(capture, "region_writes")
      and capture.region_writes(recs, regions) == {"callee": [(0, 0, 1), (1, 0, 1)]})

# (b) the replay: regions 0 (g, 4 bytes) and 1 (B, 16 bytes) at the recorded bases
base_g, base_b = (rw[0]["base"], rw[1]["base"]) if len(rw) == 2 else (4096, 8192)
fake = {"callee": [{"seq": 0, "line": 7, "ret": "", "writes": [],
                    "rwrites": [{"base": base_g, "off": 0, "hex": "2a"},
                                {"base": base_b, "off": 0, "hex": "4d"}]}]}
cv = materialize.Carve({"format": "carve/v1", "target": "t", "function": "f", "target_region": 1,
                        "pointer_bytes": 8, "crash": {}, "args": [],
                        "regions": [{"id": 0, "size": 4, "base_addr": str(base_g), "bytes_inline": "01000000"},
                                    {"id": 1, "size": 16, "base_addr": str(base_b), "bytes_inline": "00" * 16}],
                        "calls": {"records": fake}}, "/nonexistent")
for keep, want, on_in in (((), "42 77", 0), (((1, 0, 1),), "42 5", 1)):
    defs, regs, _names = materialize.replay_runtime(cv, keep=keep)
    txt = "\n".join(defs)
    main = ("#include <stdio.h>\n#include <string.h>\n#include <stdlib.h>\n"
            "void vp_track(void *p, unsigned long n) { (void)p; (void)n; }\n" + txt +
            "\nint main(void) {\n  int *g = calloc(1, 4); long *bx = calloc(2, 8); *g = 1; *bx = 5;\n"
            "  unsigned char *vp_obj = (unsigned char *)bx, *vp_r0 = (unsigned char *)g;\n"
            + "\n".join(regs) + "\n  (void)vp_rr_ret(0);\n  printf(\"%d %ld\\n\", *g, *bx);\n  return 0;\n}\n")
    open(f"{d}/m.c", "w").write(main)
    b = subprocess.run(["clang-14", "-O0", "-w", f"{d}/m.c", "-o", f"{d}/m"], capture_output=True, text=True)
    rr = subprocess.run([f"{d}/m"], capture_output=True, text=True) if b.returncode == 0 else None
    m = re.search(r"/\* vp_recording: (\{.*?\}) \*/", txt)
    rec = json.loads(m.group(1)) if m else {}
    if not keep:
        check("the replayed call leaves g == 42 and a->b->x == 77 behind it, as in the PoC run",
              rr is not None and rr.stdout.split() == want.split(), (b.stderr[-500:], rr and rr.stdout))
        check("the harness records unreplayed_writes=2 with the callee",
              rec.get("unreplayed_writes") == 2 and rec.get("callees") == ["callee"], rec)
    else:
        check("an RW byte on the harness's input is left to the input and counted (rw_on_input=1)",
              rr is not None and rr.stdout.split() == want.split() and rec.get("rw_on_input") == on_in,
              (b.stderr[-500:], rr and rr.stdout, rec))

shutil.rmtree(d, ignore_errors=True)
print("\nALL TESTS PASSED" if not fails else "\nFAILURES:\n" + "\n".join(fails))
sys.exit(1 if fails else 0)
