#!/usr/bin/env python3
"""A returned interior pointer's block keeps the bytes before the pointer.

  A callee may return a pointer past a header in its block (body = obj_data + 4, past a tag and
  its length). The recorder writes the bytes from the chunk's start to the pointer ("VPR BPH",
  at most 4096), and the region the capture makes of the block (callee_block_region) holds them,
  so F's own call of the closure on the region parses the tag; without them, the region holds zeros.

clang-14 for the native recorder (skipped without it). Ends with ALL TESTS PASSED.
"""
import os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import capture                                                         # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name)
    if not ok:
        fails.append(f"{name}: {detail}")


lo = 0x616000000f80
ret = (lo + 4).to_bytes(8, "little").hex()
text = "\n".join(["VPR RET 0 0 1050 " + ret, "VPR BI 0 0 12 4", "VPR BH 0 0 0 " + "ab" * 8,
                  "VPR BPH 0 0 0 53820256", ""])
recs = capture.parse_calls(text, {"find_tag": 0})
b = recs["find_tag"][0]["block"]
check("parse_calls keeps the prefix", b.get("pre") == "53820256" and b["off"] == 4, b)
regions = []
rid = capture.callee_block_region(regions, {"region_lo": lo, "region_hi": lo + 12}, recs)
check("the region holds the tag and length before the pointer, then the block",
      rid == 0 and regions[0]["_bytes_hex"] == "53820256" + "ab" * 8, regions)
del recs["find_tag"][0]["block"]["pre"]
regions = []
capture.callee_block_region(regions, {"region_lo": lo, "region_hi": lo + 12}, recs)
check("without the prefix: zeros, as before", regions[0]["_bytes_hex"] == "00" * 4 + "ab" * 8, regions)

if shutil.which("clang-14"):
    d = tempfile.mkdtemp(prefix="vp_pre_")
    probe = (r"""
struct vpc_hop { long off; unsigned long size; long each; long lo; };
static int vpc_follow;
""" + capture.carver_c() + r"""
static unsigned char chunk[12] = {0x53, 0x82, 0x02, 0x56, 1, 2, 3, 4, 5, 6, 7, 8};
int __asan_address_is_poisoned(void const volatile *p) { (void)p; return 0; }
int __sanitizer_get_ownership(const void *p) { (void)p; return 0; }
unsigned long __sanitizer_get_allocated_size(const void *p) { (void)p; return 0; }
const char *__asan_locate_address(void *a, char *name, unsigned long n, void **ra, unsigned long *rs) {
    (void)name; (void)n;
    if ((unsigned char *)a >= chunk && (unsigned char *)a < chunk + 12) { *ra = chunk; *rs = 12; return "heap"; }
    return 0;
}
int main(void) {
    void *r = chunk + 4;
    vpc_rr_on = 1;
    vpc_rr(0, 1, &r, sizeof r);
    return 0;
}
""")
    open(f"{d}/p.c", "w").write(probe)
    bb = subprocess.run(["clang-14", "-O0", "-Wno-everything", f"{d}/p.c", "-o", f"{d}/p"], capture_output=True, text=True)
    run = subprocess.run([f"{d}/p"], capture_output=True, text=True) if bb.returncode == 0 else None
    lines = [ln for ln in (run.stderr if run else "").split("\n") if ln.startswith("VPR")]
    rec = capture.parse_calls("\n".join(lines), {"find_tag": 0}).get("find_tag") or [{}]
    blk = rec[0].get("block") or {}
    check("the recorder writes the 4 bytes before the pointer and the 8 after",
          blk.get("pre") == "53820256" and blk.get("hex") == "0102030405060708", (bb.stderr[-400:], lines))
else:
    print("  skip: no clang-14")

print("\nALL TESTS PASSED" if not fails else "\nFAILURES:\n" + "\n".join(fails))
sys.exit(1 if fails else 0)
