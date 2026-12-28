#!/usr/bin/env python3
"""The heap blocks a recorded returned block points to are recorded and replayed linked.

  g_hash_table_lookup hands F an 8-byte block holding a GSList *; F reads the node and the
  key record its data points to. The recorder writes each heap block reachable from
  the returned one ("VPR NB id seq idx parent off size" and its bytes, depth first); the replay
  hands back a copy of the block whose pointer words point to copies of those blocks, instead
  of the PoC run's raw addresses (KLEE: "out of bound pointer").

  parse_calls keeps them under the record's block ("nested"); replay_runtime builds them in a
  chain function; natively, the chain the replay returns reaches the key record's bytes.

clang-14 for the native part (skipped without it). Ends with ALL TESTS PASSED.
"""
import os, shutil, struct, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import capture, materialize                                            # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name)
    if not ok:
        fails.append(f"{name}: {detail}")


node, rec = 0x602000001000, 0x603000002000
blk = struct.pack("<Q", node)                                # GSList **: the list head
nod = struct.pack("<QQ", rec, 0)                              # {data, next}
krec = struct.pack("<IIQ", 7, 0, 0) + bytes(range(16))        # {frame_num, label, key[16]}
text = "\n".join([
    "VPR RET 0 0 1240 %s" % struct.pack("<Q", 0x601000000100).hex(),
    "VPR B 0 0 8", "VPR BH 0 0 0 %s" % blk.hex(),
    "VPR NB 0 0 1 0 0 16", "VPR NBH 0 0 1 0 %s" % nod.hex(),
    "VPR NB 0 0 2 1 0 32", "VPR NBH 0 0 2 0 %s" % krec.hex(), ""])
calls = capture.parse_calls(text, {"g_hash_table_lookup": 0})
r0 = calls["g_hash_table_lookup"][0]
nest = r0["block"].get("nested") or []
check("parse_calls: two nested blocks under the returned block, parent first",
      [(b["idx"], b["parent"], b["off"], b["size"], len(b["hex"]) // 2) for b in nest]
      == [(1, 0, 0, 16, 16), (2, 1, 0, 32, 32)], nest)

cv = materialize.Carve({"format": "carve/v1", "target": "t", "function": "f", "target_region": 0,
                        "pointer_bytes": 8, "crash": {}, "args": [],
                        "regions": [{"id": 0, "size": 8, "base_addr": "4096", "role": "target",
                                     "bytes_inline": "00" * 8}],
                        "calls": {"records": calls}}, "/nonexistent")
defs, regs, names = materialize.replay_runtime(cv)
txt = "\n".join(defs)
check("the replay returns the chain's head, a copy linked to copies",
      "static void *vp_rr_b0_0_chain(void *vp_n0)" in txt and "case 0: return (unsigned long long)"
      "(unsigned long)vp_rr_b0_0_chain((void *)(unsigned long)((unsigned long long)(unsigned long)"
      "vp_rr_block(vp_rr_b0_0, sizeof vp_rr_b0_0, 8)));" in txt, txt[-900:])

if shutil.which("clang-14"):
    d = tempfile.mkdtemp(prefix="vp_nest_")
    main = ("#include <stdio.h>\n#include <string.h>\n#include <stdlib.h>\n"
            "void vp_track(void *p, unsigned long n) { (void)p; (void)n; }\n"
            + txt + "\nint main(void) {\n" + "\n".join(regs).replace("vp_obj", "malloc(8)") +
            "\n  unsigned char **head = (unsigned char **)(unsigned long)vp_rr_ret(0);\n"
            "  unsigned char **nd = (unsigned char **)*head;\n"
            "  unsigned char *kr = nd[0];\n"
            "  printf(\"%u %u %u\\n\", *(unsigned *)kr, kr[16], kr[31]);\n  return 0;\n}\n")
    open(f"{d}/m.c", "w").write(main)
    b = subprocess.run(["clang-14", "-O0", f"{d}/m.c", "-o", f"{d}/a"], capture_output=True, text=True)
    run = subprocess.run([f"{d}/a"], capture_output=True, text=True) if b.returncode == 0 else None
    check("natively the returned block leads to the node and the key record's bytes",
          run is not None and run.returncode == 0 and run.stdout.split() == ["7", "0", "15"],
          (b.stderr[-600:], run and (run.returncode, run.stdout)))
    # the recorder: the returned block's heap words are followed, depth first, cycles once
    probe = (r"""
struct vpc_hop { long off; unsigned long size; long each; long lo; };
static int vpc_follow;
""" + capture.carver_c() + r"""
static unsigned char head[8], nd[16], kr[32], slab[64];
int __asan_address_is_poisoned(void const volatile *p) { (void)p; return 0; }
int __sanitizer_get_ownership(const void *p) { return p == head || p == nd || p == kr; }
unsigned long __sanitizer_get_allocated_size(const void *p) {
    return p == head ? 8 : p == nd ? 16 : p == kr ? 32 : 0; }
/* a slab item: a pointer 16 bytes into a 64-byte heap chunk no allocation starts at */
const char *__asan_locate_address(void *a, char *name, unsigned long n, void **ra, unsigned long *rs) {
    (void)name; (void)n;
    if ((unsigned char *)a >= slab && (unsigned char *)a < slab + 64) { *ra = slab; *rs = 64; return "heap"; }
    return 0;
}
int main(int argc, char **argv) {
    void *r = head;
    if (argc > 1) {                    /* the list node is a slab item */
        *(void **)head = slab + 16; *(void **)(slab + 16) = kr; kr[0] = 9;
    } else {
        *(void **)head = nd; *(void **)nd = kr; *(void **)(nd + 8) = head; kr[0] = 7;
    }
    vpc_rr_on = 1;
    vpc_rr(0, 1, &r, sizeof r);
    return 0;
}
""")
    open(f"{d}/p.c", "w").write(probe)
    b = subprocess.run(["clang-14", "-O0", "-Wno-everything", f"{d}/p.c", "-o", f"{d}/p"],
                       capture_output=True, text=True)
    run = subprocess.run([f"{d}/p"], capture_output=True, text=True) if b.returncode == 0 else None
    lines = [ln for ln in (run.stderr if run else "").split("\n") if ln.startswith("VPR")]
    rec = capture.parse_calls("\n".join(lines), {"lookup": 0}).get("lookup") or [{}]
    nb = (rec[0].get("block") or {}).get("nested") or []
    check("the recorder writes the node and the key record, not the cycle back to the head",
          [(x["idx"], x["parent"], x["off"], x["size"]) for x in nb] == [(1, 0, 0, 16), (2, 1, 0, 32)]
          and nb[1]["hex"][:2] == "07", (b.stderr[-600:], lines[:8]))
    run = subprocess.run([f"{d}/p", "slab"], capture_output=True, text=True) if b.returncode == 0 else None
    lines = [ln for ln in (run.stderr if run else "").split("\n") if ln.startswith("VPR")]
    rec = capture.parse_calls("\n".join(lines), {"lookup": 0}).get("lookup") or [{}]
    nb = (rec[0].get("block") or {}).get("nested") or []
    # an interior pointer records the chunk around it (here the whole 64-byte chunk, the
    # pointer 16 bytes in), so the record's word sits at offset 16 of that copy
    check("a slab item (a pointer into a chunk): the chunk around the pointer, then the record",
          [(x["idx"], x["parent"], x["off"], x["size"], x.get("inner")) for x in nb]
          == [(1, 0, 0, 64, 16), (2, 1, 16, 32, None)]
          and nb[1]["hex"][:2] == "09", lines[:8])
else:
    print("  skip: no clang-14")

print("\nALL TESTS PASSED" if not fails else "\nFAILURES:\n" + "\n".join(fails))
sys.exit(1 if fails else 0)
