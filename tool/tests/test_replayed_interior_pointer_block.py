"""test_replayed_interior_pointer_block.py -- a replayed interior pointer lands in a copy of its whole block, the bytes before it included.

flb_sds_increase hands F back an sds, a pointer 16 bytes into its heap block, past the sds header, and
flb_sds_len_set writes the header at s - 16. The copy holds the recorded bytes before the pointer (zero where
the recorder kept none) at the recorded offset, and C2 checks those bytes on the PoC path. Ends with ALL TESTS
PASSED."""
import os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"),
                os.path.join(SRC, "differential_analysis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
import materialize                                                                # noqa: E402
import harness_check as hc                                                        # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:400]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


PTR, OBJ = 0x602000001010, 0x7f0000001000
PRE = bytes([0x30, 0, 0, 0, 0x40, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8])      # an sds header: len 48, alloc 64, flags
HEX = bytes(range(0x41, 0x41 + 48))


def region(rid, role, base, size):
    return {"id": rid, "role": role, "base_addr": str(base), "size": size, "alloc_size": size, "alloc_kind": "heap",
            "ownership": True, "truncated": False, "global_name": None, "bytes_inline": "00" * size, "bytes_file": None,
            "pointers": [], "unresolved_pointers": [], "functions": []}


def record(seq, ptr, pre=True, off=16):
    b = {"size": 64, "off": off, "hex": HEX.hex()}
    if pre and off:
        b["pre"] = PRE[:off].hex()
    return {"seq": seq, "ret": ptr.to_bytes(8, "little").hex(), "block": b}


doc = {"format": "carve/v1", "target": "fixsds", "function": "f", "pointer_bytes": 8,
       "regions": [region(0, "target", OBJ, 32)], "target_region": 0, "args": [],
       "calls": {"records": {"flb_sds_increase": [record(0, PTR), record(1, PTR + 0x100, pre=False),
                                                  record(2, OBJ + 8), record(3, PTR + 0x200, off=0)]}}}
carve = materialize.Carve(doc, tempfile.mkdtemp(prefix="vp_replayed_interior_pointer_block_"))
recs = doc["calls"]["records"]["flb_sds_increase"]

print("[1. which results are interior pointers]")
check("a pointer 16 bytes into a heap block, the bytes before it kept", materialize.interior_block(carve, recs[0]) == (16, PRE))
check("the same without the bytes before it", materialize.interior_block(carve, recs[1]) == (16, None))
check("a pointer into a carved region is that region's, not a copy", materialize.interior_block(carve, recs[2]) is None)
check("a pointer at a block's start is no interior pointer", materialize.interior_block(carve, recs[3]) is None)

print("[2. the replay hands back the whole block]")
defs, _regs, names = materialize.replay_runtime(carve)
text = "\n".join(defs)
check("the bytes before the pointer are laid down", "static const unsigned char vp_rr_b0_0_pre[] = {0x30, 0x00" in text, text[:800])
check("the result is the pointer 16 bytes into a 64-byte copy",
      "vp_rr_iblock(vp_rr_b0_0_pre, 16, vp_rr_b0_0, sizeof vp_rr_b0_0, 64)" in text, text[:800])
check("unrecorded bytes before the pointer are zero, with no array",
      "vp_rr_iblock(0, 16, vp_rr_b0_1, sizeof vp_rr_b0_1, 64)" in text and "vp_rr_b0_1_pre" not in text)
check("a block-start pointer keeps the plain copy", "vp_rr_block(vp_rr_b0_3, sizeof vp_rr_b0_3, 64)" in text)

print("[3. natively: the header write and the free from the chunk's start]")
cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
if cc is None:
    print("  skipped: no C compiler")
else:
    lo = text.index("static void *vp_rr_iblock(")
    helper = text[lo:text.index("\n}", lo) + 2]
    arrays = [ln for ln in defs if ln.startswith("static const unsigned char vp_rr_b0_0") or ln.startswith("static unsigned char vp_rr_b0_0")]
    prog = "\n".join(["#include <stdlib.h>", "#include <string.h>"] + arrays + [helper, r"""
int main(void) {
    unsigned char *s = vp_rr_iblock(vp_rr_b0_0_pre, 16, vp_rr_b0_0, sizeof vp_rr_b0_0, 64), *z;
    int i;
    if (memcmp(s - 16, vp_rr_b0_0_pre, 16) || memcmp(s, vp_rr_b0_0, sizeof vp_rr_b0_0)) return 1;
    s[-16] = 7;                              /* the header write flb_sds_len_set makes */
    free(s - 16);                            /* flb_sds_destroy frees the chunk's start */
    z = vp_rr_iblock(0, 16, vp_rr_b0_0, sizeof vp_rr_b0_0, 64);
    for (i = 1; i <= 16; i++) if (z[-i]) return 2;
    free(z - 16);
    return 0;
}"""])
    d = tempfile.mkdtemp(prefix="vp_replayed_interior_pointer_block_cc_")
    open(os.path.join(d, "t.c"), "w").write(prog)
    flags = ["-fsanitize=address"] if subprocess.run([cc, "-fsanitize=address", "-x", "c", "-", "-o", os.path.join(d, "probe")],
                                                     input=b"int main(void){return 0;}", capture_output=True).returncode == 0 else []
    b = subprocess.run([cc] + flags + ["-g", "-o", os.path.join(d, "t"), os.path.join(d, "t.c")], capture_output=True, text=True)
    r = subprocess.run([os.path.join(d, "t")], capture_output=True, text=True) if b.returncode == 0 else None
    check("the copy holds the header and the bytes, a header write and a free from the chunk's start are clean"
          + (" (under ASan)" if flags else ""), r is not None and r.returncode == 0, (b.stderr or "") + (r.stderr if r else ""))

print("[4. C2 checks the bytes before an interior pointer on the PoC path]")
w = hc.wrappers_c(carve, names, "/dev/null")
check("the check copy logs the bytes before the replayed pointer", "vp_gc_p[1][3] = {{0, 0, 16}}" in w and "RETP" in w, w[:600])
dump = os.path.join(tempfile.mkdtemp(prefix="vp_replayed_interior_pointer_block_d_"), "d.txt")
open(dump, "w").write("INPUT\nRETP 0 0 %s\nENTRY\n" % PRE.hex())
got = hc.parse_dump(dump)[0]
check("the dump's RETP line is read", got.get("retp") == {(0, 0): PRE}, got)
res = hc.compare_calls(carve, dict(got, rets=[], outs=[], regs={}), names)
check("the whole block passes", not [f for f in res["failures"] if "bytes into its block" in f], res)
bad = dict(got, rets=[], outs=[], regs={}, retp={(0, 0): bytes(16)})
fx = [f for f in hc.compare_calls(carve, bad, names)["failures"] if "bytes into its block" in f]
check("a copy from the pointer on is refused, with the offset and the byte",
      fx and "flb_sds_increase call 0 returned a pointer 16 bytes into its block, but byte 0 of the 16 before it is 0x00, "
      "the PoC run's block has 0x30" in fx[0], fx)

print("ALL TESTS PASSED" if not fails else "FAILED: %d (%s)" % (len(fails), ", ".join(fails)))
sys.exit(1 if fails else 0)
