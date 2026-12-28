"""test_replayed_realloc_in_place.py -- a replayed result that reallocates the target object keeps it in place.

A candidate may call flb_sds_increase on the sds that flb_sds_create_len handed F, the engine's object, and
in the candidate's PoC run the realloc moves it. A result that reallocates the target object grows the
object in place, bounded at the new size, where the runtime can (vp_sink_resize), and else moves it to a block
holding its bytes as they are, as the program's realloc does: natively always, since a guard page or poison
follows the object in the native replays. Then the bytes the callee rewrote before the pointer and the grown
ones are written as recorded. Ends with ALL TESTS PASSED."""
import os, re, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"),
                os.path.join(SRC, "differential_analysis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
import materialize                                                                # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:400]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


OBJ, PTR = 0x603000000280, 0x6030000002b0
HDR = bytes([4, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0])            # an sds header: len 4, alloc 4
GREW = bytes([4, 0, 0, 0, 0, 0, 0, 0, 6, 0, 0, 0, 0, 0, 0, 0])           # alloc 6 after flb_sds_increase(s, 2)
BODY = b"abcd\0"


def le(v, n=8):
    return v.to_bytes(n, "little").hex()


def record(seq, hexb, size=23, pre=GREW, arg=OBJ + 16, nested=None):
    b = {"size": size, "off": 16, "hex": hexb.hex()}
    if pre is not None:
        b["pre"] = pre.hex()
    if nested:
        b["nested"] = nested
    return {"seq": seq, "ret": le(PTR + 0x40 * seq + 16), "block": b, "args": {"0": le(arg), "1": le(2, 4)}}


doc = {"format": "carve/v1", "target": "fixsds", "function": "f", "pointer_bytes": 8, "target_region": 0, "args": [],
       "regions": [{"id": 0, "role": "target", "base_addr": str(OBJ), "size": 21, "alloc_size": 21,
                    "alloc_kind": "heap", "ownership": True, "truncated": False, "global_name": None,
                    "bytes_inline": (HDR + BODY).hex(), "bytes_file": None, "pointers": [],
                    "unresolved_pointers": [], "functions": []}],
       "calls": {"records": {"flb_sds_increase": [
           record(0, BODY + b"\xbe\xbe"),                              # the object grown: its bytes, two more
           record(1, b"wxyz\0\xbe\xbe"),                               # other bytes: a new string, not the object
           record(2, BODY + b"\xbe\xbe", arg=OBJ),                     # a pointer to the header, not at the offset
           record(3, BODY[:4], size=20),                               # smaller than the object
           record(4, BODY + b"\xbe\xbe", pre=None)]}}}                 # the bytes before the pointer not recorded
carve = materialize.Carve(doc, tempfile.mkdtemp(prefix="vp_replayed_realloc_in_place_"))
recs = doc["calls"]["records"]["flb_sds_increase"] + [
    record(5, BODY + b"\xbe\xbe", nested=[{"idx": 1, "parent": 0, "off": 0, "size": 5, "hex": "00"}])]

print("[1. which results reallocate the target object]")
check("its bytes from the offset on in a larger block, given a pointer to it there: alloc rewritten, two bytes grown",
      materialize.regrown_target(carve, recs[0], 0) == (16, [(8, 6)], b"\xbe\xbe"),
      materialize.regrown_target(carve, recs[0], 0))
check("other bytes are a new block", materialize.regrown_target(carve, recs[1], 0) is None)
check("a pointer to the object elsewhere than the result's offset", materialize.regrown_target(carve, recs[2], 0) is None)
check("a block smaller than the object", materialize.regrown_target(carve, recs[3], 0) is None)
check("no bytes recorded before the pointer", materialize.regrown_target(carve, recs[4], 0) is None)
check("a block with a tree of its own", materialize.regrown_target(carve, recs[5], 0) is None)

print("[2. the replay]")
defs, _regs, names = materialize.replay_runtime(carve)
text = "\n".join(defs)
call = ("vp_rr_regrow(vp_rr_reg[0], 16, 23, 21, vp_rr_b0_0_ra, vp_rr_b0_0_rv, 1, vp_rr_b0_0_rg, 2, "
        "vp_rr_b0_0_pre, vp_rr_b0_0, sizeof vp_rr_b0_0)")
check("the reallocation keeps the object, with the rewritten byte and the grown ones", call in text, text[-1500:])
check("their arrays", "vp_rr_b0_0_ra[] = {8};" in text and "vp_rr_b0_0_rv[] = {0x06};" in text
      and "vp_rr_b0_0_rg[] = {0xbe, 0xbe};" in text)
check("every other result is the copy, as before",
      all("vp_rr_iblock(%s, 16, vp_rr_b0_%d, sizeof vp_rr_b0_%d, %d)" % ("0" if k == 4 else "vp_rr_b0_%d_pre" % k, k, k,
                                                                           20 if k == 3 else 23) in text
          for k in (1, 2, 3, 4)), text[-1500:])
kept, _r, _n = materialize.replay_runtime(carve, keep=[(0, 16, 4)])
check("a byte on the input is the input's (vp_rr_put)", "vp_rr_put(p + ra[i], rv + i, 1);" in "\n".join(kept))
view = re.sub(r"\bvp_rr_(?!left\b|region\b)", "vp_ro_", text)
check("the candidate's own view renames it with the rest (own_harness.emit)",
      "vp_ro_regrow(vp_ro_reg[0], 16, 23, 21" in view and "vp_sink_resize(o, size)" in view)

print("[3. natively: in place where the runtime grows the object, else moved with its current bytes]")
cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
if cc is None:
    print("  skipped: no C compiler")
else:
    keepl = [ln for ln in defs if re.match(r"static const unsigned (char|short) vp_rr_b0_0", ln)]

    def helper(name):
        lo = text.index("static void *%s(" % name)
        return text[lo:text.index("\n}", lo) + 2]
    weak = next(ln for ln in defs if ln.startswith("int vp_sink_resize("))
    body = r"""
static unsigned char obj[8 + 21 + 8];
static unsigned long asked;
#ifdef RESIZE
/* the runtime: 1 grown where it is, -1 a size it cannot hold there (natively past the object's size) */
int vp_sink_resize(void *p, unsigned long n) { if (p != obj + 8) return 0; asked = n; return n <= RESIZE ? 1 : -1; }
#endif
int main(void) {
    unsigned char *o = obj + 8, *s;
    memcpy(o, HDR_, 16); memcpy(o + 16, "wxyz", 5);           /* the path's own string, not the PoC run's */
    s = (unsigned char *)REGROW(o);
#if defined(RESIZE) && RESIZE >= 23
    if (s != o + 16 || asked != 23) return 1;                 /* grown where it is */
    if (o[8] != 6 || memcmp(o + 16, "wxyz", 5) || o[21] != 0xbe || o[22] != 0xbe) return 2;
#else
    /* moved: a block of the new size holding the object's bytes as they are now, then the recorded rewrites */
    if (s == o + 16 || memcmp(s - 16, HDR_, 8) || s[-8] != 6 || memcmp(s, "wxyz", 5) || s[5] != 0xbe || s[6] != 0xbe)
        return 3;
    if (o[8] != 4) return 4;                                  /* the object itself untouched */
#endif
    return 0;
}"""
    regrow = ("#define REGROW(o) vp_rr_regrow(o, 16, 23, 21, vp_rr_b0_0_ra, vp_rr_b0_0_rv, 1, vp_rr_b0_0_rg, 2, "
              "vp_rr_b0_0_pre, vp_rr_b0_0, sizeof vp_rr_b0_0)")
    prog = "\n".join(["#include <stdlib.h>", "#include <string.h>"] + keepl +
                     ["static const unsigned char HDR_[16] = {4, 0, 0, 0, 0, 0, 0, 0, 4};", weak,
                      helper("vp_rr_iblock"), helper("vp_rr_regrow"), regrow, body])
    d = tempfile.mkdtemp(prefix="vp_replayed_realloc_in_place_cc_")
    open(os.path.join(d, "t.c"), "w").write(prog)
    for flag, what in (("-DRESIZE=29", "the runtime grows the object (under KLEE, within its allocation): the result the "
                                       "object at 16, bounded at 23, alloc 6, the path's string kept, the grown bytes "
                                       "as recorded"),
                       ("-DRESIZE=21", "the runtime cannot (natively, a guard page past the object's 21 bytes): moved to "
                                       "a 23-byte block holding the path's string, alloc 6, the grown bytes as recorded"),
                       ("-UNONE", "no runtime linked (the weak resize absent): moved the same way")):
        b = subprocess.run([cc, flag, "-g", "-o", os.path.join(d, "t"), os.path.join(d, "t.c")], capture_output=True, text=True)
        r = subprocess.run([os.path.join(d, "t")], capture_output=True, text=True) if b.returncode == 0 else None
        check(what, r is not None and r.returncode == 0, (b.stderr or "")[-600:] + (str(r.returncode) if r else ""))

print("[4. the harness API and the runtime's native rule]")
eng = open(os.path.join(SRC, "common", "engine.py")).read()
hdr = open(os.path.join(SRC, "contract_synthesis", "vp_harness.h")).read()
prb = open(os.path.join(SRC, "runtime", "vp_probes.c")).read()
check("vp_sink_resize is in the harness API (engine.SINK_API) and declared weak in vp_harness.h",
      '"vp_sink_resize"' in eng and "int vp_sink_resize(void *p, size_t n) __attribute__((weak));" in hdr)
i = prb.find("int vp_sink_resize(void *p, size_t n) {")
check("natively it grows the object only within its configured size (the guard page's place)",
      i > 0 and "#ifndef VP_UNDER_KLEE" in prb[i:i + 300] and "n > vp__cfg_n) return -1;" in prb[i:i + 300])

print("ALL TESTS PASSED" if not fails else "FAILED: %d (%s)" % (len(fails), ", ".join(fails)))
sys.exit(1 if fails else 0)
