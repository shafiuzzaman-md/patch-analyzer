#!/usr/bin/env python3
"""Stand-in state the input places, and leaf calls that C2 took for replayed results.

Region 0 is closure.h's struct vp_opaque_TIFF, which only the stand-ins read, and the
domain places input bytes 8-15 in it (bps, spp). The carve holds libtiff's own TIFF there (zeros), so a PoC input
that takes those bytes from the carve has bps = 0 and F returns before pixCreate. C1's stand-in anchor names the
input bytes, the fields and the carve's bytes and asks for vp_poc; the prompt says so, and the agent's own
derivation check takes the declared PoC input, as the loop does once the checks pass.
The draft makes each call of h_tiff_is_tiled, h_tiff_read_rgba and h_tiff_scanline_size a leaf (vp_ret_<callee>,
filled from vp_in), so its result is the input. C2 does not take a leaf call for one replayed at its recorded
result; the callee's other calls it still does.

Ends with ALL TESTS PASSED.
"""
import os, sys, types
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import harness_check as HC                                              # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name + (f"   {detail}" if detail and not ok else ""))
    if not ok:
        fails.append(name)


# the draft's replay and leaves as materialize writes them
DRAFT = r"""
const char vp_rr_names[] = "calloc,h_tiff_is_tiled,h_tiff_read_rgba,pixGetData";
unsigned long long vp_rr_ret(int c)
{
    unsigned k = vp_rr_seq[c]++;
    switch (c) {
    case 0: switch (k) {  /* calloc */
        case 0: return (unsigned long long)(unsigned long)vp_rr_block(vp_rr_b0_0, sizeof vp_rr_b0_0, 8762268);
        } break;
    case 1: switch (k) {  /* h_tiff_is_tiled */
        case 0: return 0x0ULL;
        } break;
    case 2: switch (k) {  /* h_tiff_read_rgba */
        case 0: vp_rr_rw2_0(); return 0x1ULL;
        case 1: return 0x0ULL;
        } break;
    case 3: switch (k) {  /* pixGetData */
        case 0: return (unsigned long long)(unsigned long)(vp_rr_reg[1] + 0);
        case 1: return (unsigned long long)(unsigned long)(vp_rr_reg[1] + 0);
        } break;
    }
    return 0;
}
static unsigned char vp_ret_h_tiff_is_tiled[8];
unsigned int vprr__h_tiff_is_tiled() { unsigned vp_k = vp_rr_seq[1]; unsigned int vp_v = (unsigned int)vp_rr_ret(1); if (vp_k == 0u) memcpy(&vp_v, vp_ret_h_tiff_is_tiled, sizeof vp_v); return vp_v; }
static unsigned char vp_ret_h_tiff_read_rgba[8];
unsigned int vprr__h_tiff_read_rgba(void *a0, unsigned a1) { unsigned vp_k = vp_rr_seq[2]; unsigned int vp_v = (unsigned int)vp_rr_ret(2); if (vp_k == 0u) memcpy(&vp_v, vp_ret_h_tiff_read_rgba, sizeof vp_v); return vp_v; }
static unsigned char vp_ret_pixGetWpl[8];
unsigned int vprr__pixGetWpl() { unsigned int vp_v = 0; memcpy(&vp_v, vp_ret_pixGetWpl, sizeof vp_v); return vp_v; }
static unsigned char vp_ret_pixGetData[8];
unsigned long long vprr__pixGetData() { unsigned vp_k = vp_rr_seq[3]; unsigned long long vp_v = (unsigned long long)vp_rr_ret(3); if (vp_k == 0u) memcpy(&vp_v, vp_ret_pixGetData, sizeof vp_v); return vp_v; }
void vp_harness_setup(void)
{
    unsigned char *vp_r0 = (unsigned char *)malloc(1250);
    unsigned char *vp_in = (unsigned char *)vp_input();
    if (vp_input_size() > 0) vp_ret_pixGetWpl[0] = vp_in[0];
    if (vp_input_size() > 4) vp_ret_h_tiff_read_rgba[0] = vp_in[4];
    if (vp_input_size() > 8) ((unsigned char *)vp_r0)[8] = vp_in[8];
    if (vp_input_size() > 9) ((unsigned char *)vp_r0)[9] = vp_in[9];
    if (vp_input_size() > 10) ((unsigned char *)vp_r0)[10] = vp_in[10];
    if (vp_input_size() > 11) ((unsigned char *)vp_r0)[11] = vp_in[11];
    if (vp_input_size() > 12) ((unsigned char *)vp_r0)[12] = vp_in[12];
    if (vp_input_size() > 13) ((unsigned char *)vp_r0)[13] = vp_in[13];
    if (vp_input_size() > 14) ((unsigned char *)vp_r0)[14] = vp_in[14];
    if (vp_input_size() > 15) ((unsigned char *)vp_r0)[15] = vp_in[15];
    if (vp_input_size() > 24) vp_ret_h_tiff_is_tiled[0] = vp_in[24];
}
"""
NAMES = HC.replay_names(DRAFT)

print("[the replay's cases, by call index]")
items = HC.rr_case_items(DRAFT, NAMES)
check("h_tiff_is_tiled has its one case", items.get("h_tiff_is_tiled") == [(0, "0x0ULL")], items.get("h_tiff_is_tiled"))
check("a case's statements before its return are passed over",
      items.get("h_tiff_read_rgba") == [(0, "0x1ULL"), (1, "0x0ULL")], items.get("h_tiff_read_rgba"))
check("the same expressions as rr_cases",
      {k: [r for _, r in v] for k, v in items.items()} == HC.rr_cases(DRAFT, NAMES))

print("[leaf calls: the result the harness takes from the input]")
lv = HC.leaf_calls(DRAFT)
check("a wrapper testing vp_k is a leaf at that call", lv.get("h_tiff_is_tiled") == {0}, lv)
check("a wrapper with the callee's parameters is read the same", lv.get("h_tiff_read_rgba") == {0}, lv)
check("a wrapper that copies on every call is a leaf at all of them", lv.get("pixGetWpl") == "all", lv)
check("vp_ret_<callee> never filled from vp_in is no leaf", "pixGetData" not in lv, lv)
check("a callee with no wrapper is no leaf", "calloc" not in lv, lv)

print("[C2: what stays replayed at its recorded result]")
check("the only call a leaf: nothing is replayed", HC.replayed_rets(items["h_tiff_is_tiled"], lv["h_tiff_is_tiled"]) == [])
check("a leaf's other calls stay replayed", HC.replayed_rets(items["h_tiff_read_rgba"], lv["h_tiff_read_rgba"]) == ["0x0ULL"])
check("every call a leaf: nothing is replayed", HC.replayed_rets([(0, "0x8ULL"), (1, "0x8ULL")], "all") == [])
src = open(os.path.join(L.CONTRACT_SYNTHESIS, "harness_check.py")).read()
rc = src[src.index("def replay_check("):src.index("def declared_poc(")]
check("replay_check filters a leaf's calls before the recorded-result test",
      "replayed_rets(" in rc and rc.index("replayed_rets(") < rc.index("all(recorded_value(r) for r in rets)"))
check("only for a leaf the build redirects F's calls to", "if nm in leaves and redirected:" in rc)

print("[stand-in state the input places]")
check("the draft's placements in region 0", HC.standin_input(DRAFT, 0) == {o: o for o in range(8, 16)},
      HC.standin_input(DRAFT, 0))
check("none in another region", HC.standin_input(DRAFT, 1) == {})
CLOSURE = """struct vp_opaque_TIFF {
	int fmt;        /* SAMPLEFORMAT */
	int tiled;
	int bps;
	int spp;
	unsigned w;
	unsigned h;
	long bpl;       /* what TIFFScanlineSize reports */
	int ojpeg;      /* compression is OJPEG, else it follows tail */
	int fail;       /* 1: the scanline and RGBA reads fail */
	int tail;       /* 0..7: which optional tags the file has */
};
"""
IR = "%struct.vp_opaque_TIFF = type { i32, i32, i32, i32, i32, i32, i64, i32, i32, i32 }\n"
fl = HC.standin_fields(IR, CLOSURE, "vp_opaque_TIFF")
check("the fields over the IR's layout", fl[:4] == [(0, 4, "fmt"), (4, 4, "tiled"), (8, 4, "bps"), (12, 4, "spp")]
      and fl[6] == (24, 8, "bpl") and len(fl) == 10, fl)
check("a bit-field gives no names", HC.standin_fields(IR, "struct vp_opaque_TIFF { int a : 3; int b; };",
                                                      "vp_opaque_TIFF") == [])
check("declarators the IR does not match give no names",
      HC.standin_fields(IR, "struct vp_opaque_TIFF { int a, b; };", "vp_opaque_TIFF") == [])

saved = HC._vul_ir
HC._vul_ir = lambda target, carve, work: (IR, None, None)
carve = types.SimpleNamespace(region_bytes=lambda rid: bytes(1250))
POC = bytes.fromhex("080000000100000000000000000000001d0000000000000000000000")
note = HC.standin_poc_note(object(), carve, "/tmp", 0, "vp_opaque_TIFF", "", DRAFT, POC, CLOSURE)
check("the note names the input bytes, the offsets and the fields",
      "Input byte(s) 8-15 are its offset(s) 8-15 (bps, spp)" in note, note)
check("the note says the PoC input holds the carve's bytes there",
      "holds the carve's bytes there (0000000000000000)" in note and "library's own object in region 0" in note, note)
check("the note asks for vp_poc of the input's length", "/* vp_poc: <56 hex digits> */" in note and POC.hex() in note, note)
OWN = bytes.fromhex("080000000100000004000000010000001d0000000000000000000000")
note2 = HC.standin_poc_note(object(), carve, "/tmp", 0, "vp_opaque_TIFF", "", DRAFT, OWN, CLOSURE)
check("a declared PoC input that differs from the carve is quoted as declared",
      "holds 0400000001000000 there" in note2 and "carve's bytes" not in note2, note2)
check("no placement in the region: no note",
      HC.standin_poc_note(object(), carve, "/tmp", 1, "vp_opaque_TIFF", "", DRAFT, POC, CLOSURE) == "")
HC._vul_ir = saved
ck = src[src.index("def check("):]
check("check() appends the note to C1's stand-in failure", "standin_poc_note(target, carve, work, moved[0]" in ck)

print("[the prompt and the agent's own check]")
lp = open(os.path.join(L.CONTRACT_SYNTHESIS, "loop.py")).read()
check("the prompt asks for vp_poc where the input places a stand-in field",
      "or the input places a field of closure.h's stand-in state, declare the input" in lp
      and "a field the input places takes the PoC input's" in lp)
pt = open(os.path.join(SRC, "agent", "phase1_tools.py")).read()
d = pt[pt.index("def check_harness("):pt.index("def _loop_extra(")]
check("the agent's derivation takes the declared PoC input", "_dp = hc.declared_poc(agent_text)" in d
      and d.index("_dp = hc.declared_poc(agent_text)") < d.index("_t.poc[self._n()] = _lp"))

if fails:
    print("\nFAILED: " + ", ".join(fails))
    sys.exit(1)
print("\nALL TESTS PASSED")
