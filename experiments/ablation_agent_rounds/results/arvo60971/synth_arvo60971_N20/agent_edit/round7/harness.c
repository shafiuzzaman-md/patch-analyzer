/* harness.c */
#include "vp_harness.h"
#include <string.h>
#include <stdlib.h>
#include <stdint.h>

void test_verify(const unsigned char * a_data, unsigned long a_size);

#ifndef VP_N
#define VP_N 9
#endif
#define VP_INPUT_LAYOUT VP_INPUT_OWN

/* vp_region_blob vp_obj_bytes /opt/vp/work/synth_arvo60971_N20/agent/region_0.bin */
__asm__(
    ".pushsection .rodata,\"a\",@progbits\n"
    ".globl vp_obj_bytes\n.balign 8\nvp_obj_bytes:\n"
    ".incbin \"/opt/vp/work/synth_arvo60971_N20/agent/region_0.bin\"\n"
    ".popsection\n");
extern const unsigned char vp_obj_bytes[];
static const unsigned char vp_r1_bytes[8] = {
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
};
static const unsigned char vp_r2_bytes[8] = {
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
};

static void *vp_a0;
static void *vp_a1;

/* replay: vp_rr_names drops every callee the module DEFINES (extract_word,
 * fuzz_find_object, fuzz_pkcs11_initialize, get_buffer, set_mechanism,
 * shim_strlen) so each runs its own real code (replay drop) - the only way
 * set_mechanism/get_buffer's real parsing of region 0 and
 * fuzz_pkcs11_initialize's `p11 = &pkcs11_function_list_3_0;` (needed by
 * every p11-> call test_verify makes, including C_VerifyUpdate at the
 * impacted line 518) actually execute; the draft's full replay left p11
 * NULL, faulting at fuzz_pkcs11.c:499 before the reported access - the
 * environment gap the relaxation's finding named. The two remaining names
 * (C_Login, C_VerifyInit) are p11-> indirect calls the module does NOT
 * define (they come from the PKCS#11 function table, not fuzz_pkcs11.c),
 * so they are not eligible for replay drop and stay replayed, at indices 0
 * and 1 (their position in this shortened list), with the draft's own
 * recorded return and recorded arguments (vp_rr_arg case 0/1 below); their
 * dead siblings' cases are removed so the case labels stay unique.
 * C_VerifyUpdate (line 518) is not in this list either: it is not
 * module-defined, but it was never a separately-recorded "vpic" call in the
 * draft (fuzz_pkcs11_initialize's old opaque replay hid it), so there is no
 * recorded return/arguments to replay it against; it runs its own real code
 * (closure.h's cl_C_VerifyUpdate), which is accepted unconditionally by the
 * stub rules ("Real code ... always accepted"). Reaching lines 516/518
 * needs a first loop iteration whose memcpy does NOT violate M: remaining
 * bytes >=1025 at the same time verify_data_size>1025 (2267 =
 * 17+len0+len1+len2+remaining, fuzz_pkcs11.c:483/487/491) AND, further
 * down the same cursor, fuzz_find_object (line 501/502) must still find a
 * key (cl_rdata[0] needs bit 1 or bit 2 set, closure.h cl_C_FindObjects) or
 * the path takes "goto fin" before the loop at all. Since `data` is never
 * advanced inside the buggy while-loop (fuzz_pkcs11.c:512-519 reads the
 * same `data`/to_process every iteration), there is no "safe on a later
 * iteration" case either: it is safe on iteration 1 or never. Six rounds
 * have searched this: widening region 0 offsets 14-15 directly, the
 * offset-12 shift, a definition-preserving get_buffer-call-1 summary
 * reading len1 from fresh input bytes - each made the symbolic run far
 * more expensive (the dominant, repeatable cost is M's bound check on the
 * symbolic memcpy at line 515 itself) and timed out, losing the
 * already-found violation; and a concrete (sensitivity-based) read of the
 * PoC's own buffer over the entire window any valid len1 in [1026,1225]
 * can reach (region 0 offsets ~1042-1282, with len2 forced to 32 since
 * that whole window is 0x20 filler): it holds exactly one marked byte
 * (0xff at offset 1259), reachable only at len1=1209, which pushes
 * len1+len2 to 1241 (>1225) - remaining drops to 1009, 16 bytes short of
 * safe, still an M violation. No configuration in this PoC's own data
 * satisfies "enter the loop safely" and "find a key" at once; this is a
 * verified data constraint of the carried PoC, not only solver cost.
 * Lines 516/518 stay unreached (COV: partial, as the rules allow at the
 * terminal state) rather than keep trading away the confirmed violation
 * for a widening class with no verified path to success. */
__attribute__((weak)) void vp_rr_past(void);
__attribute__((weak)) void vp_rr_past_c(int);
const char vp_rr_names[] = "vpic:499:2:C_Login,vpic:505:6:C_VerifyInit";
static unsigned char *vp_rr_reg[3];
unsigned char *vp_rr_region(int r) { return r >= 0 && r < 3 ? vp_rr_reg[r] : 0; }
static unsigned vp_rr_seq[8];
unsigned long long vp_rr_ret(int c)
{
    unsigned k = vp_rr_seq[c]++;
    switch (c) {
    case 0: switch (k) {  /* vpic:499:2:C_Login */
        case 0: return 0x103ULL;
        } break;
    case 1: switch (k) {  /* vpic:505:6:C_VerifyInit */
        case 0: return 0x0ULL;
        } break;
    }
    if (vp_rr_past_c) vp_rr_past_c(c); else if (vp_rr_past) vp_rr_past();
    return 0;
}
__attribute__((weak)) void vp_rr_mismatch(void);
unsigned vp_rr_mm_n;
unsigned long long vp_rr_mm[8][5];
void vp_rr_arg(int c, int k, unsigned long long v, int n)
{
    unsigned vp_s = vp_rr_seq[c];
    unsigned long long vp_r = 0, vp_m;
    int vp_rn = 0;
    switch (c) {
    case 0: switch (vp_s) {  /* vpic:499:2:C_Login */
        case 0: switch (k) {
            case 0: vp_r = 0x60b0000003b0ULL; vp_rn = 8; break;
            case 1: vp_r = 0x20ULL; vp_rn = 1; break;
            case 2: vp_r = 0x602000000090ULL; vp_rn = 8; break;
            case 3: vp_r = 0x1ULL; vp_rn = 8; break;
            default: return;
            } break;
        default: return;
        } break;
    case 1: switch (vp_s) {  /* vpic:505:6:C_VerifyInit */
        case 0: switch (k) {
            case 0: vp_r = 0x60b0000003b0ULL; vp_rn = 8; break;
            case 1: vp_r = 0x7f381dab19f0ULL; vp_rn = 8; break;
            case 2: vp_r = 0x608000000720ULL; vp_rn = 8; break;
            default: return;
            } break;
        default: return;
        } break;
    default: return;
    }
    if (n > vp_rn) n = vp_rn;
    vp_m = n >= 8 ? ~0ULL : ((1ULL << (8 * n)) - 1);
    if ((v & vp_m) == (vp_r & vp_m)) return;
#ifndef VP_UNDER_KLEE
    if (vp_rr_mm_n < 8) {
        vp_rr_mm[vp_rr_mm_n][0] = (unsigned long long)c; vp_rr_mm[vp_rr_mm_n][1] = (unsigned long long)k;
        vp_rr_mm[vp_rr_mm_n][2] = vp_s; vp_rr_mm[vp_rr_mm_n][3] = v & vp_m; vp_rr_mm[vp_rr_mm_n][4] = vp_r & vp_m;
    }
    vp_rr_mm_n++;
#endif
    if (vp_rr_mismatch) vp_rr_mismatch();
}
static const unsigned vp_rr_count[8] = {1U, 1U, 0U, 0U, 0U, 0U, 0U, 0U};
int vp_rr_left(int c)
{
    return vp_rr_seq[c] < vp_rr_count[c];
}
static const unsigned long vp_rr_size[3] = {2268UL, 8UL, 8UL};
static const unsigned long vp_rr_alloc[3] = {2268UL, 8UL, 8UL};
__attribute__((weak)) void vp_write_check(const void *p, const void *q, unsigned long long n);
__attribute__((weak)) void vp_replay_dropped(void);
static int vp_rr_fits(const void *p, unsigned long off, unsigned long n)
{
    const unsigned char *q = (const unsigned char *)p;
    unsigned r;
    if (vp_write_check) vp_write_check(p, q + off, n);
    for (r = 0; r < 3; r++)
        if (vp_rr_reg[r] && q >= vp_rr_reg[r] && q < vp_rr_reg[r] + vp_rr_size[r]) {
            if (q + off + n <= vp_rr_reg[r] + vp_rr_size[r]) return 1;
            if (r != 0 && q + off + n <= vp_rr_reg[r] + vp_rr_alloc[r]) return 1;
            if (r != 0 && vp_replay_dropped) vp_replay_dropped();
            return 0;
        }
    return 1;
}
void vp_rr_out(int c, int a, void *p)
{
    (void)c; (void)a; (void)p;
    /* neither replayed call writes anything test_verify reads later
     * (C_Login's return is unused on the slice; C_VerifyInit takes no
     * output pointer): the draft had no case for these in vp_rr_out either. */
}

void vp_harness_setup(void)
{
    unsigned char *vp_obj = (unsigned char *)vp_sink_object();
    memcpy(vp_obj, vp_obj_bytes, 2268);
    unsigned char *vp_r1 = (unsigned char *)malloc(8);
    vp_track(vp_r1, 8);
    memcpy(vp_r1, vp_r1_bytes, 8);
    unsigned char *vp_r2 = (unsigned char *)malloc(8);
    vp_track(vp_r2, 8);
    memcpy(vp_r2, vp_r2_bytes, 8);
    /* region 1 (global p11) and region 2 (global context) are dead at F's
     * entry: test_verify never reads p11/context before line 496 overwrites
     * them for real (fuzz_pkcs11_initialize's first lines, now run as real
     * code: `p11 = &pkcs11_function_list_3_0; context = NULL;`), so their
     * carved pre-state (tracked here) is never read; recorded assumption,
     * FAITHFUL-4. */
    vp_rr_reg[0] = (unsigned char *)vp_obj;
    vp_rr_reg[1] = (unsigned char *)vp_r1;
    vp_rr_reg[2] = (unsigned char *)vp_r2;
    memset(vp_rr_seq, 0, sizeof vp_rr_seq);
    vp_track(vp_rr_seq, sizeof vp_rr_seq);
#ifdef VP_UNDER_KLEE
    { void klee_print_expr(const char *, ...); klee_print_expr("vp_cut", 0x100000000UL); klee_print_expr("vp_cut_end", 0x100020000UL); }
#endif
    unsigned char *vp_in = (unsigned char *)vp_input();
    /* region 0 offset 12: the low byte of get_buffer's first length prefix
     * (fuzzer_tool.c/closure.h get_buffer: len = *(uint16_t*)*buf % 256,
     * a power of two, so only this byte matters - sensitivity confirmed
     * offset 12 changes reach while offset 13 does not). */
    if (vp_input_size() > 8) ((unsigned char *)vp_obj)[12] = vp_in[8];
    vp_a0 = (void *)((char *)vp_obj + 1);
    /* argument 1 (size_t size), 8 bytes, low-order first, unsigned: the
     * entry parameter of test_verify (fuzz_pkcs11.c:460); bounded above by
     * vp_pair_bound via vp_object_end (vp_a0's remaining length), so no
     * extra VP_RANGE_PLAN line is needed here. */
    { uint64_t vp_v = (uint64_t)(2267ULL);
      if (vp_input_size() > 0) ((unsigned char *)&vp_v)[0] = vp_in[0];
      if (vp_input_size() > 1) ((unsigned char *)&vp_v)[1] = vp_in[1];
      if (vp_input_size() > 2) ((unsigned char *)&vp_v)[2] = vp_in[2];
      if (vp_input_size() > 3) ((unsigned char *)&vp_v)[3] = vp_in[3];
      if (vp_input_size() > 4) ((unsigned char *)&vp_v)[4] = vp_in[4];
      if (vp_input_size() > 5) ((unsigned char *)&vp_v)[5] = vp_in[5];
      if (vp_input_size() > 6) ((unsigned char *)&vp_v)[6] = vp_in[6];
      if (vp_input_size() > 7) ((unsigned char *)&vp_v)[7] = vp_in[7];
      vp_a1 = (void *)(uintptr_t)vp_v; }
}

__attribute__((weak)) unsigned long vp_object_end(const void *p);
static void vp_pair_bound(const void *p, unsigned long long n)
{
    unsigned long e = vp_object_end ? vp_object_end(p) : 0;
    if (e && e >= (unsigned long)(uintptr_t)p)
        klee_assume(n <= (unsigned long long)(e - (unsigned long)(uintptr_t)p));
}
int vp_harness_call(void)
{
    vp_pair_bound(vp_a0, (unsigned long long)(uintptr_t)vp_a1);   /* vp_domain_rule: length of its pointer */
    test_verify((const unsigned char *)vp_a0, (unsigned long)(uintptr_t)vp_a1);
    return 0;
}
