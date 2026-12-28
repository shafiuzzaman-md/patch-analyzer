/* harness.c */
#include "vp_harness.h"
#include <string.h>
#include <stdlib.h>
#include <stdint.h>

struct pdf_context_s;
struct pdf_dict_s;
struct pdf_name_s;
int pdfi_annot_draw(struct pdf_context_s * a_ctx, struct pdf_dict_s * a_annot, struct pdf_name_s * a_subtype);

#ifndef VP_N
#define VP_N 4
#endif
#define VP_INPUT_LAYOUT VP_INPUT_OWN

/* vp_region_blob vp_obj_bytes /opt/vp/work/synth_arvo42329_N4/agent/region_0.bin */
__asm__(
    ".pushsection .rodata,\"a\",@progbits\n"
    ".globl vp_obj_bytes\n.balign 8\nvp_obj_bytes:\n"
    ".incbin \"/opt/vp/work/synth_arvo42329_N4/agent/region_0.bin\"\n"
    ".popsection\n");
extern const unsigned char vp_obj_bytes[];

static void *vp_a0;
static void *vp_a1;
static void *vp_a2;

/*
 * VP_STUB_PLAN
 * pdfi_annot_check_type: influences=vulnerability; preserves=summary; constraint=source pdf_annot.c:3811; bound=return true; how=pdf_annot.c:3809-3811 ("if (!ctx->args.showannottypes) return true;") short-circuits before any use of subtype, and ctx->args.showannottypes is a concrete field of the carved, fixed ctx object, so on this carve the result is unconditionally the PoC run's recorded true; writes=none (bool return only, gates the branch at line 3860).
 * pdfi_annot_get_NormAP: influences=vulnerability; preserves=summary; constraint=source pdf_annot.c:1594; bound=return code; how=pdf_annot.c:1534-1535 shows the returned code comes from looking up "AP" in the fixed, carved annot dict, unrelated to subtype->length; the PoC run recorded that lookup failing (code 0), reaching pdf_annot.c:1594's "return code;"; writes=*NormAP left NULL, as pdf_annot.c:1532 sets it unconditionally.
 * pdfi_annot_visible: influences=vulnerability; preserves=summary; constraint=source pdf_annot.c:3799; bound=return is_visible; how=pdf_annot.c:3790-3795 shows that when ctx->args.printed is false (the carved, fixed ctx's state), is_visible comes from the dict's "F" flags alone, never touching is_3D/subtype->length; the PoC run recorded is_visible true, reaching pdf_annot.c:3799's "return is_visible;"; writes=none (bool return only, gates the branch at line 3856).
 * pdfi_gsave: influences=vulnerability; preserves=summary; constraint=source pdf_gstate.c:265; bound=return 0; how=pdf_gstate.c:259 calls gs_gsave(ctx->pgs), an external the harness build leaves unresolved and auto-stubs to zero, so pdf_gstate.c:265's "return 0;" is the only reachable return; writes=none (int return only, gates the branch at line 3868 and is forwarded at line 3897).
 * pdfi_name_is: influences=functionality; preserves=summary; constraint=source pdf_misc.c:105-112; writes=none (bool return only, gates the branch at line 3872 that decides whether dispatch_ptr ends the loop with a NULL subtype, reaching the vulnerable memcpy); how=replicate pdf_misc.c:105-112 exactly: len=strlen(name_k) for the k-th annot_dispatch subtype (pdf_annot.c:3720-3750, in call order); compare it with subtype->length (region 0 offset 29344, the symbolic input) and, only if equal, memcmp against subtype->data (region 0 offset 29400, concrete carved bytes) for len bytes; this is a deterministic computation over state, not a klee_assume.
 * vp_subtype_len: influences=none; preserves=real; constraint=none; writes=none; how=a harness-local helper (not a callee of pdfi_annot_draw) that re-reads the already-placed symbolic subtype->length bytes (region 0 offset 29344-29347) so the pdfi_name_is summary above can compare against them; it introduces no new value of its own.
 */

__attribute__((weak)) void vp_rr_past(void);
const char vp_rr_names[] = "pdfi_annot_check_type,pdfi_annot_get_NormAP,pdfi_annot_visible,pdfi_gsave,pdfi_name_is";
static unsigned char *vp_rr_reg[1];
unsigned char *vp_rr_region(int r) { return r >= 0 && r < 1 ? vp_rr_reg[r] : 0; }
static unsigned vp_rr_seq[5];
static int vp_rr_kept(const unsigned char *a)
{
    if (vp_rr_reg[0] && a >= vp_rr_reg[0] + 29344 && a < vp_rr_reg[0] + 29345) return 1;
    if (vp_rr_reg[0] && a >= vp_rr_reg[0] + 29345 && a < vp_rr_reg[0] + 29346) return 1;
    if (vp_rr_reg[0] && a >= vp_rr_reg[0] + 29346 && a < vp_rr_reg[0] + 29347) return 1;
    if (vp_rr_reg[0] && a >= vp_rr_reg[0] + 29347 && a < vp_rr_reg[0] + 29348) return 1;
    return 0;
}
static void vp_rr_put(void *d, const unsigned char *w, unsigned long n)
{
    unsigned char *q = (unsigned char *)d;
    for (unsigned long i = 0; i < n; i++) if (!vp_rr_kept(q + i)) q[i] = w[i];
}
static uint32_t vp_subtype_len(void)
{
    uint32_t n = 0;
    if (vp_rr_reg[0]) memcpy(&n, vp_rr_reg[0] + 29344, 4);
    return n;
}
static unsigned long long vprr__pdfi_annot_check_type(void)
{
#ifdef VP_UNDER_KLEE
    unsigned char r;
    klee_make_symbolic(&r, 1, "pdfi_annot_check_type_r");
    klee_assume(r == 1);
    return (unsigned long long)r;
#else
    return 0x1ULL;
#endif
}
static unsigned long long vprr__pdfi_annot_get_NormAP(void)
{
#ifdef VP_UNDER_KLEE
    int r;
    klee_make_symbolic(&r, sizeof r, "pdfi_annot_get_NormAP_r");
    klee_assume(r == 0);
    return (unsigned long long)(long long)r;
#else
    return 0x0ULL;
#endif
}
static unsigned long long vprr__pdfi_annot_visible(void)
{
#ifdef VP_UNDER_KLEE
    unsigned char r;
    klee_make_symbolic(&r, 1, "pdfi_annot_visible_r");
    klee_assume(r == 1);
    return (unsigned long long)r;
#else
    return 0x1ULL;
#endif
}
static unsigned long long vprr__pdfi_gsave(void)
{
#ifdef VP_UNDER_KLEE
    int r;
    klee_make_symbolic(&r, sizeof r, "pdfi_gsave_r");
    klee_assume(r == 0);
    return (unsigned long long)(long long)r;
#else
    return 0ULL;
#endif
}
unsigned long long vp_rr_ret(int c)
{
    unsigned k = vp_rr_seq[c]++;
    switch (c) {
    case 0: switch (k) { case 0: return vprr__pdfi_annot_check_type(); } break;
    case 1: switch (k) { case 0: return vprr__pdfi_annot_get_NormAP(); } break;
    case 2: switch (k) { case 0: return vprr__pdfi_annot_visible(); } break;
    case 3: switch (k) { case 0: return vprr__pdfi_gsave(); } break;
    case 4: {
        static const char *const vp_pn_names[28] = {
            "Text","Link","FreeText","Line","Square","Circle","Polygon","PolyLine",
            "Highlight","Underline","Squiggly","StrikeOut","Caret","Stamp","Ink","Popup",
            "FileAttachment","Sound","Movie","Screen","Widget","PrinterMark","TrapNet",
            "Watermark","3D","Redact","Projection","RichMedia"
        };
        if (k < 28) {
            const char *s = vp_pn_names[k];
            unsigned long slen = strlen(s);
            if (vp_rr_reg[0]) {
                uint32_t n_length = vp_subtype_len();
                if ((unsigned long)n_length == slen &&
                    memcmp(vp_rr_reg[0] + 29400, s, slen) == 0)
                    return 1ULL;
            }
            return 0ULL;
        }
        } break;
    }
    if (vp_rr_past) vp_rr_past();
#ifdef VP_UNDER_KLEE
    { unsigned char vp_pc = (unsigned char)(c + 2), vp_past;
      klee_make_symbolic(&vp_past, 1, "vp_past"); klee_assume(vp_past == vp_pc); }
#endif
    return 0;
}
static const unsigned vp_rr_count[5] = {1U, 1U, 1U, 1U, 28U};
int vp_rr_left(int c)
{
    return vp_rr_seq[c] < vp_rr_count[c];
}
static const unsigned long vp_rr_size[1] = {65584UL};
static const unsigned long vp_rr_alloc[1] = {65584UL};
__attribute__((weak)) void vp_write_check(const void *p, const void *q, unsigned long long n);
__attribute__((weak)) void vp_replay_dropped(void);
static int vp_rr_fits(const void *p, unsigned long off, unsigned long n)
{
    const unsigned char *q = (const unsigned char *)p;
    unsigned r;
    if (vp_write_check) vp_write_check(p, q + off, n);
    for (r = 0; r < 1; r++)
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
    unsigned k = vp_rr_seq[c];
    if (!p) return;
    switch (c) {
    case 1: switch (k) {
        case 0: if (a == 2 && vp_rr_fits(p, 0, 8)) { static const unsigned char w[] = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}; vp_rr_put((char *)p + 0, w, 7); ((char *)p)[7] = 0; } break;
        } break;
    }
}

void vp_harness_setup(void)
{
    (void)vp_sink_object();
    unsigned char *vp_obj = (unsigned char *)malloc(65584);
    vp_track(vp_obj, 65584);
    memcpy(vp_obj, vp_obj_bytes, 65584);
    vp_rr_reg[0] = (unsigned char *)vp_obj;
    memset(vp_rr_seq, 0, sizeof vp_rr_seq);
    vp_track(vp_rr_seq, sizeof vp_rr_seq);
    *(void **)((char *)vp_obj + 104) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 624) = (char *)vp_obj + 20824;
    *(void **)((char *)vp_obj + 3912) = (char *)vp_obj + 16760;
    *(void **)((char *)vp_obj + 3944) = (char *)vp_obj + 61240;
    *(void **)((char *)vp_obj + 3984) = (char *)vp_obj + 16440;
    *(void **)((char *)vp_obj + 4032) = (char *)vp_obj + 19896;
    *(void **)((char *)vp_obj + 4048) = (char *)vp_obj + 40696;
    *(void **)((char *)vp_obj + 4064) = (char *)vp_obj + 20280;
    *(void **)((char *)vp_obj + 4080) = (char *)vp_obj + 40472;
    *(void **)((char *)vp_obj + 4120) = (char *)vp_obj + 26840;
    *(void **)((char *)vp_obj + 4128) = (char *)vp_obj + 26840;
    *(void **)((char *)vp_obj + 4136) = (char *)vp_obj + 27608;
    *(void **)((char *)vp_obj + 4152) = (char *)vp_obj + 40408;
    *(void **)((char *)vp_obj + 4160) = (char *)vp_obj + 21048;
    *(void **)((char *)vp_obj + 4264) = (char *)vp_obj + 15096;
    *(void **)((char *)vp_obj + 4296) = (char *)vp_obj + 15032;
    *(void **)((char *)vp_obj + 4416) = (char *)vp_obj + 61560;
    *(void **)((char *)vp_obj + 4712) = (char *)vp_obj + 10872;
    *(void **)((char *)vp_obj + 4720) = (char *)vp_obj + 10488;
    *(void **)((char *)vp_obj + 4728) = (char *)vp_obj + 11032;
    *(void **)((char *)vp_obj + 4752) = (char *)vp_obj + 11128;
    *(void **)((char *)vp_obj + 5728) = (char *)vp_obj + 10040;
    *(void **)((char *)vp_obj + 5736) = (char *)vp_obj + 10264;
    *(void **)((char *)vp_obj + 6032) = (char *)vp_obj + 61624;
    *(void **)((char *)vp_obj + 6128) = (char *)vp_obj + 63736;
    *(void **)((char *)vp_obj + 6136) = (char *)vp_obj + 63896;
    *(void **)((char *)vp_obj + 6152) = (char *)vp_obj + 11320;
    *(void **)((char *)vp_obj + 6176) = (char *)vp_obj + 63896;
    *(void **)((char *)vp_obj + 6272) = (char *)vp_obj + 60184;
    *(void **)((char *)vp_obj + 6280) = (char *)vp_obj + 64248;
    *(void **)((char *)vp_obj + 6288) = (char *)vp_obj + 64888;
    *(void **)((char *)vp_obj + 6304) = (char *)vp_obj + 60728;
    *(void **)((char *)vp_obj + 6312) = (char *)vp_obj + 64568;
    *(void **)((char *)vp_obj + 6320) = (char *)vp_obj + 14264;
    *(void **)((char *)vp_obj + 6424) = (char *)vp_obj + 11928;
    *(void **)((char *)vp_obj + 6576) = (char *)vp_obj + 6680;
    *(void **)((char *)vp_obj + 6832) = (char *)vp_obj + 7288;
    *(void **)((char *)vp_obj + 7048) = (char *)vp_obj + 7128;
    *(void **)((char *)vp_obj + 10488) = (char *)vp_obj + 60408;
    *(void **)((char *)vp_obj + 10536) = (char *)vp_obj + 10616;
    *(void **)((char *)vp_obj + 10552) = (char *)vp_obj + 10712;
    *(void **)((char *)vp_obj + 10880) = (char *)vp_obj + 30968;
    *(void **)((char *)vp_obj + 10888) = (char *)vp_obj + 34072;
    *(void **)((char *)vp_obj + 10896) = (char *)vp_obj + 37304;
    *(void **)((char *)vp_obj + 10904) = (char *)vp_obj + 37880;
    *(void **)((char *)vp_obj + 11376) = (char *)vp_obj + 11832;
    *(void **)((char *)vp_obj + 11592) = (char *)vp_obj + 11672;
    *(void **)((char *)vp_obj + 13104) = (char *)vp_obj + 13880;
    *(void **)((char *)vp_obj + 13824) = (char *)vp_obj + 14104;
    *(void **)((char *)vp_obj + 13880) = (char *)vp_obj + 57176;
    *(void **)((char *)vp_obj + 14968) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 16760) = (char *)vp_obj + 61048;
    *(void **)((char *)vp_obj + 16840) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 17128) = (char *)vp_obj + 47648;
    *(void **)((char *)vp_obj + 26840) = (char *)vp_obj + 47648;
    *(void **)((char *)vp_obj + 26872) = (char *)vp_obj + 29304;
    *(void **)((char *)vp_obj + 29352) = (char *)vp_obj + 29400;
    unsigned char *vp_in = (unsigned char *)vp_input();
    if (vp_input_size() > 0) ((unsigned char *)vp_obj)[29344] = vp_in[0];
    if (vp_input_size() > 1) ((unsigned char *)vp_obj)[29345] = vp_in[1];
    if (vp_input_size() > 2) ((unsigned char *)vp_obj)[29346] = vp_in[2];
    if (vp_input_size() > 3) ((unsigned char *)vp_obj)[29347] = vp_in[3];
    vp_a0 = (void *)((char *)vp_obj + 88);
    vp_a1 = (void *)((char *)vp_obj + 47648);
    vp_a2 = (void *)((char *)vp_obj + 29304);
}

int vp_harness_call(void)
{
    return (int)(intptr_t)(pdfi_annot_draw((struct pdf_context_s *)vp_a0, (struct pdf_dict_s *)vp_a1, (struct pdf_name_s *)vp_a2));
}
