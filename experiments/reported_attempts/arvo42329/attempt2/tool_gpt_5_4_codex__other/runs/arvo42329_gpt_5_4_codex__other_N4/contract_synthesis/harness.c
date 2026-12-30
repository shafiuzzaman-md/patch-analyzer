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
 * pdfi_annot_check_type: influences=vulnerability; preserves=summary; constraint=definition pdf_annot.c:3805-3823; how=a symbolic boolean stands for pdf_annot.c:3810's "!ctx->args.showannottypes"; when true it takes pdf_annot.c:3811's "return true;" (the PoC run's recorded path); when false (off the PoC's path) a second symbolic boolean stands for the loop's eventual pdf_annot.c:3818/3822 result, free; no klee_assume is used; writes=none (bool return only, gates the branch at line 3860).
 * pdfi_annot_get_NormAP: influences=vulnerability; preserves=summary; constraint=definition pdf_annot.c:1524-1595; how=a symbolic boolean stands for the carve's own fixed outcome of pdf_annot.c:1534's "code = pdfi_dict_knownget_type(...)" and pdf_annot.c:1535's "if (code <= 0) goto exit;"; when true it returns that same code's recorded value (0, the PoC run's recorded path); when false (off the PoC's path) a second symbolic int stands for the remaining lookups' eventual return, free; no klee_assume is used; writes=*NormAP left NULL on the PoC's own branch, as pdf_annot.c:1532 sets it unconditionally.
 * pdfi_annot_visible: influences=vulnerability; preserves=summary; constraint=definition pdf_annot.c:3771-3800; how=a symbolic boolean stands for the carve's own fixed combination of pdf_annot.c:3785's hidden test, pdf_annot.c:3790's ctx->args.printed, and pdf_annot.c:3792/3795's remaining flag tests; when true it takes pdf_annot.c:3799's "return is_visible;" with is_visible==true (the PoC run's recorded path); when false (off the PoC's path) a second symbolic boolean stands for the definition's other reachable is_visible value, free; no klee_assume is used; writes=none (bool return only, gates the branch at line 3856).
 * pdfi_gsave: influences=vulnerability; preserves=summary; constraint=definition pdf_gstate.c:255-267; how=a symbolic boolean stands for the carve's own fixed outcome of pdf_gstate.c:259's "code = gs_gsave(ctx->pgs);" and pdf_gstate.c:261's "if(code < 0) return code;"; when true (code>=0, the only reachable path since gs_gsave is auto-stubbed to zero by the harness build) it returns that literal 0 at pdf_gstate.c:265, the PoC run's recorded path; when false (off the PoC's path) a second symbolic int stands for the negated-code return at line 261, free; no klee_assume is used; this same summary answers every call to pdfi_gsave pdfi_annot_draw's run makes, including a second call made from inside pdfi_annot_draw_Text (real code, on the slice's annot_dispatch loop) on paths off the vulnerable access, since the real pdfi_gsave is called afresh each time and nothing ties separate calls together; writes=none (int return only, gates the branch at line 3868 and is forwarded at line 3897).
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
/* constraint=definition pdf_annot.c:3805-3823 */
static unsigned long long vprr__pdfi_annot_check_type(void)
{
#ifdef VP_UNDER_KLEE
    unsigned char no_list;
    klee_make_symbolic(&no_list, 1, "pdfi_annot_check_type_no_list");
    if (no_list)
        return 1ULL;
    else {
        unsigned char r2;
        klee_make_symbolic(&r2, 1, "pdfi_annot_check_type_r2");
        return (unsigned long long)(r2 & 1);
    }
#else
    return 0x1ULL;
#endif
}
/* constraint=definition pdf_annot.c:1524-1595 */
static unsigned long long vprr__pdfi_annot_get_NormAP(void)
{
#ifdef VP_UNDER_KLEE
    unsigned char match;
    klee_make_symbolic(&match, 1, "pdfi_annot_get_NormAP_match");
    if (match)
        return 0ULL;
    else {
        int r2;
        klee_make_symbolic(&r2, sizeof r2, "pdfi_annot_get_NormAP_r2");
        return (unsigned long long)(long long)r2;
    }
#else
    return 0x0ULL;
#endif
}
/* constraint=definition pdf_annot.c:3771-3800 */
static unsigned long long vprr__pdfi_annot_visible(void)
{
#ifdef VP_UNDER_KLEE
    unsigned char match;
    klee_make_symbolic(&match, 1, "pdfi_annot_visible_match");
    if (match)
        return 1ULL;
    else {
        unsigned char r2;
        klee_make_symbolic(&r2, 1, "pdfi_annot_visible_r2");
        return (unsigned long long)(r2 & 1);
    }
#else
    return 0x1ULL;
#endif
}
/* constraint=definition pdf_gstate.c:255-267 */
static unsigned long long vprr__pdfi_gsave(void)
{
#ifdef VP_UNDER_KLEE
    unsigned char match;
    klee_make_symbolic(&match, 1, "pdfi_gsave_match");
    if (match)
        return 0ULL;
    else {
        int r2;
        klee_make_symbolic(&r2, sizeof r2, "pdfi_gsave_r2");
        return (unsigned long long)(long long)r2;
    }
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
    case 3: return vprr__pdfi_gsave();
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
static const unsigned vp_rr_count[5] = {1U, 1U, 1U, 1000000U, 28U};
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
    *(void **)((char *)vp_obj + 4896) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 4912) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 4920) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 4928) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 4936) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 4944) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 4952) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 4960) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 4968) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 4976) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 4984) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 4992) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 5000) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 5008) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 5016) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 5024) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 5032) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 5040) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 5048) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 5056) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 5064) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 5072) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 5080) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 5088) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 5096) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 5104) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 5112) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 5120) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 5128) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 5136) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 5144) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 5152) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 5160) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 5168) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 5176) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 5184) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 5192) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 5200) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 5208) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 5216) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 5224) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 5232) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 5240) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 5248) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 5256) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 5264) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 5272) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 5280) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 5288) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 5296) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 5304) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 5312) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 5320) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 5328) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 5336) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 5344) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 5352) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 5360) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 5368) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 5376) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 5384) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 5392) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 5400) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 5408) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 5416) = (char *)vp_obj + 9432;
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
    *(void **)((char *)vp_obj + 15096) = (char *)vp_obj + 15352;
    *(void **)((char *)vp_obj + 15112) = (char *)vp_obj + 15416;
    *(void **)((char *)vp_obj + 15128) = (char *)vp_obj + 15480;
    *(void **)((char *)vp_obj + 15144) = (char *)vp_obj + 15576;
    *(void **)((char *)vp_obj + 15160) = (char *)vp_obj + 15672;
    *(void **)((char *)vp_obj + 15176) = (char *)vp_obj + 15768;
    *(void **)((char *)vp_obj + 15192) = (char *)vp_obj + 15864;
    *(void **)((char *)vp_obj + 15208) = (char *)vp_obj + 15960;
    *(void **)((char *)vp_obj + 15224) = (char *)vp_obj + 16056;
    *(void **)((char *)vp_obj + 15240) = (char *)vp_obj + 16152;
    *(void **)((char *)vp_obj + 15256) = (char *)vp_obj + 16216;
    *(void **)((char *)vp_obj + 15272) = (char *)vp_obj + 16280;
    *(void **)((char *)vp_obj + 15288) = (char *)vp_obj + 16376;
    *(void **)((char *)vp_obj + 16760) = (char *)vp_obj + 61048;
    *(void **)((char *)vp_obj + 16840) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 16872) = (char *)vp_obj + 16920;
    *(void **)((char *)vp_obj + 16984) = (char *)vp_obj + 19416;
    *(void **)((char *)vp_obj + 16992) = (char *)vp_obj + 16824;
    *(void **)((char *)vp_obj + 17048) = (char *)vp_obj + 20824;
    *(void **)((char *)vp_obj + 17056) = (char *)vp_obj + 19416;
    *(void **)((char *)vp_obj + 17112) = (char *)vp_obj + 21048;
    *(void **)((char *)vp_obj + 17120) = (char *)vp_obj + 40408;
    *(void **)((char *)vp_obj + 17128) = (char *)vp_obj + 47648;
    *(void **)((char *)vp_obj + 17192) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 17248) = (char *)vp_obj + 17656;
    *(void **)((char *)vp_obj + 17320) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 17352) = (char *)vp_obj + 17400;
    *(void **)((char *)vp_obj + 17416) = (char *)vp_obj + 17688;
    *(void **)((char *)vp_obj + 17544) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 17576) = (char *)vp_obj + 17624;
    *(void **)((char *)vp_obj + 17704) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 17736) = (char *)vp_obj + 18616;
    *(void **)((char *)vp_obj + 17800) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 17896) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 17992) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 18088) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 18184) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 18216) = (char *)vp_obj + 18264;
    *(void **)((char *)vp_obj + 18264) = (char *)vp_obj + 17784;
    *(void **)((char *)vp_obj + 18272) = (char *)vp_obj + 17880;
    *(void **)((char *)vp_obj + 18280) = (char *)vp_obj + 17976;
    *(void **)((char *)vp_obj + 18288) = (char *)vp_obj + 18072;
    *(void **)((char *)vp_obj + 18400) = (char *)vp_obj + 18744;
    *(void **)((char *)vp_obj + 18472) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 18528) = (char *)vp_obj + 18744;
    *(void **)((char *)vp_obj + 18568) = (char *)vp_obj + 18776;
    *(void **)((char *)vp_obj + 18696) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 18728) = (char *)vp_obj + 21112;
    *(void **)((char *)vp_obj + 18776) = (char *)vp_obj + 47648;
    *(void **)((char *)vp_obj + 18784) = (char *)vp_obj + 40536;
    *(void **)((char *)vp_obj + 18792) = (char *)vp_obj + 60952;
    *(void **)((char *)vp_obj + 18800) = (char *)vp_obj + 20472;
    *(void **)((char *)vp_obj + 18856) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 18888) = (char *)vp_obj + 18936;
    *(void **)((char *)vp_obj + 18952) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 19016) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 19048) = (char *)vp_obj + 19096;
    *(void **)((char *)vp_obj + 19056) = (char *)vp_obj + 27608;
    *(void **)((char *)vp_obj + 19160) = (char *)vp_obj + 40856;
    *(void **)((char *)vp_obj + 19168) = (char *)vp_obj + 19000;
    *(void **)((char *)vp_obj + 19224) = (char *)vp_obj + 18840;
    *(void **)((char *)vp_obj + 19232) = (char *)vp_obj + 20280;
    *(void **)((char *)vp_obj + 19240) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 19304) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 19344) = (char *)vp_obj + 16984;
    *(void **)((char *)vp_obj + 19352) = (char *)vp_obj + 17048;
    *(void **)((char *)vp_obj + 19432) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 19464) = (char *)vp_obj + 19512;
    *(void **)((char *)vp_obj + 19656) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 19688) = (char *)vp_obj + 19736;
    *(void **)((char *)vp_obj + 19744) = (char *)vp_obj + 19480;
    *(void **)((char *)vp_obj + 19816) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 19848) = (char *)vp_obj + 17464;
    *(void **)((char *)vp_obj + 19912) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 19944) = (char *)vp_obj + 41024;
    *(void **)((char *)vp_obj + 19960) = (char *)vp_obj + 18296;
    *(void **)((char *)vp_obj + 19968) = (char *)vp_obj + 21400;
    *(void **)((char *)vp_obj + 19976) = (char *)vp_obj + 47840;
    *(void **)((char *)vp_obj + 20008) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 20136) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 20168) = (char *)vp_obj + 20216;
    *(void **)((char *)vp_obj + 20216) = (char *)vp_obj + 19288;
    *(void **)((char *)vp_obj + 20232) = (char *)vp_obj + 20280;
    *(void **)((char *)vp_obj + 20296) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 20336) = (char *)vp_obj + 30328;
    *(void **)((char *)vp_obj + 20344) = (char *)vp_obj + 20408;
    *(void **)((char *)vp_obj + 20408) = (char *)vp_obj + 30584;
    *(void **)((char *)vp_obj + 20416) = (char *)vp_obj + 30136;
    *(void **)((char *)vp_obj + 20424) = (char *)vp_obj + 20120;
    *(void **)((char *)vp_obj + 20488) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 20544) = (char *)vp_obj + 41248;
    *(void **)((char *)vp_obj + 20584) = (char *)vp_obj + 19960;
    *(void **)((char *)vp_obj + 20592) = (char *)vp_obj + 27608;
    *(void **)((char *)vp_obj + 20616) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 20744) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 20776) = (char *)vp_obj + 18776;
    *(void **)((char *)vp_obj + 20840) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 20880) = (char *)vp_obj + 20952;
    *(void **)((char *)vp_obj + 20888) = (char *)vp_obj + 21336;
    *(void **)((char *)vp_obj + 20952) = (char *)vp_obj + 19640;
    *(void **)((char *)vp_obj + 20960) = (char *)vp_obj + 17528;
    *(void **)((char *)vp_obj + 20968) = (char *)vp_obj + 17304;
    *(void **)((char *)vp_obj + 20976) = (char *)vp_obj + 17688;
    *(void **)((char *)vp_obj + 20984) = (char *)vp_obj + 18680;
    *(void **)((char *)vp_obj + 21056) = (char *)vp_obj + 17112;
    *(void **)((char *)vp_obj + 21064) = (char *)vp_obj + 20824;
    *(void **)((char *)vp_obj + 21192) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 21224) = (char *)vp_obj + 21272;
    *(void **)((char *)vp_obj + 21288) = (char *)vp_obj + 22008;
    *(void **)((char *)vp_obj + 21336) = (char *)vp_obj + 19800;
    *(void **)((char *)vp_obj + 21344) = (char *)vp_obj + 17176;
    *(void **)((char *)vp_obj + 21352) = (char *)vp_obj + 18168;
    *(void **)((char *)vp_obj + 21360) = (char *)vp_obj + 20728;
    *(void **)((char *)vp_obj + 21368) = (char *)vp_obj + 21176;
    *(void **)((char *)vp_obj + 21400) = (char *)vp_obj + 20568;
    *(void **)((char *)vp_obj + 21408) = (char *)vp_obj + 27608;
    *(void **)((char *)vp_obj + 21424) = (char *)vp_obj + 48200;
    *(void **)((char *)vp_obj + 22600) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 22696) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 22792) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 22888) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 22984) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 23080) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 23176) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 23272) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 23368) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 23464) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 23528) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 23560) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 23624) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 23656) = (char *)vp_obj + 23704;
    *(void **)((char *)vp_obj + 23752) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 23816) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 23848) = (char *)vp_obj + 23896;
    *(void **)((char *)vp_obj + 23976) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 24008) = (char *)vp_obj + 24056;
    *(void **)((char *)vp_obj + 24072) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 24136) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 24168) = (char *)vp_obj + 47328;
    *(void **)((char *)vp_obj + 24232) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 24264) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 24328) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 24360) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 24424) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 24456) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 24520) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 24552) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 24616) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 24648) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 24712) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 24744) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 24808) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 24840) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 24904) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 24936) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 25000) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 25032) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 25096) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 25128) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 25192) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 25224) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 25288) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 25320) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 25384) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 25416) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 25480) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 25512) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 25576) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 25608) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 25672) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 25704) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 25768) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 25800) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 25864) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 25896) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 25960) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 25992) = (char *)vp_obj + 26040;
    *(void **)((char *)vp_obj + 26056) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 26088) = (char *)vp_obj + 29912;
    *(void **)((char *)vp_obj + 26096) = (char *)vp_obj + 30008;
    *(void **)((char *)vp_obj + 26152) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 26184) = (char *)vp_obj + 20088;
    *(void **)((char *)vp_obj + 26192) = (char *)vp_obj + 20184;
    *(void **)((char *)vp_obj + 26248) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 26280) = (char *)vp_obj + 21240;
    *(void **)((char *)vp_obj + 26288) = (char *)vp_obj + 21336;
    *(void **)((char *)vp_obj + 26344) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 26376) = (char *)vp_obj + 22392;
    *(void **)((char *)vp_obj + 26384) = (char *)vp_obj + 22488;
    *(void **)((char *)vp_obj + 26440) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 26472) = (char *)vp_obj + 23544;
    *(void **)((char *)vp_obj + 26480) = (char *)vp_obj + 23640;
    *(void **)((char *)vp_obj + 26536) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 26568) = (char *)vp_obj + 24696;
    *(void **)((char *)vp_obj + 26576) = (char *)vp_obj + 24792;
    *(void **)((char *)vp_obj + 26632) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 26664) = (char *)vp_obj + 25848;
    *(void **)((char *)vp_obj + 26728) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 26784) = (char *)vp_obj + 41472;
    *(void **)((char *)vp_obj + 26792) = (char *)vp_obj + 41568;
    *(void **)((char *)vp_obj + 26840) = (char *)vp_obj + 47648;
    *(void **)((char *)vp_obj + 26848) = (char *)vp_obj + 28568;
    *(void **)((char *)vp_obj + 26856) = (char *)vp_obj + 29048;
    *(void **)((char *)vp_obj + 26864) = (char *)vp_obj + 29144;
    *(void **)((char *)vp_obj + 26872) = (char *)vp_obj + 29304;
    *(void **)((char *)vp_obj + 26880) = (char *)vp_obj + 29560;
    *(void **)((char *)vp_obj + 26888) = (char *)vp_obj + 29912;
    *(void **)((char *)vp_obj + 26896) = (char *)vp_obj + 28664;
    *(void **)((char *)vp_obj + 26904) = (char *)vp_obj + 23800;
    *(void **)((char *)vp_obj + 26912) = (char *)vp_obj + 23960;
    *(void **)((char *)vp_obj + 26920) = (char *)vp_obj + 23512;
    *(void **)((char *)vp_obj + 26928) = (char *)vp_obj + 23608;
    *(void **)((char *)vp_obj + 26936) = (char *)vp_obj + 46272;
    *(void **)((char *)vp_obj + 26944) = (char *)vp_obj + 24120;
    *(void **)((char *)vp_obj + 26952) = (char *)vp_obj + 47488;
    *(void **)((char *)vp_obj + 26960) = (char *)vp_obj + 47040;
    *(void **)((char *)vp_obj + 26968) = (char *)vp_obj + 48000;
    *(void **)((char *)vp_obj + 26976) = (char *)vp_obj + 47392;
    *(void **)((char *)vp_obj + 26984) = (char *)vp_obj + 24696;
    *(void **)((char *)vp_obj + 26992) = (char *)vp_obj + 24792;
    *(void **)((char *)vp_obj + 27000) = (char *)vp_obj + 24888;
    *(void **)((char *)vp_obj + 27008) = (char *)vp_obj + 24984;
    *(void **)((char *)vp_obj + 27016) = (char *)vp_obj + 25080;
    *(void **)((char *)vp_obj + 27024) = (char *)vp_obj + 25176;
    *(void **)((char *)vp_obj + 27032) = (char *)vp_obj + 25272;
    *(void **)((char *)vp_obj + 27040) = (char *)vp_obj + 25368;
    *(void **)((char *)vp_obj + 27048) = (char *)vp_obj + 25464;
    *(void **)((char *)vp_obj + 27056) = (char *)vp_obj + 25560;
    *(void **)((char *)vp_obj + 27064) = (char *)vp_obj + 25656;
    *(void **)((char *)vp_obj + 27072) = (char *)vp_obj + 25752;
    *(void **)((char *)vp_obj + 27080) = (char *)vp_obj + 25848;
    *(void **)((char *)vp_obj + 27088) = (char *)vp_obj + 25944;
    *(void **)((char *)vp_obj + 27096) = (char *)vp_obj + 26040;
    *(void **)((char *)vp_obj + 27104) = (char *)vp_obj + 26136;
    *(void **)((char *)vp_obj + 27112) = (char *)vp_obj + 26232;
    *(void **)((char *)vp_obj + 27120) = (char *)vp_obj + 26328;
    *(void **)((char *)vp_obj + 27128) = (char *)vp_obj + 26424;
    *(void **)((char *)vp_obj + 27136) = (char *)vp_obj + 26520;
    *(void **)((char *)vp_obj + 27144) = (char *)vp_obj + 26616;
    *(void **)((char *)vp_obj + 27152) = (char *)vp_obj + 26712;
    *(void **)((char *)vp_obj + 27160) = (char *)vp_obj + 41280;
    *(void **)((char *)vp_obj + 27168) = (char *)vp_obj + 41376;
    *(void **)((char *)vp_obj + 27176) = (char *)vp_obj + 41472;
    *(void **)((char *)vp_obj + 27184) = (char *)vp_obj + 41568;
    *(void **)((char *)vp_obj + 27192) = (char *)vp_obj + 41664;
    *(void **)((char *)vp_obj + 27200) = (char *)vp_obj + 41760;
    *(void **)((char *)vp_obj + 27208) = (char *)vp_obj + 41856;
    *(void **)((char *)vp_obj + 27216) = (char *)vp_obj + 41952;
    *(void **)((char *)vp_obj + 27224) = (char *)vp_obj + 42048;
    *(void **)((char *)vp_obj + 27232) = (char *)vp_obj + 42144;
    *(void **)((char *)vp_obj + 27240) = (char *)vp_obj + 42240;
    *(void **)((char *)vp_obj + 27248) = (char *)vp_obj + 42336;
    *(void **)((char *)vp_obj + 27256) = (char *)vp_obj + 42432;
    *(void **)((char *)vp_obj + 27264) = (char *)vp_obj + 42528;
    *(void **)((char *)vp_obj + 27272) = (char *)vp_obj + 42624;
    *(void **)((char *)vp_obj + 27280) = (char *)vp_obj + 42720;
    *(void **)((char *)vp_obj + 27288) = (char *)vp_obj + 42816;
    *(void **)((char *)vp_obj + 27296) = (char *)vp_obj + 42912;
    *(void **)((char *)vp_obj + 27304) = (char *)vp_obj + 43008;
    *(void **)((char *)vp_obj + 27312) = (char *)vp_obj + 43104;
    *(void **)((char *)vp_obj + 27320) = (char *)vp_obj + 43200;
    *(void **)((char *)vp_obj + 27328) = (char *)vp_obj + 43296;
    *(void **)((char *)vp_obj + 27336) = (char *)vp_obj + 43392;
    *(void **)((char *)vp_obj + 27344) = (char *)vp_obj + 43488;
    *(void **)((char *)vp_obj + 27352) = (char *)vp_obj + 43584;
    *(void **)((char *)vp_obj + 27360) = (char *)vp_obj + 43680;
    *(void **)((char *)vp_obj + 27368) = (char *)vp_obj + 43776;
    *(void **)((char *)vp_obj + 27376) = (char *)vp_obj + 43872;
    *(void **)((char *)vp_obj + 27384) = (char *)vp_obj + 43968;
    *(void **)((char *)vp_obj + 27392) = (char *)vp_obj + 44064;
    *(void **)((char *)vp_obj + 27400) = (char *)vp_obj + 44160;
    *(void **)((char *)vp_obj + 27408) = (char *)vp_obj + 44256;
    *(void **)((char *)vp_obj + 27416) = (char *)vp_obj + 44352;
    *(void **)((char *)vp_obj + 27424) = (char *)vp_obj + 44448;
    *(void **)((char *)vp_obj + 27432) = (char *)vp_obj + 44544;
    *(void **)((char *)vp_obj + 27440) = (char *)vp_obj + 44640;
    *(void **)((char *)vp_obj + 27448) = (char *)vp_obj + 44736;
    *(void **)((char *)vp_obj + 27456) = (char *)vp_obj + 44832;
    *(void **)((char *)vp_obj + 27464) = (char *)vp_obj + 44928;
    *(void **)((char *)vp_obj + 27472) = (char *)vp_obj + 45024;
    *(void **)((char *)vp_obj + 27480) = (char *)vp_obj + 45120;
    *(void **)((char *)vp_obj + 27488) = (char *)vp_obj + 45216;
    *(void **)((char *)vp_obj + 27496) = (char *)vp_obj + 45312;
    *(void **)((char *)vp_obj + 27504) = (char *)vp_obj + 45408;
    *(void **)((char *)vp_obj + 27512) = (char *)vp_obj + 45504;
    *(void **)((char *)vp_obj + 27520) = (char *)vp_obj + 45600;
    *(void **)((char *)vp_obj + 27528) = (char *)vp_obj + 45696;
    *(void **)((char *)vp_obj + 27536) = (char *)vp_obj + 45792;
    *(void **)((char *)vp_obj + 27544) = (char *)vp_obj + 45888;
    *(void **)((char *)vp_obj + 27552) = (char *)vp_obj + 45984;
    *(void **)((char *)vp_obj + 27560) = (char *)vp_obj + 46080;
    *(void **)((char *)vp_obj + 27568) = (char *)vp_obj + 46176;
    *(void **)((char *)vp_obj + 27576) = (char *)vp_obj + 25656;
    *(void **)((char *)vp_obj + 27584) = (char *)vp_obj + 25752;
    *(void **)((char *)vp_obj + 27592) = (char *)vp_obj + 25848;
    *(void **)((char *)vp_obj + 27616) = (char *)vp_obj + 47840;
    *(void **)((char *)vp_obj + 27624) = (char *)vp_obj + 18296;
    *(void **)((char *)vp_obj + 27632) = (char *)vp_obj + 21400;
    *(void **)((char *)vp_obj + 27760) = (char *)vp_obj + 17112;
    *(void **)((char *)vp_obj + 28096) = (char *)vp_obj + 27832;
    *(void **)((char *)vp_obj + 28264) = (char *)vp_obj + 27832;
    *(void **)((char *)vp_obj + 28544) = (char *)vp_obj + 47840;
    *(void **)((char *)vp_obj + 28552) = (char *)vp_obj + 47840;
    *(void **)((char *)vp_obj + 28584) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 28616) = (char *)vp_obj + 47872;
    *(void **)((char *)vp_obj + 28680) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 28712) = (char *)vp_obj + 30072;
    *(void **)((char *)vp_obj + 28776) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 28872) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 28968) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 29000) = (char *)vp_obj + 19576;
    *(void **)((char *)vp_obj + 29064) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 29096) = (char *)vp_obj + 40632;
    *(void **)((char *)vp_obj + 29160) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 29192) = (char *)vp_obj + 29240;
    *(void **)((char *)vp_obj + 29256) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 29320) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 29352) = (char *)vp_obj + 29400;
    *(void **)((char *)vp_obj + 29576) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 29608) = (char *)vp_obj + 29656;
    *(void **)((char *)vp_obj + 29672) = (char *)vp_obj + 29720;
    *(void **)((char *)vp_obj + 29736) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 29832) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 29928) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 29960) = (char *)vp_obj + 30008;
    *(void **)((char *)vp_obj + 30008) = (char *)vp_obj + 28760;
    *(void **)((char *)vp_obj + 30016) = (char *)vp_obj + 28856;
    *(void **)((char *)vp_obj + 30024) = (char *)vp_obj + 29720;
    *(void **)((char *)vp_obj + 30032) = (char *)vp_obj + 29816;
    *(void **)((char *)vp_obj + 30088) = (char *)vp_obj + 21048;
    *(void **)((char *)vp_obj + 30152) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 30248) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 30280) = (char *)vp_obj + 30904;
    *(void **)((char *)vp_obj + 30328) = (char *)vp_obj + 30424;
    *(void **)((char *)vp_obj + 30336) = (char *)vp_obj + 30744;
    *(void **)((char *)vp_obj + 30344) = (char *)vp_obj + 30232;
    *(void **)((char *)vp_obj + 30440) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 30472) = (char *)vp_obj + 30520;
    *(void **)((char *)vp_obj + 30536) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 30600) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 30632) = (char *)vp_obj + 30680;
    *(void **)((char *)vp_obj + 30696) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 30760) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 30792) = (char *)vp_obj + 30840;
    *(void **)((char *)vp_obj + 31224) = (char *)vp_obj + 31384;
    *(void **)((char *)vp_obj + 31288) = (char *)vp_obj + 13688;
    *(void **)((char *)vp_obj + 31328) = (char *)vp_obj + 33880;
    *(void **)((char *)vp_obj + 34328) = (char *)vp_obj + 34488;
    *(void **)((char *)vp_obj + 34392) = (char *)vp_obj + 13784;
    *(void **)((char *)vp_obj + 34432) = (char *)vp_obj + 37112;
    *(void **)((char *)vp_obj + 37624) = (char *)vp_obj + 33976;
    *(void **)((char *)vp_obj + 37664) = (char *)vp_obj + 37720;
    *(void **)((char *)vp_obj + 38136) = (char *)vp_obj + 38296;
    *(void **)((char *)vp_obj + 38200) = (char *)vp_obj + 37208;
    *(void **)((char *)vp_obj + 38240) = (char *)vp_obj + 40312;
    *(void **)((char *)vp_obj + 40408) = (char *)vp_obj + 17112;
    *(void **)((char *)vp_obj + 40424) = (char *)vp_obj + 20280;
    *(void **)((char *)vp_obj + 40480) = (char *)vp_obj + 41248;
    *(void **)((char *)vp_obj + 40552) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 40584) = (char *)vp_obj + 17112;
    *(void **)((char *)vp_obj + 40640) = (char *)vp_obj + 41248;
    *(void **)((char *)vp_obj + 40712) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 40752) = (char *)vp_obj + 19160;
    *(void **)((char *)vp_obj + 40760) = (char *)vp_obj + 19224;
    *(void **)((char *)vp_obj + 40776) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 40808) = (char *)vp_obj + 19160;
    *(void **)((char *)vp_obj + 40872) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 40904) = (char *)vp_obj + 40952;
    *(void **)((char *)vp_obj + 40960) = (char *)vp_obj + 41248;
    *(void **)((char *)vp_obj + 40976) = (char *)vp_obj + 61080;
    *(void **)((char *)vp_obj + 41136) = (char *)vp_obj + 40408;
    *(void **)((char *)vp_obj + 41176) = (char *)vp_obj + 21048;
    *(void **)((char *)vp_obj + 41216) = (char *)vp_obj + 17112;
    *(void **)((char *)vp_obj + 41296) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 41328) = (char *)vp_obj + 42048;
    *(void **)((char *)vp_obj + 41392) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 41488) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 41584) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 41680) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 41712) = (char *)vp_obj + 26776;
    *(void **)((char *)vp_obj + 41776) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 41816) = (char *)vp_obj + 41888;
    *(void **)((char *)vp_obj + 41872) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 41904) = (char *)vp_obj + 28056;
    *(void **)((char *)vp_obj + 41912) = (char *)vp_obj + 19288;
    *(void **)((char *)vp_obj + 41968) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 42064) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 42160) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 42256) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 42288) = (char *)vp_obj + 25944;
    *(void **)((char *)vp_obj + 42296) = (char *)vp_obj + 41664;
    *(void **)((char *)vp_obj + 42352) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 42448) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 42544) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 42640) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 42736) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 42832) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 42928) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 43024) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 43120) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 43216) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 43312) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 43408) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 43504) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 43600) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 43696) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 43792) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 43888) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 43984) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 44080) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 44176) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 44272) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 44368) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 44464) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 44560) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 44656) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 44752) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 44848) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 44944) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 45040) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 45136) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 45232) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 45328) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 45424) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 45520) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 45616) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 45712) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 45808) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 45904) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 46000) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 46096) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 46192) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 46288) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 46320) = (char *)vp_obj + 46368;
    *(void **)((char *)vp_obj + 46368) = (char *)vp_obj + 24216;
    *(void **)((char *)vp_obj + 46376) = (char *)vp_obj + 24312;
    *(void **)((char *)vp_obj + 46384) = (char *)vp_obj + 24408;
    *(void **)((char *)vp_obj + 46392) = (char *)vp_obj + 24504;
    *(void **)((char *)vp_obj + 46400) = (char *)vp_obj + 24600;
    *(void **)((char *)vp_obj + 46408) = (char *)vp_obj + 24696;
    *(void **)((char *)vp_obj + 46416) = (char *)vp_obj + 24792;
    *(void **)((char *)vp_obj + 46424) = (char *)vp_obj + 24888;
    *(void **)((char *)vp_obj + 46432) = (char *)vp_obj + 24984;
    *(void **)((char *)vp_obj + 46440) = (char *)vp_obj + 25080;
    *(void **)((char *)vp_obj + 46448) = (char *)vp_obj + 25176;
    *(void **)((char *)vp_obj + 46456) = (char *)vp_obj + 25272;
    *(void **)((char *)vp_obj + 46464) = (char *)vp_obj + 25368;
    *(void **)((char *)vp_obj + 46472) = (char *)vp_obj + 25464;
    *(void **)((char *)vp_obj + 46480) = (char *)vp_obj + 25560;
    *(void **)((char *)vp_obj + 46488) = (char *)vp_obj + 25656;
    *(void **)((char *)vp_obj + 46496) = (char *)vp_obj + 25752;
    *(void **)((char *)vp_obj + 46504) = (char *)vp_obj + 25848;
    *(void **)((char *)vp_obj + 46512) = (char *)vp_obj + 25944;
    *(void **)((char *)vp_obj + 46520) = (char *)vp_obj + 26040;
    *(void **)((char *)vp_obj + 46528) = (char *)vp_obj + 26136;
    *(void **)((char *)vp_obj + 46536) = (char *)vp_obj + 26232;
    *(void **)((char *)vp_obj + 46544) = (char *)vp_obj + 26328;
    *(void **)((char *)vp_obj + 46552) = (char *)vp_obj + 26424;
    *(void **)((char *)vp_obj + 46560) = (char *)vp_obj + 26520;
    *(void **)((char *)vp_obj + 46568) = (char *)vp_obj + 26616;
    *(void **)((char *)vp_obj + 46576) = (char *)vp_obj + 26712;
    *(void **)((char *)vp_obj + 46584) = (char *)vp_obj + 41280;
    *(void **)((char *)vp_obj + 46592) = (char *)vp_obj + 41376;
    *(void **)((char *)vp_obj + 46600) = (char *)vp_obj + 41472;
    *(void **)((char *)vp_obj + 46608) = (char *)vp_obj + 41568;
    *(void **)((char *)vp_obj + 46616) = (char *)vp_obj + 41664;
    *(void **)((char *)vp_obj + 46624) = (char *)vp_obj + 41760;
    *(void **)((char *)vp_obj + 46632) = (char *)vp_obj + 41856;
    *(void **)((char *)vp_obj + 46640) = (char *)vp_obj + 41952;
    *(void **)((char *)vp_obj + 46648) = (char *)vp_obj + 42048;
    *(void **)((char *)vp_obj + 46656) = (char *)vp_obj + 42144;
    *(void **)((char *)vp_obj + 46664) = (char *)vp_obj + 42240;
    *(void **)((char *)vp_obj + 46672) = (char *)vp_obj + 42336;
    *(void **)((char *)vp_obj + 46680) = (char *)vp_obj + 42432;
    *(void **)((char *)vp_obj + 46688) = (char *)vp_obj + 42528;
    *(void **)((char *)vp_obj + 46696) = (char *)vp_obj + 42624;
    *(void **)((char *)vp_obj + 46704) = (char *)vp_obj + 42720;
    *(void **)((char *)vp_obj + 46712) = (char *)vp_obj + 42816;
    *(void **)((char *)vp_obj + 46720) = (char *)vp_obj + 42912;
    *(void **)((char *)vp_obj + 46728) = (char *)vp_obj + 43008;
    *(void **)((char *)vp_obj + 46736) = (char *)vp_obj + 43104;
    *(void **)((char *)vp_obj + 46744) = (char *)vp_obj + 43200;
    *(void **)((char *)vp_obj + 46752) = (char *)vp_obj + 43296;
    *(void **)((char *)vp_obj + 46760) = (char *)vp_obj + 43392;
    *(void **)((char *)vp_obj + 46768) = (char *)vp_obj + 43488;
    *(void **)((char *)vp_obj + 46776) = (char *)vp_obj + 43584;
    *(void **)((char *)vp_obj + 46784) = (char *)vp_obj + 43680;
    *(void **)((char *)vp_obj + 46792) = (char *)vp_obj + 43776;
    *(void **)((char *)vp_obj + 46800) = (char *)vp_obj + 43872;
    *(void **)((char *)vp_obj + 46808) = (char *)vp_obj + 43968;
    *(void **)((char *)vp_obj + 46816) = (char *)vp_obj + 44064;
    *(void **)((char *)vp_obj + 46824) = (char *)vp_obj + 44160;
    *(void **)((char *)vp_obj + 46832) = (char *)vp_obj + 44256;
    *(void **)((char *)vp_obj + 46840) = (char *)vp_obj + 44352;
    *(void **)((char *)vp_obj + 46848) = (char *)vp_obj + 44448;
    *(void **)((char *)vp_obj + 46856) = (char *)vp_obj + 44544;
    *(void **)((char *)vp_obj + 46864) = (char *)vp_obj + 44640;
    *(void **)((char *)vp_obj + 46872) = (char *)vp_obj + 44736;
    *(void **)((char *)vp_obj + 46880) = (char *)vp_obj + 44832;
    *(void **)((char *)vp_obj + 46888) = (char *)vp_obj + 44928;
    *(void **)((char *)vp_obj + 46896) = (char *)vp_obj + 45024;
    *(void **)((char *)vp_obj + 46904) = (char *)vp_obj + 45120;
    *(void **)((char *)vp_obj + 46912) = (char *)vp_obj + 45216;
    *(void **)((char *)vp_obj + 46920) = (char *)vp_obj + 45312;
    *(void **)((char *)vp_obj + 46928) = (char *)vp_obj + 45408;
    *(void **)((char *)vp_obj + 46936) = (char *)vp_obj + 45504;
    *(void **)((char *)vp_obj + 46944) = (char *)vp_obj + 45600;
    *(void **)((char *)vp_obj + 46952) = (char *)vp_obj + 45696;
    *(void **)((char *)vp_obj + 46960) = (char *)vp_obj + 45792;
    *(void **)((char *)vp_obj + 46968) = (char *)vp_obj + 45888;
    *(void **)((char *)vp_obj + 46976) = (char *)vp_obj + 45984;
    *(void **)((char *)vp_obj + 46984) = (char *)vp_obj + 46080;
    *(void **)((char *)vp_obj + 46992) = (char *)vp_obj + 46176;
    *(void **)((char *)vp_obj + 47056) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 47088) = (char *)vp_obj + 47936;
    *(void **)((char *)vp_obj + 47152) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 47248) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 47408) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 47504) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 47536) = (char *)vp_obj + 47584;
    *(void **)((char *)vp_obj + 47584) = (char *)vp_obj + 47136;
    *(void **)((char *)vp_obj + 47592) = (char *)vp_obj + 47232;
    *(void **)((char *)vp_obj + 47600) = (char *)vp_obj + 47392;
    *(void **)((char *)vp_obj + 47664) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 47704) = (char *)vp_obj + 47776;
    *(void **)((char *)vp_obj + 47712) = (char *)vp_obj + 48136;
    *(void **)((char *)vp_obj + 47776) = (char *)vp_obj + 28952;
    *(void **)((char *)vp_obj + 47784) = (char *)vp_obj + 29144;
    *(void **)((char *)vp_obj + 47792) = (char *)vp_obj + 29560;
    *(void **)((char *)vp_obj + 47800) = (char *)vp_obj + 28664;
    *(void **)((char *)vp_obj + 47808) = (char *)vp_obj + 23960;
    *(void **)((char *)vp_obj + 47816) = (char *)vp_obj + 23608;
    *(void **)((char *)vp_obj + 47824) = (char *)vp_obj + 24120;
    *(void **)((char *)vp_obj + 47832) = (char *)vp_obj + 47040;
    *(void **)((char *)vp_obj + 47848) = (char *)vp_obj + 48200;
    *(void **)((char *)vp_obj + 48016) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 48048) = (char *)vp_obj + 48096;
    *(void **)((char *)vp_obj + 48136) = (char *)vp_obj + 29048;
    *(void **)((char *)vp_obj + 48144) = (char *)vp_obj + 29304;
    *(void **)((char *)vp_obj + 48152) = (char *)vp_obj + 29912;
    *(void **)((char *)vp_obj + 48160) = (char *)vp_obj + 23800;
    *(void **)((char *)vp_obj + 48168) = (char *)vp_obj + 23512;
    *(void **)((char *)vp_obj + 48176) = (char *)vp_obj + 46272;
    *(void **)((char *)vp_obj + 48184) = (char *)vp_obj + 47488;
    *(void **)((char *)vp_obj + 48192) = (char *)vp_obj + 48000;
    *(void **)((char *)vp_obj + 57432) = (char *)vp_obj + 57592;
    *(void **)((char *)vp_obj + 57496) = (char *)vp_obj + 14168;
    *(void **)((char *)vp_obj + 57536) = (char *)vp_obj + 60088;
    *(void **)((char *)vp_obj + 60264) = (char *)vp_obj + 30968;
    *(void **)((char *)vp_obj + 60408) = (char *)vp_obj + 37816;
    *(void **)((char *)vp_obj + 60488) = (char *)vp_obj + 10488;
    *(void **)((char *)vp_obj + 60512) = (char *)vp_obj + 60632;
    *(void **)((char *)vp_obj + 60808) = (char *)vp_obj + 30968;
    *(void **)((char *)vp_obj + 60968) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 61000) = (char *)vp_obj + 61048;
    *(void **)((char *)vp_obj + 61160) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 61192) = (char *)vp_obj + 41984;
    *(void **)((char *)vp_obj + 61296) = (char *)vp_obj + 61496;
    *(void **)((char *)vp_obj + 61496) = (char *)vp_obj + 61496;
    *(void **)((char *)vp_obj + 61560) = (char *)vp_obj + 88;
    *(void **)((char *)vp_obj + 61632) = (char *)vp_obj + 14968;
    *(void **)((char *)vp_obj + 61928) = (char *)vp_obj + 10872;
    *(void **)((char *)vp_obj + 61936) = (char *)vp_obj + 10488;
    *(void **)((char *)vp_obj + 61944) = (char *)vp_obj + 11032;
    *(void **)((char *)vp_obj + 61968) = (char *)vp_obj + 11128;
    *(void **)((char *)vp_obj + 62112) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62128) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62136) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62144) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62152) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62160) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62168) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62176) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62184) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62192) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62200) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62208) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62216) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62224) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62232) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62240) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62248) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62256) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62264) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62272) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62280) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62288) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62296) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62304) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62312) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62320) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62328) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62336) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62344) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62352) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62360) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62368) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62376) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62384) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62392) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62400) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62408) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62416) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62424) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62432) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62440) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62448) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62456) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62464) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62472) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62480) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62488) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62496) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62504) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62512) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62520) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62528) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62536) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62544) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62552) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62560) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62568) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62576) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62584) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62592) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62600) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62608) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62616) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62624) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62632) = (char *)vp_obj + 9432;
    *(void **)((char *)vp_obj + 62944) = (char *)vp_obj + 10040;
    *(void **)((char *)vp_obj + 62952) = (char *)vp_obj + 10264;
    *(void **)((char *)vp_obj + 63344) = (char *)vp_obj + 6520;
    *(void **)((char *)vp_obj + 63352) = (char *)vp_obj + 6776;
    *(void **)((char *)vp_obj + 63368) = (char *)vp_obj + 11320;
    *(void **)((char *)vp_obj + 63392) = (char *)vp_obj + 6776;
    *(void **)((char *)vp_obj + 63488) = (char *)vp_obj + 60184;
    *(void **)((char *)vp_obj + 63496) = (char *)vp_obj + 7384;
    *(void **)((char *)vp_obj + 63504) = (char *)vp_obj + 8024;
    *(void **)((char *)vp_obj + 63520) = (char *)vp_obj + 60728;
    *(void **)((char *)vp_obj + 63528) = (char *)vp_obj + 7704;
    *(void **)((char *)vp_obj + 63536) = (char *)vp_obj + 8728;
    *(void **)((char *)vp_obj + 63640) = (char *)vp_obj + 11928;
    *(void **)((char *)vp_obj + 63792) = (char *)vp_obj + 6680;
    *(void **)((char *)vp_obj + 63952) = (char *)vp_obj + 7288;
    *(void **)((char *)vp_obj + 64168) = (char *)vp_obj + 7128;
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
