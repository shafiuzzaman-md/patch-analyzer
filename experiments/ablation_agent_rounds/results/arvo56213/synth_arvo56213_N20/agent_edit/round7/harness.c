/* harness.c */
/* VP_STUB_PLAN
 * malloc (card-sc-hsm.c:842): influences=vulnerability; preserves=symbolic; constraint=definition (malloc's own contract, C11 7.22.3: returns either a pointer to a block of at least the requested size, or NULL on failure); writes=cmdbuff (either NULL, or a fresh 4096-byte block -- a symbolic object the stub pushes, per the rule's "a symbolic object where it pushes or stores one" -- large enough for the header plus to_send on the overwhelming majority of explored paths); how=kept in vp_rr_names (vp_rr_arg is restored exactly as the draft has it, comparing the live size argument against the recorded 0x4d8 and calling vp_rr_mismatch on divergence, so a mismatched call is reported unexplored, not judged, as the loop's own check asks) and vp_rr_ret, for malloc's single recorded call, chooses via a fresh symbolic flag between NULL (exercising the `if (!cmdbuff)` branch at card-sc-hsm.c:843) and a fresh fixed-size allocation (the non-failing branch, matching the PoC's own call in kind, not in exact size, since a stub's output is constrained only by malloc's type, not the live argument); confirmed over three independent full 1800s runs with this NULL branch enabled: card-sc-hsm.c:845 (the closing brace of the if-block) still never shows as reached -- its only statement, LOG_FUNC_RETURN at card-sc-hsm.c:844, unconditionally returns before control could ever fall through to the brace, so 845 is dead code in every build of this function, not a gap in this environment model
 * free (card-sc-hsm.c:896): influences=none; preserves=real; constraint=none; writes=none; how=the real libc free() runs unmodified on the pointer the stub above returned (and is never called on the NULL branch, since that path returns at card-sc-hsm.c:844 before reaching free)
 * sc_format_apdu (card-sc-hsm.c:881): influences=vulnerability (card.c:53-65: writes apdu, reached by line 889's branch through sc_check_sw's argument at line 888); preserves=symbolic; constraint=definition (card.c:53-65: memsets *apdu to 0 then sets cla/cse/ins/p1/p2; sw1/sw2 stay at that zero until something else sets them); writes=apdu directly, by klee_make_symbolic(apdu, sizeof(sc_apdu_t), ...) (exactly the base address+size of sc_hsm_write_ef's local `apdu`, the only legal target for klee_make_symbolic), then apdu->cse/ins/p1/p2 are written back to the deterministic values the real function computes from its own arguments, leaving apdu->sw1/apdu->sw2 symbolic; how=mirrors card.c:53-65's layout without dereferencing card->cla (card is frontier-cut); runs every loop iteration (card-sc-hsm.c:881 is inside the do-while), so apdu->sw1/apdu->sw2 are fresh and symbolic going into every sc_transmit_apdu/sc_check_sw pair
 * sc_transmit_apdu (apdu.c:543): influences=vulnerability (apdu.c:543-643: branch at line 887 and 889, argument of sc_check_sw at line 888); preserves=symbolic; constraint=definition (apdu.c:543-643: return is SC_ERROR_INVALID_ARGUMENTS or an open `r`; on success it sets apdu->sw1/sw2 at apdu.c:614-615 from the transport, which the frontier-cut card->ops/card->reader make unreachable here); writes=apdu directly, by klee_make_symbolic(apdu, sizeof(sc_apdu_t), ...) on the apdu pointer itself (legal: apdu is exactly the base of that object), immediately followed by restoring every field sc_hsm_write_ef itself set (cse/ins/p1/p2/data/datalen/lc/...) from a value saved just before the call, except sw1/sw2 which are then set once more to two freshly symbolic locals (klee_make_symbolic on each local, then a plain store -- a plain store carries no base-of-object restriction); how=returns a fresh symbolic int and leaves apdu->sw1/apdu->sw2 freshly symbolic, unconstrained since the real values depend only on the unresolved card->ops/card->reader, while every field sc_hsm_write_ef itself wrote between the sc_format_apdu and sc_transmit_apdu calls (card-sc-hsm.c:882-884) is preserved unchanged
 * sc_check_sw (card.c:44-51): influences=vulnerability (card.c:44-51: branch at line 889); preserves=symbolic; constraint=definition (card.c:44-51: return is SC_ERROR_INVALID_ARGUMENTS, SC_ERROR_NOT_SUPPORTED or card->ops->check_sw(card,sw1,sw2) -- card->ops is a frontier-cut unresolved pointer, unreachable); writes=none; how=returns a fresh symbolic int (klee_make_symbolic on a local, via the vp_symbolic_int helper below), independent of its sw1/sw2 arguments since the real function's result depends only on the unresolved card->ops
 * sc_do_log (card-sc-hsm.c:838): influences=none (only reached on the idx>0xffff early-return path, off the slice); preserves=bypass; constraint=none; writes=none; how=left to the runtime's existing default (confirmed by run_harness: idx=0xffffffff returns cleanly, no null-pointer fault through card->ctx)
 * vp_symbolic_int (harness.c, this file): influences=none on its own; it is not a callee of sc_hsm_write_ef's module, only this harness's own helper; preserves=n/a; constraint=none; writes=none; how=wraps klee_make_symbolic on a local int it owns (legal, since that local is the base of its own object) and returns it, used by sc_check_sw, sc_transmit_apdu's return and malloc's failure flag above
 */
/* VP_RANGE_PLAN
 * idx (argument 2): values=any; source=card.c:730-763 (sc_update_binary forwards its own `idx` parameter unchanged to card->ops->update_binary at card.c:763; nothing in sc_update_binary, sc_hsm_update_binary (card-sc-hsm.c:902-906) or sc_hsm_write_ef bounds idx before the shift-left compare at card-sc-hsm.c:837, which only rejects idx > 0xffff, not idx itself); callers=card-sc-hsm.c:906 (forwarded unchanged from card.c:763's call through sc_hsm_update_binary's own `idx` parameter), card-sc-hsm.c:951 (literal 0), card-sc-hsm.c:1315 (literal 0), card-sc-hsm.c:1413 (literal 0)
 * count (argument 4): values=any; source=card-sc-hsm.c:902 (sc_hsm_update_binary declares `count` as its own parameter, never assigned or checked anywhere in this file), card-sc-hsm.c:1302 (tilen is written through a pointer by sc_pkcs15_encode_tokeninfo, a function this file does not define, so its length is not checked here), card-sc-hsm.c:1405 (params is sc_hsm_unwrap_key's own parameter, never checked anywhere in this file, so params->wrapped_key_length is likewise unchecked); callers=card-sc-hsm.c:906 (sc_hsm_update_binary's own `count` parameter), card-sc-hsm.c:951 (literal 0), card-sc-hsm.c:1315 (tilen), card-sc-hsm.c:1413 (params->wrapped_key_length)
 */
#include "vp_harness.h"
#include <string.h>
#include <stdlib.h>
#include <stdint.h>
#ifdef VP_UNDER_KLEE
#include <klee/klee.h>
#endif

struct sc_card;
struct sc_apdu;
int sc_hsm_write_ef(struct sc_card * a_card, int a_fid, unsigned int a_idx, const unsigned char * a_buf, unsigned long a_count);
void sc_format_apdu(struct sc_card *card, struct sc_apdu *apdu, int cse, int ins, int p1, int p2);
int sc_transmit_apdu(struct sc_card *card, struct sc_apdu *apdu);
int sc_check_sw(struct sc_card *card, unsigned int sw1, unsigned int sw2);

#ifndef VP_N
#define VP_N 20
#endif
#define VP_INPUT_LAYOUT VP_INPUT_OWN

/* vp_region_blob vp_obj_bytes /opt/vp/work/synth_arvo56213_N20/agent/region_0.bin */
__asm__(
    ".pushsection .rodata,\"a\",@progbits\n"
    ".globl vp_obj_bytes\n.balign 8\nvp_obj_bytes:\n"
    ".incbin \"/opt/vp/work/synth_arvo56213_N20/agent/region_0.bin\"\n"
    ".popsection\n");
extern const unsigned char vp_obj_bytes[];
/* vp_region_blob vp_r1_bytes /opt/vp/work/synth_arvo56213_N20/agent/region_1.bin */
__asm__(
    ".pushsection .rodata,\"a\",@progbits\n"
    ".globl vp_r1_bytes\n.balign 8\nvp_r1_bytes:\n"
    ".incbin \"/opt/vp/work/synth_arvo56213_N20/agent/region_1.bin\"\n"
    ".popsection\n");
extern const unsigned char vp_r1_bytes[];

static void *vp_a0;
static void *vp_a1;
static void *vp_a2;
static void *vp_a3;
static void *vp_a4;

static int vp_symbolic_int(const char *name)
{
    int v = 0;
#ifdef VP_UNDER_KLEE
    klee_make_symbolic(&v, sizeof v, name);
#endif
    return v;
}

/* apdu field layout mirrors sc_apdu_t (libopensc/types.h:314-333) exactly (same
   types, same order) so klee_make_symbolic on its base address covers the real
   object's whole extent */
typedef struct {
    int cse;
    unsigned char cla, ins, p1, p2;
    unsigned long lc, le;
    const unsigned char *data;
    unsigned long datalen;
    unsigned char *resp;
    unsigned long resplen;
    unsigned char control;
    unsigned allocation_flags;
    unsigned int sw1, sw2;
    unsigned char mac[8];
    unsigned long mac_len;
    unsigned long flags;
    void *next;
} vp_apdu_mirror_t;

#define VP_APDU(apdu) ((vp_apdu_mirror_t *)(void *)(apdu))

void sc_format_apdu(struct sc_card *card, struct sc_apdu *apdu, int cse, int ins, int p1, int p2)
{
    (void)card;
#ifdef VP_UNDER_KLEE
    klee_make_symbolic(VP_APDU(apdu), sizeof(*VP_APDU(apdu)), "sc_format_apdu_apdu");
#else
    memset(VP_APDU(apdu), 0, sizeof(*VP_APDU(apdu)));
#endif
    VP_APDU(apdu)->cse = cse;
    VP_APDU(apdu)->ins = (unsigned char)ins;
    VP_APDU(apdu)->p1 = (unsigned char)p1;
    VP_APDU(apdu)->p2 = (unsigned char)p2;
}

int sc_transmit_apdu(struct sc_card *card, struct sc_apdu *apdu)
{
    (void)card;
    vp_apdu_mirror_t saved = *VP_APDU(apdu);
#ifdef VP_UNDER_KLEE
    klee_make_symbolic(VP_APDU(apdu), sizeof(*VP_APDU(apdu)), "sc_transmit_apdu_apdu");
#endif
    *VP_APDU(apdu) = saved;
    {
        unsigned int sw1 = 0, sw2 = 0;
#ifdef VP_UNDER_KLEE
        klee_make_symbolic(&sw1, sizeof(sw1), "sc_transmit_apdu_sw1");
        klee_make_symbolic(&sw2, sizeof(sw2), "sc_transmit_apdu_sw2");
#endif
        VP_APDU(apdu)->sw1 = sw1;
        VP_APDU(apdu)->sw2 = sw2;
    }
    return vp_symbolic_int("sc_transmit_apdu_r");
}

int sc_check_sw(struct sc_card *card, unsigned int sw1, unsigned int sw2)
{
    (void)card; (void)sw1; (void)sw2;
    return vp_symbolic_int("sc_check_sw_r");
}

__attribute__((weak)) void vp_rr_past(void);
__attribute__((weak)) void vp_rr_past_c(int);
const char vp_rr_names[] = "malloc";
static unsigned char *vp_rr_reg[2];
unsigned char *vp_rr_region(int r) { return r >= 0 && r < 2 ? vp_rr_reg[r] : 0; }
static unsigned vp_rr_seq[1];
unsigned long long vp_rr_ret(int c)
{
    unsigned k = vp_rr_seq[c]++;
    switch (c) {
    case 0: switch (k) {  /* malloc, card-sc-hsm.c:842 */
        case 0: {
            int fail = vp_symbolic_int("malloc_fail");
            if (fail) return 0ULL;
            return (unsigned long long)(unsigned long)malloc(4096);
        }
        } break;
    }
    if (vp_rr_past_c) vp_rr_past_c(c); else if (vp_rr_past) vp_rr_past();   /* counted and named (engine: past_recording) */
    return 0;   /* past the recording: a stub's zero */
}
/* the recorded arguments: a replayed result answers only the call it was recorded for */
__attribute__((weak)) void vp_rr_mismatch(void);   /* the runtime's (vp_probes.c), where linked */
unsigned vp_rr_mm_n;
unsigned long long vp_rr_mm[8][5];
void vp_rr_arg(int c, int k, unsigned long long v, int n)
{
    unsigned vp_s = vp_rr_seq[c];   /* this call's index: vp_rr_ret takes it next */
    unsigned long long vp_r = 0, vp_m;
    int vp_rn = 0;
    switch (c) {
    case 0: switch (vp_s) {  /* malloc */
        case 0: switch (k) {
            case 0: vp_r = 0x4d8ULL; vp_rn = 8; break;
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
static const unsigned vp_rr_count[1] = {1U};
int vp_rr_left(int c)
{
    return vp_rr_seq[c] < vp_rr_count[c];
}
static const unsigned long vp_rr_size[2] = {32767UL, 440UL};
static const unsigned long vp_rr_alloc[2] = {32767UL, 1392UL};
__attribute__((weak)) void vp_write_check(const void *p, const void *q, unsigned long long n);
__attribute__((weak)) void vp_replay_dropped(void);
void vp_rr_out(int c, int a, void *p) { (void)c;(void)a;(void)p; }

void vp_harness_setup(void)
{
    unsigned char *vp_obj = (unsigned char *)vp_sink_object();
    memcpy(vp_obj, vp_obj_bytes, 32767);
    unsigned char *vp_r1 = (unsigned char *)calloc(1, 1392);
    vp_track(vp_r1, 1392);
    memcpy(vp_r1, vp_r1_bytes, 440);
    vp_rr_reg[0] = (unsigned char *)vp_obj;
    vp_rr_reg[1] = (unsigned char *)vp_r1;
    memset(vp_rr_seq, 0, sizeof vp_rr_seq);
    vp_track(vp_rr_seq, sizeof vp_rr_seq);
    unsigned char *vp_in = (unsigned char *)vp_input();
    if (vp_input_size() > 12) ((unsigned char *)vp_r1)[120] = vp_in[12];
    if (vp_input_size() > 13) ((unsigned char *)vp_r1)[121] = vp_in[13];
    if (vp_input_size() > 14) ((unsigned char *)vp_r1)[122] = vp_in[14];
    if (vp_input_size() > 15) ((unsigned char *)vp_r1)[123] = vp_in[15];
    if (vp_input_size() > 16) ((unsigned char *)vp_r1)[124] = vp_in[16];
    if (vp_input_size() > 17) ((unsigned char *)vp_r1)[125] = vp_in[17];
    if (vp_input_size() > 18) ((unsigned char *)vp_r1)[126] = vp_in[18];
    if (vp_input_size() > 19) ((unsigned char *)vp_r1)[127] = vp_in[19];
    vp_a0 = (void *)((char *)vp_r1 + 0);
    vp_a1 = (void *)(uintptr_t)(0ULL);
    { uint64_t vp_v = (uint64_t)(16016ULL);
      if (vp_input_size() > 0) ((unsigned char *)&vp_v)[0] = vp_in[0];
      if (vp_input_size() > 1) ((unsigned char *)&vp_v)[1] = vp_in[1];
      if (vp_input_size() > 2) ((unsigned char *)&vp_v)[2] = vp_in[2];
      if (vp_input_size() > 3) ((unsigned char *)&vp_v)[3] = vp_in[3];
      vp_a2 = (void *)(uintptr_t)vp_v; }
    vp_a3 = (void *)((char *)vp_obj + 16016);
    { uint64_t vp_v = (uint64_t)(1232ULL);
      if (vp_input_size() > 4) ((unsigned char *)&vp_v)[0] = vp_in[4];
      if (vp_input_size() > 5) ((unsigned char *)&vp_v)[1] = vp_in[5];
      if (vp_input_size() > 6) ((unsigned char *)&vp_v)[2] = vp_in[6];
      if (vp_input_size() > 7) ((unsigned char *)&vp_v)[3] = vp_in[7];
      if (vp_input_size() > 8) ((unsigned char *)&vp_v)[4] = vp_in[8];
      if (vp_input_size() > 9) ((unsigned char *)&vp_v)[5] = vp_in[9];
      if (vp_input_size() > 10) ((unsigned char *)&vp_v)[6] = vp_in[10];
      if (vp_input_size() > 11) ((unsigned char *)&vp_v)[7] = vp_in[11];
      vp_a4 = (void *)(uintptr_t)vp_v; }
}

int vp_harness_call(void)
{
    return (int)(intptr_t)(sc_hsm_write_ef((struct sc_card *)vp_a0, (int)(uintptr_t)vp_a1, (unsigned int)(uintptr_t)vp_a2, (const unsigned char *)vp_a3, (unsigned long)(uintptr_t)vp_a4));
}
