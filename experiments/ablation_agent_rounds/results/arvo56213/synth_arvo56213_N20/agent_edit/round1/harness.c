/* harness.c */
/* VP_STUB_PLAN
 * malloc (card-sc-hsm.c:842): influences=vulnerability; preserves=alloc; constraint=none (not replayed: vp_rr_names is empty so the module's malloc call reaches the real libc malloc unintercepted); writes=cmdbuff (a fresh block sized to the live argument 8+count, card-sc-hsm.c:842); how=removed from vp_rr_names so the real allocator runs with the actual size, the faithful behaviour across the explored domain (a fixed-size replay of the PoC's 1240-byte block would misstate cmdbuff's size for other count values and fault on an object M does not track)
 * free (card-sc-hsm.c:896): influences=none; preserves=real; constraint=none; writes=none; how=the real libc free() runs unmodified on the pointer the real malloc returned
 * sc_format_apdu (card-sc-hsm.c:881): influences=vulnerability (card.c:53-65: writes apdu, reached by line 889's branch through sc_check_sw's argument at line 888); preserves=symbolic; constraint=definition (card.c:53-65: sets cla/cse/ins/p1/p2 and memsets the rest to 0; sw1/sw2 are zeroed there with nothing else setting them before sc_transmit_apdu); writes=apdu.sw1,apdu.sw2 (symbolic, since sc_hsm_write_ef reads them at line 888); how=mirrors card.c:53-65's field layout without dereferencing card->cla (card is frontier-cut), and gives sw1/sw2 a fresh symbolic value instead of the real function's fixed 0 so a later read is not a forced value
 * sc_transmit_apdu (apdu.c:543): influences=vulnerability (apdu.c:543-643: branch at line 887 and 889, argument of sc_check_sw at line 888); preserves=symbolic; constraint=definition (apdu.c:543-643: return is SC_ERROR_INVALID_ARGUMENTS or an open `r`; on success it sets apdu->sw1/sw2 at apdu.c:614-615 from the transport, which the frontier-cut card->ops/card->reader make unreachable here); writes=apdu.sw1,apdu.sw2 (symbolic, overwriting sc_format_apdu's symbolic value, matching apdu.c:614-615's write-back); how=returns a fresh symbolic int (klee_make_symbolic) and writes fresh symbolic sw1/sw2, all unconstrained since the real values depend only on the unresolved card->ops/card->reader
 * sc_check_sw (card.c:44-51): influences=vulnerability (card.c:44-51: branch at line 889); preserves=symbolic; constraint=definition (card.c:44-51: return is SC_ERROR_INVALID_ARGUMENTS, SC_ERROR_NOT_SUPPORTED or card->ops->check_sw(card,sw1,sw2) -- card->ops is a frontier-cut unresolved pointer, unreachable); writes=none; how=returns a fresh symbolic int (klee_make_symbolic), independent of its sw1/sw2 arguments since the real function's result depends only on the unresolved card->ops
 * sc_do_log (card-sc-hsm.c:838): influences=none (only reached on the idx>0xffff early-return path, off the slice); preserves=bypass; constraint=none; writes=none; how=left to the runtime's existing default (confirmed by run_harness: idx=0xffffffff returns cleanly, no null-pointer fault through card->ctx)
 * vp_symbolic_int: influences=none on its own; it is this harness's own helper (not a callee of sc_hsm_write_ef's module), used by the three stubs above to produce their fresh klee_make_symbolic values; preserves=n/a; constraint=none; writes=none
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

/* apdu field layout mirrors sc_apdu_t (libopensc/types.h:314-333) so the stubs can
   set sw1/sw2 like the real functions do, without needing the real header */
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

void sc_format_apdu(struct sc_card *card, struct sc_apdu *apdu, int cse, int ins, int p1, int p2)
{
    vp_apdu_mirror_t *m = (vp_apdu_mirror_t *)(void *)apdu;
    (void)card;
    memset(m, 0, sizeof(*m));
    m->cse = cse;
    m->ins = (unsigned char)ins;
    m->p1 = (unsigned char)p1;
    m->p2 = (unsigned char)p2;
    m->sw1 = (unsigned int)vp_symbolic_int("sc_format_apdu_sw1");
    m->sw2 = (unsigned int)vp_symbolic_int("sc_format_apdu_sw2");
}

int sc_transmit_apdu(struct sc_card *card, struct sc_apdu *apdu)
{
    vp_apdu_mirror_t *m = (vp_apdu_mirror_t *)(void *)apdu;
    (void)card;
    m->sw1 = (unsigned int)vp_symbolic_int("sc_transmit_apdu_sw1");
    m->sw2 = (unsigned int)vp_symbolic_int("sc_transmit_apdu_sw2");
    return vp_symbolic_int("sc_transmit_apdu_r");
}

int sc_check_sw(struct sc_card *card, unsigned int sw1, unsigned int sw2)
{
    (void)card; (void)sw1; (void)sw2;
    return vp_symbolic_int("sc_check_sw_r");
}

__attribute__((weak)) void vp_rr_past(void);
__attribute__((weak)) void vp_rr_past_c(int);
const char vp_rr_names[] = "";
static unsigned char *vp_rr_reg[2];
unsigned char *vp_rr_region(int r) { return r >= 0 && r < 2 ? vp_rr_reg[r] : 0; }
static unsigned vp_rr_seq[1];
unsigned long long vp_rr_ret(int c) { (void)c; if (vp_rr_past_c) vp_rr_past_c(c); else if (vp_rr_past) vp_rr_past(); return 0; }
__attribute__((weak)) void vp_rr_mismatch(void);
unsigned vp_rr_mm_n;
unsigned long long vp_rr_mm[8][5];
void vp_rr_arg(int c, int k, unsigned long long v, int n) { (void)c;(void)k;(void)v;(void)n; }
static const unsigned vp_rr_count[1] = {0U};
int vp_rr_left(int c) { return vp_rr_seq[c] < vp_rr_count[c]; }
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
