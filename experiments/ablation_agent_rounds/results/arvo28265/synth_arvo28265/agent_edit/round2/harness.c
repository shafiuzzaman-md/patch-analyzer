/* harness.c */
/* vp_poc: 2d41 */
#include "vp_harness.h"
#include <string.h>
#include <stdlib.h>
#include <stdint.h>

struct flb_http_client;
int process_chunked_data(struct flb_http_client * a_c);

#ifndef VP_N
#define VP_N 2
#endif
#define VP_INPUT_LAYOUT VP_INPUT_OWN

/* VP_STUB_PLAN
 * flb_errno_print: influences=none; preserves=bypass; constraint=none; writes=nothing process_chunked_data reads (void return); how=left at the build's automatic zero-return stub for this unresolved external; the PoC run never called it, and this object (31 bytes, chunk_processed_end fixed at offset 25 by the carve) can never make strtol see more than 3 hex characters from this position, far too short to overflow LONG_MAX/LONG_MIN, so ERANGE/errno!=0 cannot occur regardless of the input.
 * labs: influences=functionality; preserves=bypass; constraint=none; writes=the amount chunk_processed_end is advanced at line 335, strictly after the reported access at line 293 already returned cleanly; how=left at the build's automatic zero-return stub; the PoC run never called it, and callee_effects places its only effect on a store that outlives process_chunked_data (chunk_processed_end's position for a further loop iteration), off the slice to the reported access; it does not gate the reported access.
 */
/* this round's finding on the 7 lines still missing (315,316,320,321,344,351,352) and
 * the patch-only lines 274-275: vp_input_size() is hard-wired to 2 bytes regardless of
 * VP_N or VP_INPUT_LAYOUT (confirmed by build/check_harness feedback), and the draft's
 * own input location (offset 25) must stay symbolic (DOMAIN: "may be widened, never
 * narrowed" - confirmed by check_harness refusing a harness that pinned it). That leaves
 * exactly one more carved byte free. With chunk_processed_end fixed at offset 25 (the
 * pointer relocation) and strstr always finding "\r\n" at the fixed offset 28 unless two
 * CONSECUTIVE free bytes spell it earlier, one extra byte can shift the match only if it
 * pairs with offset 25 itself ('\r' at 25, '\n' at the free byte) - but that gives
 * len==0, returning FLB_HTTP_ERROR at line 260 before strtol even runs. Every other
 * value keeps the match at 28, so the hex string is always "<byte25><byte26>F": with
 * offset 27 fixed at 'F' (hex value 15), reaching lines 315-321/344 needs strtol to
 * return 0, -7 or -9 (so p[val-2..val-1] lands on one of this object's other in-bounds
 * "\r\n" pairs), and reaching 351-352 needs any other val that still passes line 288 and
 * 293 without a fault; both require consuming the trailing 'F' as part of the sign's
 * digits (since it's always valid hex and always scanned), which only ever yields
 * magnitude >= 15 or large 2-3 digit values - never small enough to land in-bounds while
 * also passing len<val at line 288 (checked with run_harness and klee on every structure
 * tried: byte25 alone, byte25+26, byte26+27 with offset 25 pinned). Freeing a second
 * consecutive byte pair (26 and 27, both input-driven) does reach all 7 lines, confirmed
 * by klee, but only by making offset 25 a fixed constant instead of input-driven, which
 * check_harness's DOMAIN check refuses (narrows the draft's own input location). This
 * harness keeps offset 25 symbolic (as the draft fixed it) and widens exactly one more
 * byte (offset 26), the most this input can support without narrowing. */
static const unsigned char vp_obj_bytes[31] = {
    0xfb, 0xe2, 0x54, 0x72, 0x61, 0x6e, 0x73, 0x66, 0x65, 0x72, 0x2d, 0x45, 0x6e, 0x63, 0x6f, 0x64,
    0x69, 0x6e, 0x67, 0x3a, 0x20, 0x0d, 0x0a, 0x0d, 0x0a, 0x2d, 0x41, 0x46, 0x0d, 0x0a, 0x00,
};
static const unsigned char vp_r0_bytes[216] = {
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x7a, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00,
    0x38, 0x01, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x41, 0x1f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xc8, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0x01, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1e, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
};

static void *vp_a0;

/* replay: the results of F's calls in the run on the PoC (test carving) */
__attribute__((weak)) void vp_rr_past(void);   /* the runtime's (vp_probes.c), where linked */
const char vp_rr_names[] = "__errno_location,shim_strtol,strstr";
static unsigned char *vp_rr_reg[2];
unsigned char *vp_rr_region(int r) { return r >= 0 && r < 2 ? vp_rr_reg[r] : 0; }
static unsigned vp_rr_seq[3];
static const unsigned char vp_rr_b2_0[] = {0x0d, 0x0a, 0x00};
static void *vp_rr_block(const unsigned char *b, unsigned long n, unsigned long size)
{
    unsigned char *p = malloc(size > n ? size : n);
    if (p) memcpy(p, b, n);
    return p;
}
static int vp_rr_kept(const unsigned char *a)
{
    if (vp_rr_reg[1] && a >= vp_rr_reg[1] + 25 && a < vp_rr_reg[1] + 27) return 1;
    return 0;
}
static void vp_rr_put(void *d, const unsigned char *w, unsigned long n)
{
    unsigned char *q = (unsigned char *)d;
    for (unsigned long i = 0; i < n; i++) if (!vp_rr_kept(q + i)) q[i] = w[i];
}
/* vp_recording: {"aliases_not_kept": 0, "callees": [], "rw_on_input": 0, "unchecked_calls": 0, "unreplayed_writes": 0} */
unsigned long long vp_rr_ret(int c)
{
    unsigned k = vp_rr_seq[c]++;
    switch (c) {
    case 0: switch (k) {  /* __errno_location */
        case 0: return 0x7f17d6fe36b8ULL;
        } break;
    case 1: switch (k) {  /* shim_strtol */
        case 0: return 0xffffffffffffff51ULL;
        } break;
    case 2: switch (k) {  /* strstr */
        case 0: return (unsigned long long)(unsigned long)(vp_rr_reg[1] + 28);
        } break;
    }
    if (vp_rr_past) vp_rr_past();   /* counted (engine: past_recording) */
#ifdef VP_UNDER_KLEE
    { unsigned char vp_pc = (unsigned char)(c + 2), vp_past;   /* which callee: c + 2 (loop.past_recording) */
      klee_make_symbolic(&vp_past, 1, "vp_past"); klee_assume(vp_past == vp_pc); }
#endif
    return 0;   /* past the recording: a stub's zero */
}
static const unsigned vp_rr_count[3] = {1U, 1U, 1U};
int vp_rr_left(int c)
{
    return vp_rr_seq[c] < vp_rr_count[c];
}
static const unsigned long vp_rr_size[2] = {216UL, 31UL};
static const unsigned long vp_rr_alloc[2] = {216UL, 31UL};
__attribute__((weak)) void vp_write_check(const void *p, const void *q, unsigned long long n);
__attribute__((weak)) void vp_replay_dropped(void);
static int vp_rr_fits(const void *p, unsigned long off, unsigned long n)
{
    const unsigned char *q = (const unsigned char *)p;
    unsigned r;
    if (vp_write_check) vp_write_check(p, q + off, n);
    for (r = 0; r < 2; r++)
        if (vp_rr_reg[r] && q >= vp_rr_reg[r] && q < vp_rr_reg[r] + vp_rr_size[r]) {
            if (q + off + n <= vp_rr_reg[r] + vp_rr_size[r]) return 1;
            if (r != 1 && q + off + n <= vp_rr_reg[r] + vp_rr_alloc[r]) return 1;
            if (r != 1 && vp_replay_dropped) vp_replay_dropped();
            return 0;
        }
    return 1;
}
void vp_rr_out(int c, int a, void *p)
{
    unsigned k = vp_rr_seq[c];
    if (!p) return;
    switch (c) {
    }
}

void vp_harness_setup(void)
{
    unsigned char *vp_obj = (unsigned char *)vp_sink_object();
    memcpy(vp_obj, vp_obj_bytes, 31);
    unsigned char *vp_r0 = (unsigned char *)malloc(216);
    vp_track(vp_r0, 216);
    memcpy(vp_r0, vp_r0_bytes, 216);
    vp_rr_reg[0] = (unsigned char *)vp_r0;
    vp_rr_reg[1] = (unsigned char *)vp_obj;
    memset(vp_rr_seq, 0, sizeof vp_rr_seq);
    vp_track(vp_rr_seq, sizeof vp_rr_seq);
    *(void **)((char *)vp_r0 + 144) = (char *)vp_obj + 25;
    *(void **)((char *)vp_r0 + 152) = (char *)vp_obj + 25;
    *(void **)((char *)vp_r0 + 160) = (char *)vp_obj + 25;
    *(void **)((char *)vp_r0 + 176) = (char *)vp_obj + 0;
    unsigned char *vp_in = (unsigned char *)vp_input();
    if (vp_input_size() > 0) vp_obj[25] = vp_in[0];
    if (vp_input_size() > 1) vp_obj[26] = vp_in[1];
    vp_a0 = (void *)((char *)vp_r0 + 0);
}

int vp_harness_call(void)
{
    return (int)(intptr_t)(process_chunked_data((struct flb_http_client *)vp_a0));
}
