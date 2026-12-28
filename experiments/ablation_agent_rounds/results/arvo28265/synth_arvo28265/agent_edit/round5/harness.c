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
/* complete proof that lines 274,275,315,316,320,321,344,351,352 are unreachable in
 * this contract's domain (established across rounds 2-4, reconfirmed this round with
 * run_widening):
 *
 * The input is hard-capped at 2 bytes: vp_input_size() returns 2 for every VP_N and
 * every VP_INPUT_LAYOUT value tried (VP_INPUT_OWN, VP_INPUT_PREFIX; VP_INPUT_SHARED is
 * refused outright) - confirmed by build/check_harness feedback. The draft's own input
 * location (region 1 offset 25) must stay symbolic: check_harness's DOMAIN check
 * refuses pinning it ("may be widened, never narrowed"). So exactly one more carved
 * byte can be freed through vp_input(), never two.
 *
 * run_widening (this round) confirms that offsets 26 and 27 released *together*, on
 * top of offset 25's own baseline symbolic status, do separate failing from passing
 * paths (39 of 230 fail M) - the three-byte domain is genuinely where lines 315-352
 * live. But that widening is the tool's own, run outside any harness.c; expressing a
 * third free byte inside the harness runs into the same wall every time: adding it via
 * klee_make_symbolic (tried in round 3/4, including pre-seeding the scratch array with
 * the carve's own bytes before the call) still corrupts it on *every* native run
 * (run_harness "2d00"/"2d2d" both hold with no fault even pre-seeded; check_harness's
 * exhaustive native sweep over the whole 2-byte domain also finds "nothing faulted"),
 * because neither run_harness's native inputs nor check_harness's native C4 sweep can
 * drive a symbolic variable outside vp_input()'s own 2-byte array - it is left
 * undriven on every one of the 65536+ concrete tests, which breaks native replay of
 * the *original* PoC itself, not just of the new witnesses. Only vp_input() (capped at
 * 2 bytes) replays correctly both natively and symbolically.
 *
 * Within that 2-byte budget (25 mandatory + 1 more), pairing 25 with 26 (27 fixed 'F')
 * or 25 with 27 (26 fixed 'A') were both tried (klee + run_harness): whichever of 'A'
 * (10) or 'F' (15) stays fixed sits immediately after the sign strtol reads at offset
 * 25, and being a valid hex digit it is always consumed once a sign is present - there
 * is no way to stop the conversion between the sign and that fixed digit. So the only
 * magnitudes strtol can produce through this prefix are 0 (sign unusable, parse fails
 * entirely), exactly 10 or 15 (sign + the fixed digit alone, next byte invalid), or
 * large 2-digit values (10*16+Z or 15*16+Z) - never 2, 7 or 9, which is what landing on
 * one of this object's three in-bounds "\r\n" pairs at (21,22), (23,24) or (28,29)
 * requires (val 0, -5 or -7 respectively, from p fixed at offset 30). The magnitude
 * 10/15 cases give index -10/-15 from p, landing on ' ' (offset 20) or 'd' (offset 15)
 * - neither is '\r', so those paths return FLB_HTTP_ERROR at line 294 without reaching
 * 315+. Sharing one of the two input bytes across two positions (so the "extra" byte
 * looks independent) was tried algebraically too: whichever character then has to
 * serve as both the match's '\r'/'\n' and strtol's first character is itself
 * whitespace to strtol (since '\r'/'\n' are isspace()), which strtol skips, again
 * yielding magnitude 0 - no new value is reachable this way either.
 *
 * 274-275 need strtol's errno set via ERANGE, which needs an overflow a 3-character
 * hex string (the most this 31-byte object's position can ever offer
 * process_chunked_data) can never produce, independent of which byte is free.
 *
 * This harness keeps offset 25 symbolic (as the draft fixed it) and widens the one
 * more byte this domain supports (offset 26); lines 274,275,315,316,320,321,344,351,352
 * are partial - this is the maximum coverage the fixed 2-byte domain and the carve's
 * other fixed bytes allow. */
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
