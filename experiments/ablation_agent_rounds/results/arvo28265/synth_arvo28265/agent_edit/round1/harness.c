/* harness.c */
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
 * flb_errno_print: influences=none; preserves=bypass; constraint=none; writes=nothing process_chunked_data reads (void return); how=left at the build's automatic zero-return stub for this unresolved external; the PoC run never called it (reached only past the errno branch at lines 272-273, which is never taken in this domain: errno is replayed at 0 throughout, and the longest hex string strtol ever sees here is 3 characters, far short of overflowing LONG_MAX/LONG_MIN, so ERANGE cannot occur).
 * labs: influences=functionality; preserves=bypass; constraint=none; writes=nothing on the path to the reported access at line 293 (labs is only called at line 335, strictly after that check already returned); how=left at the build's automatic zero-return stub; the PoC run never called it, and callee_effects places its only effect on a store that outlives process_chunked_data, off the slice to the reported access.
 */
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
    if (vp_rr_reg[1] && a >= vp_rr_reg[1] + 25 && a < vp_rr_reg[1] + 26) return 1;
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
/* a recorded write of n bytes at p + off: checked against M as an access based on p (vp_probes.c);
   applied where it lies inside the recorded object, or inside the allocation the harness holds whole
   for another region; past the target object M has failed and it is not applied; past another
   region's allocation the path ends with that cause (vp_replay_dropped) */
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
    return 1;   /* not a carved region: as recorded */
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
    /* the engine's object (vp_sink_object), filled with the carve */
    unsigned char *vp_obj = (unsigned char *)vp_sink_object();
    memcpy(vp_obj, vp_obj_bytes, 31);
    /* the other carved regions: allocated before vp_arm (pre-state), tracked */
    unsigned char *vp_r0 = (unsigned char *)malloc(216);
    vp_track(vp_r0, 216);
    memcpy(vp_r0, vp_r0_bytes, 216);
    /* the restored regions, for the replayed results that point into them */
    vp_rr_reg[0] = (unsigned char *)vp_r0;
    vp_rr_reg[1] = (unsigned char *)vp_obj;
    memset(vp_rr_seq, 0, sizeof vp_rr_seq);
    vp_track(vp_rr_seq, sizeof vp_rr_seq);
    /* relocate the carved pointer words */
    *(void **)((char *)vp_r0 + 144) = (char *)vp_obj + 25;
    *(void **)((char *)vp_r0 + 152) = (char *)vp_obj + 25;
    *(void **)((char *)vp_r0 + 160) = (char *)vp_obj + 25;
    *(void **)((char *)vp_r0 + 176) = (char *)vp_obj + 0;
    /* the deciding bytes: symbolic, copied where F reads them. Only offset 25 is an
       input location: the PoC file's own second byte (0x00) is not consumed here -
       widening it onto any other carved byte (tried: offset 26) breaks C1, since the
       carve's own value there (0x41) is what the PoC run actually had, and the real
       PoC input's second byte is unrelated padding, not a second deciding byte.
       check_domain confirms offset 25 alone passes D1-D5 (the PoC's '-' is the only
       value of 256 that fails M when varied alone; the rest return cleanly), and
       run_widening/check_domain over offsets 25-30 together show lines 315-352 and
       274-275 are unreachable from this carve: with only offset 25 free, strstr
       always finds "\r\n" at the fixed offset 28 (bytes 26='A',27='F' block any
       earlier match), pinning p at offset 30; no hex string strtol can build from a
       single leading byte plus the fixed "AF" suffix parses to 0 (needed for val==2,
       the "last chunk" / errno-ERANGE branches), and the suffix bytes at 28-30 are
       fixed '\r','\n',NUL so no other continuation is reachable either. */
    unsigned char *vp_in = (unsigned char *)vp_input();
    if (vp_input_size() > 0) vp_obj[25] = vp_in[0];
    /* the arguments the call reads */
    vp_a0 = (void *)((char *)vp_r0 + 0);
}

int vp_harness_call(void)
{
    return (int)(intptr_t)(process_chunked_data((struct flb_http_client *)vp_a0));
}
