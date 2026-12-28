/* harness.c */
#include "vp_harness.h"
#include <string.h>
#include <stdlib.h>
#include <stdint.h>

struct vp__jsmntok_t;
void * parse_primitive(const char * a_js, struct vp__jsmntok_t * a_tokens, int * a_index);

#ifndef VP_N
#define VP_N 17
#endif
#define VP_INPUT_LAYOUT VP_INPUT_OWN

static const unsigned char vp_obj_bytes[1] = {
    0x33,
};
/* vp_region_blob vp_r1_bytes /opt/vp/work/synth_arvo44089_N17/agent/region_1.bin */
__asm__(
    ".pushsection .rodata,\"a\",@progbits\n"
    ".globl vp_r1_bytes\n.balign 8\nvp_r1_bytes:\n"
    ".incbin \"/opt/vp/work/synth_arvo44089_N17/agent/region_1.bin\"\n"
    ".popsection\n");
extern const unsigned char vp_r1_bytes[];
static const unsigned char vp_r2_bytes[4] = {
    0x00, 0x00, 0x00, 0x00,
};

static void *vp_a0;
static void *vp_a1;
static void *vp_a2;

/* replay: the results of F's calls in the run on the PoC (test carving) */
__attribute__((weak)) void vp_rr_past(void);   /* the runtime's (vp_probes.c), where linked */
__attribute__((weak)) void vp_rr_past_c(int);  /* the same, naming the callee */
const char vp_rr_names[] = "shim_strncmp";
static unsigned char *vp_rr_reg[3];
unsigned char *vp_rr_region(int r) { return r >= 0 && r < 3 ? vp_rr_reg[r] : 0; }
static unsigned vp_rr_seq[1];
static int vp_rr_kept(const unsigned char *a)
{
    if (vp_rr_reg[1] && a >= vp_rr_reg[1] + 0 && a < vp_rr_reg[1] + 1) return 1;
    if (vp_rr_reg[1] && a >= vp_rr_reg[1] + 1 && a < vp_rr_reg[1] + 2) return 1;
    if (vp_rr_reg[1] && a >= vp_rr_reg[1] + 2 && a < vp_rr_reg[1] + 3) return 1;
    if (vp_rr_reg[1] && a >= vp_rr_reg[1] + 3 && a < vp_rr_reg[1] + 4) return 1;
    if (vp_rr_reg[1] && a >= vp_rr_reg[1] + 4 && a < vp_rr_reg[1] + 5) return 1;
    if (vp_rr_reg[1] && a >= vp_rr_reg[1] + 5 && a < vp_rr_reg[1] + 6) return 1;
    if (vp_rr_reg[1] && a >= vp_rr_reg[1] + 6 && a < vp_rr_reg[1] + 7) return 1;
    if (vp_rr_reg[1] && a >= vp_rr_reg[1] + 7 && a < vp_rr_reg[1] + 8) return 1;
    if (vp_rr_reg[1] && a >= vp_rr_reg[1] + 8 && a < vp_rr_reg[1] + 9) return 1;
    if (vp_rr_reg[1] && a >= vp_rr_reg[1] + 9 && a < vp_rr_reg[1] + 10) return 1;
    if (vp_rr_reg[1] && a >= vp_rr_reg[1] + 10 && a < vp_rr_reg[1] + 11) return 1;
    if (vp_rr_reg[1] && a >= vp_rr_reg[1] + 11 && a < vp_rr_reg[1] + 12) return 1;
    if (vp_rr_reg[2] && a >= vp_rr_reg[2] + 0 && a < vp_rr_reg[2] + 1) return 1;
    if (vp_rr_reg[2] && a >= vp_rr_reg[2] + 1 && a < vp_rr_reg[2] + 2) return 1;
    if (vp_rr_reg[2] && a >= vp_rr_reg[2] + 2 && a < vp_rr_reg[2] + 3) return 1;
    if (vp_rr_reg[2] && a >= vp_rr_reg[2] + 3 && a < vp_rr_reg[2] + 4) return 1;
    if (vp_rr_reg[0] && a >= vp_rr_reg[0] + 0 && a < vp_rr_reg[0] + 1) return 1;
    return 0;
}
static void vp_rr_put(void *d, const unsigned char *w, unsigned long n)
{
    unsigned char *q = (unsigned char *)d;
    for (unsigned long i = 0; i < n; i++) if (!vp_rr_kept(q + i)) q[i] = w[i];
}
unsigned long long vp_rr_ret(int c)
{
    unsigned k = vp_rr_seq[c]++;
    switch (c) {
    case 0: switch (k) {  /* shim_strncmp */
        case 0: return 0x1ULL;
        case 1: return 0x1ULL;
        case 2: return 0x1ULL;
        } break;
    }
    if (vp_rr_past_c) vp_rr_past_c(c); else if (vp_rr_past) vp_rr_past();   /* counted and named (engine: past_recording) */
    return 0;   /* past the recording: a stub's zero */
}
__attribute__((weak)) void vp_rr_mismatch(void);   /* the runtime's (vp_probes.c), where linked */
unsigned vp_rr_mm_n;
unsigned long long vp_rr_mm[8][5];
void vp_rr_arg(int c, int k, unsigned long long v, int n)
{
    unsigned vp_s = vp_rr_seq[c];
    unsigned long long vp_r = 0, vp_m;
    int vp_rn = 0;
    switch (c) {
    case 0: switch (vp_s) {  /* shim_strncmp */
        case 0: switch (k) {
            case 2: vp_r = 0x1ULL; vp_rn = 8; break;
            default: return;
            } break;
        case 1: switch (k) {
            case 2: vp_r = 0x1ULL; vp_rn = 8; break;
            default: return;
            } break;
        case 2: switch (k) {
            case 2: vp_r = 0x1ULL; vp_rn = 8; break;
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
static const unsigned vp_rr_count[1] = {3U};
int vp_rr_left(int c)
{
    return vp_rr_seq[c] < vp_rr_count[c];
}
static const unsigned long vp_rr_size[3] = {1UL, 4096UL, 4UL};
static const unsigned long vp_rr_alloc[3] = {1UL, 4096UL, 4UL};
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
    unsigned k = vp_rr_seq[c];
    if (!p) return;
    switch (c) {
    }
}

/* VP_UNREACHABLE: lines 447-452 (the '.'-continuation / float path) cannot be reached
 * from this entry state. Reaching line 439's digit/'-' guard requires tokens[0].start=0,
 * tokens[0].end=1 (str_len=1) -- end=0 makes strncmp("false",str_val,0) match trivially
 * (jplist.c:431, n=0 always compares equal) before line 439 is ever evaluated. With
 * str_len=1, line 441's strtol(str_val,&endp,10) (jplist.c:441) has no length argument
 * at all -- real strtol keeps scanning raw memory past str_val[0] to decide whether more
 * digits follow, and the target object (region 0, 1 byte, its real allocation size) has
 * no valid byte at offset 1. So every path that reaches line 439's branch always reads
 * one byte past the 1-byte object at line 441 before endp could ever be computed, making
 * line 441 fail M before 442-452 can run, regardless of tokens[0].end's value (the token's
 * length field is read only by strncmp's n at 431/433/435, never by strtol itself).
 */

void vp_harness_setup(void)
{
    unsigned char *vp_obj = (unsigned char *)vp_sink_object();
    memcpy(vp_obj, vp_obj_bytes, 1);
    unsigned char *vp_r1 = (unsigned char *)malloc(4096);
    vp_track(vp_r1, 4096);
    memcpy(vp_r1, vp_r1_bytes, 4096);
    unsigned char *vp_r2 = (unsigned char *)malloc(4);
    vp_track(vp_r2, 4);
    memcpy(vp_r2, vp_r2_bytes, 4);
    vp_rr_reg[0] = (unsigned char *)vp_obj;
    vp_rr_reg[1] = (unsigned char *)vp_r1;
    vp_rr_reg[2] = (unsigned char *)vp_r2;
    memset(vp_rr_seq, 0, sizeof vp_rr_seq);
    vp_track(vp_rr_seq, sizeof vp_rr_seq);
    unsigned char *vp_in = (unsigned char *)vp_input();
    if (vp_input_size() > 0) ((unsigned char *)vp_r1)[0] = vp_in[0];
    if (vp_input_size() > 1) ((unsigned char *)vp_r1)[1] = vp_in[1];
    if (vp_input_size() > 2) ((unsigned char *)vp_r1)[2] = vp_in[2];
    if (vp_input_size() > 3) ((unsigned char *)vp_r1)[3] = vp_in[3];
    if (vp_input_size() > 4) ((unsigned char *)vp_r1)[4] = vp_in[4];
    if (vp_input_size() > 5) ((unsigned char *)vp_r1)[5] = vp_in[5];
    if (vp_input_size() > 6) ((unsigned char *)vp_r1)[6] = vp_in[6];
    if (vp_input_size() > 7) ((unsigned char *)vp_r1)[7] = vp_in[7];
    if (vp_input_size() > 8) ((unsigned char *)vp_r1)[8] = vp_in[8];
    if (vp_input_size() > 9) ((unsigned char *)vp_r1)[9] = vp_in[9];
    if (vp_input_size() > 10) ((unsigned char *)vp_r1)[10] = vp_in[10];
    if (vp_input_size() > 11) ((unsigned char *)vp_r1)[11] = vp_in[11];
    if (vp_input_size() > 12) ((unsigned char *)vp_r2)[0] = vp_in[12];
    if (vp_input_size() > 13) ((unsigned char *)vp_r2)[1] = vp_in[13];
    if (vp_input_size() > 14) ((unsigned char *)vp_r2)[2] = vp_in[14];
    if (vp_input_size() > 15) ((unsigned char *)vp_r2)[3] = vp_in[15];
    if (vp_input_size() > 16) ((unsigned char *)vp_obj)[0] = vp_in[16];
    { uint64_t vp_c = 0; memcpy(&vp_c, (char *)vp_r1 + 4, 4); klee_assume(vp_c <= 1ULL); } /* vp_domain_rule: cursor bound */
    { uint64_t vp_c = 0; memcpy(&vp_c, (char *)vp_r1 + 8, 4); klee_assume(vp_c <= 1ULL); } /* vp_domain_rule: cursor bound */
    /* VP_RANGE_PLAN
     * tokens[0].start, tokens[0].end (input bytes 4-7, 8-11): assume=(vp_in[8] + (vp_in[9]<<8) + (vp_in[10]<<16) + (vp_in[11]<<24)) >= (vp_in[4] + (vp_in[5]<<8) + (vp_in[6]<<16) + (vp_in[7]<<24)); source=src-vul/libplist/src/jsmn.c:54, src-vul/libplist/src/jsmn.c:55
     */
    klee_assume((vp_in[8] + (vp_in[9]<<8) + (vp_in[10]<<16) + (vp_in[11]<<24)) >= (vp_in[4] + (vp_in[5]<<8) + (vp_in[6]<<16) + (vp_in[7]<<24)));
    vp_a0 = (void *)((char *)vp_obj + 0);
    vp_a1 = (void *)((char *)vp_r1 + 0);
    vp_a2 = (void *)((char *)vp_r2 + 0);
}

int vp_harness_call(void)
{
    return (int)(intptr_t)(parse_primitive((const char *)vp_a0, (struct vp__jsmntok_t *)vp_a1, (int *)vp_a2));
}
