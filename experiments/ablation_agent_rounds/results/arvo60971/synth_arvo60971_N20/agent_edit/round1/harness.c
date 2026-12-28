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
static const unsigned char vp_r1_bytes[8] = {0, 0, 0, 0, 0, 0, 0, 0};
static const unsigned char vp_r2_bytes[8] = {0, 0, 0, 0, 0, 0, 0, 0};

/* vp_rr_names is kept empty: every callee the module defines (extract_word,
 * fuzz_find_object, fuzz_pkcs11_initialize, get_buffer, set_mechanism) runs its
 * own real code (replay drop), which is the only way set_mechanism/get_buffer's
 * real parsing of region 0 and fuzz_pkcs11_initialize's `p11 = &pkcs11_function_list_3_0;`
 * (needed by every p11-> call on the slice, including the C_VerifyUpdate at the
 * impacted line 518) actually run; nothing is replayed from the PoC capture.
 * The draft's replay left p11 NULL (fuzz_pkcs11_initialize was never really
 * run), which faulted at fuzz_pkcs11.c:499 before the reported access -
 * exactly the environment gap the relaxation's finding named. */
const char vp_rr_names[] = "";
static unsigned char *vp_rr_reg[3];
unsigned char *vp_rr_region(int r) { return r >= 0 && r < 3 ? vp_rr_reg[r] : 0; }

static void *vp_a0;
static void *vp_a1;

void vp_harness_setup(void)
{
    unsigned char *vp_obj = (unsigned char *)vp_sink_object();
    memcpy(vp_obj, vp_obj_bytes, 2268);
    /* region 1 (global p11) and region 2 (global context) are dead at F's
     * entry: test_verify never reads p11/context before line 496 overwrites
     * them (fuzz_pkcs11_initialize's first lines: `p11 = &pkcs11_function_list_3_0;
     * context = NULL;`), so their carved pre-state is kept (tracked) but never
     * read; recorded assumption, FAITHFUL-4. */
    unsigned char *vp_r1 = (unsigned char *)malloc(8);
    vp_track(vp_r1, 8);
    memcpy(vp_r1, vp_r1_bytes, 8);
    unsigned char *vp_r2 = (unsigned char *)malloc(8);
    vp_track(vp_r2, 8);
    memcpy(vp_r2, vp_r2_bytes, 8);
    vp_rr_reg[0] = vp_obj;
    vp_rr_reg[1] = vp_r1;
    vp_rr_reg[2] = vp_r2;

    unsigned char *vp_in = (unsigned char *)vp_input();
    /* argument 1 (size_t size), 8 bytes, low-order first, unsigned: the
     * entry parameter of test_verify (fuzz_pkcs11.c:460); bounded above by
     * vp_pair_bound via vp_object_end (vp_a0's remaining length), so no
     * extra VP_RANGE_PLAN line is needed here. */
    { uint64_t vp_v = (uint64_t)(2267ULL);
      if (vp_input_size() > 0) ((unsigned char*)&vp_v)[0] = vp_in[0];
      if (vp_input_size() > 1) ((unsigned char*)&vp_v)[1] = vp_in[1];
      if (vp_input_size() > 2) ((unsigned char*)&vp_v)[2] = vp_in[2];
      if (vp_input_size() > 3) ((unsigned char*)&vp_v)[3] = vp_in[3];
      if (vp_input_size() > 4) ((unsigned char*)&vp_v)[4] = vp_in[4];
      if (vp_input_size() > 5) ((unsigned char*)&vp_v)[5] = vp_in[5];
      if (vp_input_size() > 6) ((unsigned char*)&vp_v)[6] = vp_in[6];
      if (vp_input_size() > 7) ((unsigned char*)&vp_v)[7] = vp_in[7];
      vp_a1 = (void*)(uintptr_t)vp_v; }
    /* region 0 offset 12: the low byte of get_buffer's first length prefix
     * (fuzzer_tool.c/closure.h get_buffer: len = *(uint16_t*)*buf % 256,
     * a power of two, so only this byte matters - sensitivity confirmed
     * offset 12 changes reach while offset 13 does not). */
    if (vp_input_size() > 8) vp_obj[12] = vp_in[8];
    vp_a0 = (void *)(vp_obj + 1);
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
    vp_pair_bound(vp_a0, (unsigned long long)(uintptr_t)vp_a1);
    test_verify((const unsigned char *)vp_a0, (unsigned long)(uintptr_t)vp_a1);
    return 0;
}
