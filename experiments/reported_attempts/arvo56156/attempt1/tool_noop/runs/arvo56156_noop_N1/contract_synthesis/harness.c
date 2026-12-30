/* harness.c */
#include "vp_harness.h"
#include <string.h>
#include <stdlib.h>
#include <stdint.h>

unsigned char * pdfi_read_cff_real(unsigned char * a_p, unsigned char * a_e, float * a_val);

#ifndef VP_N
#define VP_N 29
#endif
#define VP_INPUT_LAYOUT VP_INPUT_OWN

/* 7 unresolved pointer word(s) left null (cut by the capture's budget or depth) */
/* vp_region_blob vp_obj_bytes /opt/vp/work/synth_arvo56156_N1/agent/region_0.bin */
__asm__(
    ".pushsection .rodata,\"a\",@progbits\n"
    ".globl vp_obj_bytes\n.balign 8\nvp_obj_bytes:\n"
    ".incbin \"/opt/vp/work/synth_arvo56156_N1/agent/region_0.bin\"\n"
    ".popsection\n");
extern const unsigned char vp_obj_bytes[];
static const unsigned char vp_r1_bytes[8] = {
    0x00, 0x00, 0x80, 0x42, 0x4f, 0x00, 0x00, 0x00,
};

static void *vp_a0;
static void *vp_a1;
static void *vp_a2;

void vp_harness_setup(void)
{
    /* the engine's object stands for F's local (vp_sink_local); the carved
       target object is an ordinary region, allocated and tracked */
    unsigned char *vp_obj;
    vp_obj = (unsigned char *)vp_sink_object();
    (void)vp_obj;
    unsigned char *vp_region0 = (unsigned char *)malloc(32856);
    vp_track(vp_region0, 32856);
    memcpy(vp_region0, vp_obj_bytes, 32856);
    /* the other carved regions: allocated before vp_arm (pre-state), tracked */
    unsigned char *vp_r1 = (unsigned char *)malloc(8);
    vp_track(vp_r1, 8);
    memcpy(vp_r1, vp_r1_bytes, 8);
    /* relocate the carved pointer words */
    *(void **)((char *)vp_region0 + 10976) = (char *)vp_region0 + 12240;
    *(void **)((char *)vp_region0 + 10984) = (char *)vp_region0 + 14456;
    *(void **)((char *)vp_region0 + 11016) = (char *)vp_region0 + 14752;
    /* the deciding bytes: symbolic, copied where F reads them.
       sensitivity over region 0 offset 8255..8302 shows only offsets
       8255..8283 (29 bytes) change M or the reach when varied alone;
       8284 and on are read, if at all, only after the outcome is already
       fixed, so they stay at their carved (PoC) value */
    unsigned char *vp_in = (unsigned char *)vp_input();
    {
        int i, n = vp_input_size();
        for (i = 0; i < 29; i++) {
            if (i < n) ((unsigned char *)vp_region0)[8255 + i] = vp_in[i];
        }
    }
    /* the arguments the call reads */
    vp_a0 = (void *)((char *)vp_region0 + 8255);
    vp_a1 = (void *)((char *)vp_region0 + 8303);
    vp_a2 = (void *)((char *)vp_r1 + 0);
}

int vp_harness_call(void)
{
    return (int)(intptr_t)(pdfi_read_cff_real((unsigned char *)vp_a0, (unsigned char *)vp_a1, (float *)vp_a2));
}
