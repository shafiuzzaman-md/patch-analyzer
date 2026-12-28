/* harness.c */
#include "vp_harness.h"
#include <string.h>
#include <stdlib.h>
#include <stdint.h>

unsigned char * pdfi_read_cff_real(unsigned char * a_p, unsigned char * a_e, float * a_val);

#ifndef VP_N
#define VP_N 1
#endif
#define VP_INPUT_LAYOUT VP_INPUT_OWN

/* the domain agent's input plan, checked by the gate (D1-D3, D5): 1 input
   byte at region 0 offset 8255 (the draft's own location, kept so the
   domain is widened, not narrowed); the same byte also drives offset 8267,
   which run_widening's step 2 showed splits the domain on its own (some
   values fail M at pdf_font1C.c:739, some return cleanly) while every other
   byte of region 0 stays at its carved (PoC) value */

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
static unsigned char *vp_obj;

void vp_harness_setup(void)
{
    /* the engine's object stands for F's local (vp_sink_local); the carved
       target object is an ordinary region, allocated and tracked under its
       own name (vp_tgt) so vp_obj can hold the sink's object */
    vp_obj = (unsigned char *)vp_sink_object();
    unsigned char *vp_tgt = (unsigned char *)malloc(32856);
    vp_track(vp_tgt, 32856);
    memcpy(vp_tgt, vp_obj_bytes, 32856);
    /* the other carved regions: allocated before vp_arm (pre-state), tracked */
    unsigned char *vp_r1 = (unsigned char *)malloc(8);
    vp_track(vp_r1, 8);
    memcpy(vp_r1, vp_r1_bytes, 8);
    /* relocate the carved pointer words */
    *(void **)((char *)vp_tgt + 10976) = (char *)vp_tgt + 12240;
    *(void **)((char *)vp_tgt + 10984) = (char *)vp_tgt + 14456;
    *(void **)((char *)vp_tgt + 11016) = (char *)vp_tgt + 14752;
    /* the deciding byte: symbolic, copied where F reads it (and, as a
       widening, into the second deciding offset it alone also controls) */
    unsigned char *vp_in = (unsigned char *)vp_input();
    if (vp_input_size() > 0) {
        vp_tgt[8255] = vp_in[0];
        vp_tgt[8267] = vp_in[0];
    }
    /* the arguments the call reads */
    vp_a0 = (void *)((char *)vp_tgt + 8255);
    vp_a1 = (void *)((char *)vp_tgt + 8303);
    vp_a2 = (void *)((char *)vp_r1 + 0);
}

int vp_harness_call(void)
{
    return (int)(intptr_t)(pdfi_read_cff_real((unsigned char *)vp_a0, (unsigned char *)vp_a1, (float *)vp_a2));
}
