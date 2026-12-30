/* harness.c */
#include "vp_harness.h"
#include <string.h>
#include <stdlib.h>
#include <stdint.h>

struct htree;
int huffman_tree_create_lengths(struct htree * a_tree, const unsigned int * a_bitlen);

#ifndef VP_N
#define VP_N 18
#endif
#define VP_INPUT_LAYOUT VP_INPUT_OWN

/* 2 unresolved pointer word(s) left null (cut by the capture's budget or depth) */
/* vp_region_blob vp_obj_bytes /opt/vp/work/synth_arvo48959_N18/agent/region_0.bin */
__asm__(
    ".pushsection .rodata,\"a\",@progbits\n"
    ".globl vp_obj_bytes\n.balign 8\nvp_obj_bytes:\n"
    ".incbin \"/opt/vp/work/synth_arvo48959_N18/agent/region_0.bin\"\n"
    ".popsection\n");
extern const unsigned char vp_obj_bytes[];

static void *vp_a0;
static void *vp_a1;

void vp_harness_setup(void)
{
    unsigned char *vp_obj;
    /* the engine's object stands for F's local (vp_sink_local); it must be
       registered before vp_input() is taken */
    vp_obj = (unsigned char *)vp_sink_object();
    (void)vp_obj;

    /* the carved target object (region 0): an ordinary region, allocated
       and tracked */
    unsigned char *vp_region = (unsigned char *)malloc(3032);
    vp_track(vp_region, 3032);
    memcpy(vp_region, vp_obj_bytes, 3032);
    /* relocate the carved pointer words */
    *(void **)((char *)vp_region + 2792) = (char *)vp_region + 1356;
    *(void **)((char *)vp_region + 2808) = (char *)vp_region + 1484;
    *(void **)((char *)vp_region + 2824) = (char *)vp_region + 2636;

    /* the deciding bytes: symbolic, copied where F reads them */
    unsigned char *vp_in = (unsigned char *)vp_input();
    /* leaves: input byte k is the k-th deciding byte, dealt low-order first */
    if (vp_input_size() > 0) vp_region[76] = vp_in[0];
    if (vp_input_size() > 1) vp_region[77] = vp_in[1];
    if (vp_input_size() > 2) vp_region[78] = vp_in[2];
    if (vp_input_size() > 3) vp_region[79] = vp_in[3];
    if (vp_input_size() > 4) vp_region[80] = vp_in[4];
    if (vp_input_size() > 5) vp_region[81] = vp_in[5];
    if (vp_input_size() > 6) vp_region[82] = vp_in[6];
    if (vp_input_size() > 7) vp_region[83] = vp_in[7];
    if (vp_input_size() > 8) vp_region[84] = vp_in[8];
    if (vp_input_size() > 9) vp_region[85] = vp_in[9];
    if (vp_input_size() > 10) vp_region[86] = vp_in[10];
    if (vp_input_size() > 11) vp_region[87] = vp_in[11];
    if (vp_input_size() > 12) vp_region[88] = vp_in[12];
    if (vp_input_size() > 13) vp_region[89] = vp_in[13];
    if (vp_input_size() > 14) vp_region[90] = vp_in[14];
    if (vp_input_size() > 15) vp_region[91] = vp_in[15];
    if (vp_input_size() > 16) vp_region[2818] = vp_in[16];
    if (vp_input_size() > 17) vp_region[2819] = vp_in[17];

    /* the arguments the call reads */
    vp_a0 = (void *)(vp_region + 2808);
    vp_a1 = (void *)(vp_region + 76);
}

int huffman_tree_create_lengths(struct htree * a_tree, const unsigned int * a_bitlen);
int vp_harness_call(void)
{
    return (int)(intptr_t)(huffman_tree_create_lengths((struct htree *)vp_a0, (const unsigned int *)vp_a1));
}
