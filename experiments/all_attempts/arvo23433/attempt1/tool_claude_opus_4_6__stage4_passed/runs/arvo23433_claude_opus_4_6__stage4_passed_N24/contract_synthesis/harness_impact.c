/* harness.c */
#include "vp_harness.h"
#include <klee/klee.h>
#include <string.h>
#include <stdlib.h>
#include <stdint.h>

int findNextBorderPixel(int a_w, int a_h, unsigned int * a_data, int a_wpl, int a_px, int a_py, int * a_pqpos, int * a_pnpx, int * a_pnpy);

#ifndef VP_N
#define VP_N 24
#endif
#define VP_INPUT_LAYOUT VP_INPUT_OWN

/* vp_region_blob vp_obj_bytes /opt/vp/work/impact_arvo23433_N24_claude_opus_4_6__stage4_passed_sink/harness/region_0.bin */
__asm__(
    ".pushsection .rodata,\"a\",@progbits\n"
    ".globl vp_obj_bytes\n.balign 8\nvp_obj_bytes:\n"
    ".incbin \"/opt/vp/work/impact_arvo23433_N24_claude_opus_4_6__stage4_passed_sink/harness/region_0.bin\"\n"
    ".popsection\n");
extern const unsigned char vp_obj_bytes[];
static const unsigned char vp_r1_bytes[4] = {
    0x04, 0x00, 0x00, 0x00,
};
static const unsigned char vp_r2_bytes[4] = {
    0x1f, 0x02, 0x00, 0x00,
};
static const unsigned char vp_r3_bytes[4] = {
    0x03, 0x00, 0x00, 0x00,
};
static const unsigned char vp_r4_bytes[8] = {
    0x06, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00,
};
static const unsigned char vp_r5_bytes[8] = {
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
};
static const unsigned char vp_r6_bytes[8] = {
    0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
};

static void *vp_a0;
static void *vp_a1;
static void *vp_a2;
static void *vp_a3;
static void *vp_a4;
static void *vp_a5;
static void *vp_a6;
static void *vp_a7;
static void *vp_a8;

/* VP_RANGE_PLAN
 * wpl (argument 3): values=[1, 18]; callers=ccbord.c:945, ccbord.c:957, ccbord.c:1032, ccbord.c:1042; source=pix1.c:345 (data = pix_malloc(4LL*wpl*height): the 288-byte object the carve gives findNextBorderPixel is allocated as exactly 4*wpl*height bytes, so with height=4 fixed at argument 1, a wpl above 18 would require an object bigger than the one actually carved; pix1.c:505-506 bounds wpl below 2^24 generally, 345 ties it to this object's real size)
 * px (argument 4): values=[0, 571]; callers=ccbord.c:945, ccbord.c:957, ccbord.c:1032, ccbord.c:1042; source=ccbord.c:925 (nextOnPixelInRaster searches within pixb, whose width is argument 0), ccbord.c:736 (for (x = xh + boxt->x; x < w; x++) bounds the hole border's xs below w), ccbord.c:953, ccbord.c:961, ccbord.c:1038, ccbord.c:1046 (px = npx; carried from the previous call's output, which on the first out-of-bounds step is still the last in-bounds P the walk reached)
 * py (argument 5): values=[0, 3]; callers=ccbord.c:945, ccbord.c:957, ccbord.c:1032, ccbord.c:1042; source=ccbord.c:940 (pixGetDimensions(pixb, &w, &h, NULL) gives argument 1's bound), ccbord.c:1026 (h = pixGetHeight(pixs)), ccbord.c:954, ccbord.c:962, ccbord.c:1039, ccbord.c:1047 (py = npy; carried from the previous call's output)
 */

void vp_harness_setup(void)
{
    unsigned char *vp_obj = (unsigned char *)vp_sink_object();
    memcpy(vp_obj, vp_obj_bytes, 288);
    unsigned char *vp_r1 = (unsigned char *)malloc(4);
    vp_track(vp_r1, 4);
    memcpy(vp_r1, vp_r1_bytes, 4);
    unsigned char *vp_r2 = (unsigned char *)malloc(4);
    vp_track(vp_r2, 4);
    memcpy(vp_r2, vp_r2_bytes, 4);
    unsigned char *vp_r3 = (unsigned char *)malloc(4);
    vp_track(vp_r3, 4);
    memcpy(vp_r3, vp_r3_bytes, 4);
    unsigned char *vp_r4 = (unsigned char *)malloc(8);
    vp_track(vp_r4, 8);
    memcpy(vp_r4, vp_r4_bytes, 8);
    unsigned char *vp_r5 = (unsigned char *)malloc(8);
    vp_track(vp_r5, 8);
    memcpy(vp_r5, vp_r5_bytes, 8);
    unsigned char *vp_r6 = (unsigned char *)malloc(8);
    vp_track(vp_r6, 8);
    memcpy(vp_r6, vp_r6_bytes, 8);
    /* the deciding bytes: symbolic, copied where F reads them */
    unsigned char *vp_in = (unsigned char *)vp_input();
    /* leaves: input byte k is the k-th deciding byte, dealt low-order first */
    if (vp_input_size() > 4) ((unsigned char *)vp_obj)[0] = vp_in[4];
    if (vp_input_size() > 5) ((unsigned char *)vp_obj)[1] = vp_in[5];
    if (vp_input_size() > 6) ((unsigned char *)vp_obj)[2] = vp_in[6];
    if (vp_input_size() > 7) ((unsigned char *)vp_obj)[3] = vp_in[7];
    if (vp_input_size() > 8) ((unsigned char *)vp_obj)[4] = vp_in[8];
    if (vp_input_size() > 9) ((unsigned char *)vp_obj)[5] = vp_in[9];
    if (vp_input_size() > 10) ((unsigned char *)vp_obj)[6] = vp_in[10];
    if (vp_input_size() > 11) ((unsigned char *)vp_obj)[7] = vp_in[11];
    if (vp_input_size() > 20) ((unsigned char *)vp_r1)[0] = vp_in[20];
    if (vp_input_size() > 21) ((unsigned char *)vp_r1)[1] = vp_in[21];
    if (vp_input_size() > 22) ((unsigned char *)vp_r1)[2] = vp_in[22];
    if (vp_input_size() > 23) ((unsigned char *)vp_r1)[3] = vp_in[23];
    vp_a0 = (void *)(uintptr_t)(572ULL);
    vp_a1 = (void *)(uintptr_t)(4ULL);
    vp_a2 = (void *)((char *)vp_obj + 0);
    { uint64_t vp_v = (uint64_t)(18ULL);
      if (vp_input_size() > 12) ((unsigned char *)&vp_v)[0] = vp_in[12];
      if (vp_input_size() > 13) ((unsigned char *)&vp_v)[1] = vp_in[13];
      if (vp_input_size() > 14) ((unsigned char *)&vp_v)[2] = vp_in[14];
      if (vp_input_size() > 15) ((unsigned char *)&vp_v)[3] = vp_in[15];
      vp_a3 = (void *)(uintptr_t)vp_v; }
    klee_assume((int32_t)(intptr_t)vp_a3 >= 1);
    klee_assume((int32_t)(intptr_t)vp_a3 <= 18);
    { uint64_t vp_v = (uint64_t)(543ULL);
      if (vp_input_size() > 0) ((unsigned char *)&vp_v)[0] = vp_in[0];
      if (vp_input_size() > 1) ((unsigned char *)&vp_v)[1] = vp_in[1];
      if (vp_input_size() > 2) ((unsigned char *)&vp_v)[2] = vp_in[2];
      if (vp_input_size() > 3) ((unsigned char *)&vp_v)[3] = vp_in[3];
      vp_a4 = (void *)(uintptr_t)vp_v; }
    klee_assume((int32_t)(intptr_t)vp_a4 >= 0);
    klee_assume((int32_t)(intptr_t)vp_a4 <= 571);
    { uint64_t vp_v = (uint64_t)(3ULL);
      if (vp_input_size() > 16) ((unsigned char *)&vp_v)[0] = vp_in[16];
      if (vp_input_size() > 17) ((unsigned char *)&vp_v)[1] = vp_in[17];
      if (vp_input_size() > 18) ((unsigned char *)&vp_v)[2] = vp_in[18];
      if (vp_input_size() > 19) ((unsigned char *)&vp_v)[3] = vp_in[19];
      vp_a5 = (void *)(uintptr_t)vp_v; }
    klee_assume((int32_t)(intptr_t)vp_a5 >= 0);
    klee_assume((int32_t)(intptr_t)vp_a5 <= 3);
    vp_a6 = (void *)((char *)vp_r1 + 0);
    vp_a7 = (void *)((char *)vp_r2 + 0);
    vp_a8 = (void *)((char *)vp_r3 + 0);
}

int vp_harness_call(void)
{
    return (int)(intptr_t)(findNextBorderPixel((int)(uintptr_t)vp_a0, (int)(uintptr_t)vp_a1, (unsigned int *)vp_a2, (int)(uintptr_t)vp_a3, (int)(uintptr_t)vp_a4, (int)(uintptr_t)vp_a5, (int *)vp_a6, (int *)vp_a7, (int *)vp_a8));
}
