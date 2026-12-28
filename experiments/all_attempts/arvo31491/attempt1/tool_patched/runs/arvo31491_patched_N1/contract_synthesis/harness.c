/* harness.c */
#include "vp_harness.h"
#include <string.h>
#include <stdlib.h>
#include <stdint.h>

void unescape_tag(char * a_tag);

#ifndef VP_N
#define VP_N 1
#endif
#define VP_INPUT_LAYOUT VP_INPUT_OWN

static const unsigned char vp_obj_bytes[15] = {
    0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x57, 0x5f, 0x54, 0x7c, 0x5c, 0x5c, 0x5c, 0x5c, 0x5c, 0x00,
};

static void *vp_a0;

void vp_harness_setup(void)
{
    /* the engine's object (vp_sink_object), filled with the carve */
    unsigned char *vp_obj = (unsigned char *)vp_sink_object();
    memcpy(vp_obj, vp_obj_bytes, 15);
    /* the deciding bytes: symbolic, copied where F reads them */
    unsigned char *vp_in = (unsigned char *)vp_input();
    /* leaves: input byte k is the k-th deciding byte, dealt low-order first */
    if (vp_input_size() > 0) ((unsigned char *)vp_obj)[13] = vp_in[0];
    /* the arguments the call reads */
    vp_a0 = (void *)((char *)vp_obj + 0);
}

int vp_harness_call(void)
{
    unescape_tag((char *)vp_a0);
    return 0;
}
