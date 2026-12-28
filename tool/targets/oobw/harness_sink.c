/* harness_sink.c -- the write sink under VP_SINK_OBJECT=1.
 *
 * The object the function writes past is the engine's; the harness wires it in
 * as the argument and declares that the input ends VP_N bytes into it. It tracks
 * nothing else: the function writes only into that object. harness_reference.c
 * beside it is the same experiment for the default mode, which refuses it, since
 * a store is not a load.
 */
#include "vp_harness.h"

int oobw(unsigned char *p, size_t n);

#ifndef VP_N
#define VP_N 3
#endif

static unsigned char *h_buf;

void vp_harness_setup(void)
{
	h_buf = vp_sink_object();
	vp_untrack_all();
	vp_bound_set(h_buf, h_buf + VP_N);
}

int vp_harness_call(void)
{
	return oobw(h_buf, VP_N);
}
