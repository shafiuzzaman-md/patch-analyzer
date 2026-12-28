#include "vp_harness.h"

int hextoint(char * src, unsigned int len);

#ifndef VP_N
#define VP_N 2                  /* the declared input length: the domain is all VP_N-byte inputs */
#endif
#define VP_SLACK 8

#ifdef VP_SINK_OBJECT
static char       *h_buf;           /* the engine's object: VP_N bytes, then live redzone */
#else
static char        h_buf[VP_N + VP_SLACK];
#endif

void vp_harness_setup(void)
{
#ifdef VP_SINK_OBJECT
	h_buf = vp_sink_object();
#else
	klee_make_symbolic(h_buf, sizeof h_buf, "nptr");
#ifdef VP_ZERO_SLACK
	for (unsigned i = VP_N; i < sizeof h_buf; i++)
		klee_assume(h_buf[i] == 0);
#endif
	vp_untrack_all();
#endif
	vp_bound_set(h_buf, h_buf + VP_N);      /* E = src + len */
}

int vp_harness_call(void)
{
	return hextoint((char *)h_buf, (unsigned int)VP_N);
}
