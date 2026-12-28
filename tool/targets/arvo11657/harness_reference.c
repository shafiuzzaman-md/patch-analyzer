#include "vp_harness.h"
#include "beint.h"

#ifndef VP_N
#define VP_N 3
#endif
#define VP_SLACK 8              /* live memory past the declared end, so an overrun does not fault */

#ifdef VP_SINK_OBJECT
static unsigned char *h_buf;    /* the engine's object: VP_N bytes, then live redzone */
#else
static unsigned char  h_buf[VP_N + VP_SLACK];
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
#endif
	vp_untrack_all();
	vp_bound_set(h_buf, h_buf + VP_N);      /* E = the end of the object the cursor walks */
}

int vp_harness_call(void)
{
	/* The cursor the caller hands in, as the artifact's driver.c models it: the
	 * last three positions of the object, so the domain holds a read wholly
	 * inside it, a read that straddles its end, and a read wholly past it. */
	unsigned off = (unsigned)(VP_N - 2) + (h_buf[0] % 3u);
	return beint2_read((const BEInt2 *)(h_buf + off));
}
