/* harness_reference.c -- case_cb for the default mode: a static
 * array with live slack past the declared end, as the other cases declare. The
 * callback the module calls, vp_cb, is defined here (cb.h). */
#include "vp_harness.h"
#include "cb.h"

int f(unsigned char *p, size_t n, unsigned char *err);

#ifndef VP_N
#define VP_N 3
#endif
#define VP_SLACK 8

static unsigned char h_buf[VP_N + VP_SLACK];
static unsigned char h_err;

void vp_harness_setup(void)
{
	klee_make_symbolic(h_buf, sizeof h_buf, "nptr");
#ifdef VP_ZERO_SLACK
	for (unsigned i = VP_N; i < sizeof h_buf; i++) klee_assume(h_buf[i] == 0);
#endif
	h_err = 0;
	vp_untrack_all();
	vp_track(&h_err, sizeof h_err);
	vp_bound_set(h_buf, h_buf + VP_N);      /* E = p + n */
}

int vp_harness_call(void)
{
	return f(h_buf, VP_N, &h_err);
}
