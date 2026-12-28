#include "vp_harness.h"

int sum_bytes(const unsigned char *p, size_t n);

#ifndef VP_N
#define VP_N 3
#endif
#define VP_SLACK 8

static unsigned char h_buf[VP_N + VP_SLACK];

void vp_harness_setup(void)
{
	klee_make_symbolic(h_buf, sizeof h_buf, "nptr");
#ifdef VP_ZERO_SLACK
	for (unsigned i = VP_N; i < sizeof h_buf; i++)
		klee_assume(h_buf[i] == 0);
#endif
	vp_untrack_all();
	vp_bound_set(h_buf, h_buf + VP_N);      /* E = p + n */
}

int vp_harness_call(void)
{
	return sum_bytes(h_buf, VP_N);
}
