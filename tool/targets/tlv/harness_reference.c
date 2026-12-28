#include "vp_harness.h"

int parse_tlv(const unsigned char *buf, size_t len, int *out);

#ifndef VP_N
#define VP_N 3
#endif
#define VP_SLACK 8

static unsigned char h_buf[VP_N + VP_SLACK];
static int           h_out;

void vp_harness_setup(void)
{
	klee_make_symbolic(h_buf, sizeof h_buf, "nptr");
#ifdef VP_ZERO_SLACK
	for (unsigned i = VP_N; i < sizeof h_buf; i++)
		klee_assume(h_buf[i] == 0);
#endif
	h_out = 0;
	vp_untrack_all();
	vp_track(&h_out, sizeof h_out);
	vp_bound_set(h_buf, h_buf + VP_N);      /* E = buf + len */
}

int vp_harness_call(void)
{
	return parse_tlv(h_buf, VP_N, &h_out);
}
