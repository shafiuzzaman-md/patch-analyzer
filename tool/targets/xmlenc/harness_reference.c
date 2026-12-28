#include "vp_harness.h"

typedef unsigned char xmlChar;
int xml_encoding_error(const xmlChar *cur, const xmlChar *end, xmlChar *out);

#ifndef VP_N
#define VP_N 4
#endif
#define VP_SLACK 8

static xmlChar h_buf[VP_N + VP_SLACK];
static xmlChar h_out[8];

void vp_harness_setup(void)
{
	klee_make_symbolic(h_buf, sizeof h_buf, "nptr");
#ifdef VP_ZERO_SLACK
	for (unsigned i = VP_N; i < sizeof h_buf; i++)
		klee_assume(h_buf[i] == 0);
#endif
	for (unsigned i = 0; i < sizeof h_out; i++) h_out[i] = 0;
	vp_untrack_all();
	vp_track(h_out, sizeof h_out);
	/* E = ctxt->input->end */
	vp_bound_set(h_buf, h_buf + VP_N);
}

int vp_harness_call(void)
{
	/* the parse position inside the chunk, which is what makes end - cur vary */
	unsigned off = h_buf[0] & 3u;
	return xml_encoding_error(h_buf + off, h_buf + VP_N, h_out);
}
