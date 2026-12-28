/* harness_reference.c -- the buffer sits behind a struct field; E = b->buf + b->cap.
 */
#include "vp_harness.h"
#include "br.h"
#ifndef VP_N
#define VP_N 2
#endif
#define VP_SLACK 8
static unsigned char h_buf[VP_N + VP_SLACK];
static unsigned char h_alt[1];
static struct br h_br;
void vp_harness_setup(void)
{
	klee_make_symbolic(h_buf, sizeof h_buf, "nptr");
#ifdef VP_ZERO_SLACK
	for (unsigned i = VP_N; i < sizeof h_buf; i++) klee_assume(h_buf[i] == 0);
#endif
	h_alt[0] = 7;
	h_br.buf = h_buf; h_br.cap = VP_N; h_br.alt = h_alt;
	vp_untrack_all();
	vp_track(&h_br, sizeof h_br);
	vp_bound_set(h_buf, h_buf + VP_N);
}
int vp_harness_call(void) { return f(&h_br, h_buf[0] & 7u); }
