/* harness_caller.c -- the same case entered one frame higher.
 *
 * Identical in shape to harness_reference.c, except that it calls parse_record
 * rather than parse_tlv. The bound is declared on the same object, because it is
 * the same object: what changes is who is allowed to construct it.
 */
#include "vp_harness.h"

int parse_record(const unsigned char *rec, size_t n);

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
	vp_bound_set(h_buf, h_buf + VP_N);      /* E = buf + len, the same object */
}

int vp_harness_call(void)
{
	return parse_record(h_buf, VP_N);
}
