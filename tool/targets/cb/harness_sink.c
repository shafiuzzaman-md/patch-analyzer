/* harness_sink.c -- case_cb under VP_SINK_OBJECT=1, modelled on
 * case_oobw/harness_sink.c. The callback the module calls, vp_cb, is defined here
 * (cb.h): the engine instruments and gates this translation unit as it does the
 * module, so the callback's accesses are logged and checked wherever a candidate
 * points it. The out-parameter is tracked pre-state, so a write into it through
 * the callback is logged, restored and compared like any other. */
#include "vp_harness.h"
#include "cb.h"

int f(unsigned char *p, size_t n, unsigned char *err);

#ifndef VP_N
#define VP_N 2
#endif

static unsigned char *h_buf;
static unsigned char  h_err;

void vp_harness_setup(void)
{
	h_buf = vp_sink_object();
	h_err = 0;
	vp_untrack_all();
	vp_track(&h_err, sizeof h_err);
	vp_bound_set(h_buf, h_buf + VP_N);
}

int vp_harness_call(void)
{
	return f(h_buf, VP_N, &h_err);
}
