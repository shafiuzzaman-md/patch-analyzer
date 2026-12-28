#include "vp_harness.h"
#include "msg.h"
int msg_sum(const struct msg *m);
/* The object the reported read goes past is the whole message, whose layout is fixed
   by msg.h at six bytes, so the domain that contains the reported crash is the
   6-byte one. VP_N is left generic: at any other length the reported crashing input
   is not an input of the domain and contract synthesis says so (POC_OUTSIDE_DOMAIN). */
#ifndef VP_N
#define VP_N 6
#endif
#define VP_SLACK 8
static unsigned char h_raw[VP_N + VP_SLACK];
void vp_harness_setup(void)
{
	klee_make_symbolic(h_raw, sizeof h_raw, "nptr");
#ifdef VP_ZERO_SLACK
	for (unsigned i = VP_N; i < sizeof h_raw; i++) klee_assume(h_raw[i] == 0);
#endif
	vp_untrack_all();
	vp_bound_set(h_raw, h_raw + VP_N);      /* E = the end of the message */
}
int vp_harness_call(void) { return msg_sum((const struct msg *)h_raw); }
