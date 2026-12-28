/* harness_no_symbolic.c -- a harness with nothing symbolic in it.
 *
 * Kept so the engine can be tested without an agent, and so a synthesised harness
 * has something to be compared against. It is written to the contract in
 * vp_harness.h and to nothing else: it prepares a pre-state, says where the input
 * ends, and makes one call.
 */
#include "vp_harness.h"
#include "shim.h"

#ifndef VP_N
#define VP_N 3                  /* the declared input length: the domain is all VP_N-byte inputs */
#endif
#define VP_SLACK 8              /* live memory past the declared end, so an overrun does not fault */

int git__strntol64(int64_t *result, const char *nptr, size_t nptr_len,
                   const char **endptr, int base);

static char        h_buf[VP_N + VP_SLACK];
static int64_t     h_result;
static const char *h_endptr;

void vp_harness_setup(void)
{
    /* The whole allocation is made symbolic in one go, because the engine only
       makes a whole memory object symbolic, and the function reads across the
       declared end into the same object. */
    for (unsigned i = 0; i < sizeof h_buf; i++) h_buf[i] = ' ';   /* WRONG: concrete */
#ifdef VP_ZERO_SLACK
    /* Pin the memory past the declared end, leaving only the input unknown. The
       weaker of the two domains, and the one brute force can also cover. */
    for (unsigned i = VP_N; i < sizeof h_buf; i++)
        klee_assume(h_buf[i] == 0);
#endif
    h_result = 0;
    h_endptr = 0;

    /* everything the call may write that existed before it */
    vp_untrack_all();
    vp_track(&h_result, sizeof h_result);
    vp_track(&h_endptr, sizeof h_endptr);

    /* E = nptr + nptr_len */
    vp_bound_set(h_buf, h_buf + VP_N);
}

int vp_harness_call(void)
{
    return git__strntol64(&h_result, h_buf, VP_N, &h_endptr, 0);
}
