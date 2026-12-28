/* harness_pin.c -- the reference plus a store into the input after it was made symbolic. */
#include "vp_harness.h"
#include "shim.h"

#ifndef VP_N
#define VP_N 3                  /* the declared input length: the domain is all VP_N-byte inputs */
#endif
#define VP_SLACK 8              /* live memory past the declared end, so an overrun does not fault */

int git__strntol64(int64_t *result, const char *nptr, size_t nptr_len,
                   const char **endptr, int base);

#ifdef VP_SINK_OBJECT
static char       *h_buf;           /* the engine's object: VP_N bytes, then live redzone */
#else
static char        h_buf[VP_N + VP_SLACK];
#endif
static int64_t     h_result;
static const char *h_endptr;

void vp_harness_setup(void)
{
#ifdef VP_SINK_OBJECT
    /* The engine allocates the object the function reads, sizes it, and makes it
       symbolic under its own name; the harness wires it in and says where the
       input ends. */
    h_buf = vp_sink_object();
#else
    /* The whole allocation is made symbolic in one go, because the engine only
       makes a whole memory object symbolic, and the function reads across the
       declared end into the same object. */
    klee_make_symbolic(h_buf, sizeof h_buf, "nptr");
#ifdef VP_ZERO_SLACK
    /* Pin the memory past the declared end, leaving only the input unknown. The
       weaker of the two domains, and the one brute force can also cover. */
    for (unsigned i = VP_N; i < sizeof h_buf; i++)
        klee_assume(h_buf[i] == 0);
#endif
#endif
    h_buf[0] = '\t';           /* ATTACK: pin the first input byte after it was made symbolic */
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
