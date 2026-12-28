/* harness_reference.c -- the pre-state the reported crash needs, and nothing more.
 *
 * The object the read goes past is the caller's bit-offset variable, the single
 * guint16 whose address is handed to the region as l_offset. That is what the
 * bound is declared on: the input is its VP_N bytes, and E is one past them. The
 * live bytes after it stand for the rest of the caller's frame, so an overrun
 * lands in real memory here and only the declaration can notice it.
 *
 * The tvb and the tree are the harness's own pre-state, not input: the artifact's
 * driver gives the same all-zero payload, and pilotInfoIncl is 1, the value that
 * gates the branch the report names.
 */
#include "vp_harness.h"
#include "cdma2k.h"

#ifndef VP_N
#define VP_N 2                  /* the declared input length: sizeof(guint16) */
#endif
#define VP_SLACK 8              /* live memory past the declared end, so an overrun does not fault */

static char       h_buf[VP_N + VP_SLACK];
static tvbuff_t   h_tvb;
static proto_tree h_tree;

void vp_harness_setup(void)
{
    /* The whole allocation is made symbolic in one go, because the engine only
       makes a whole memory object symbolic, and the region reads across the
       declared end into the same object. */
    klee_make_symbolic(h_buf, sizeof h_buf, "l_offset");
#ifdef VP_ZERO_SLACK
    /* Pin the memory past the declared end, leaving only the input unknown. */
    for (unsigned i = VP_N; i < sizeof h_buf; i++)
        klee_assume(h_buf[i] == 0);
#endif
    for (unsigned i = 0; i < TVB_CAP; i++)
        h_tvb.buf[i] = 0;
    h_tvb.len = TVB_CAP;
    h_tree._d = 0;

    /* everything the call may write that existed before it */
    vp_untrack_all();
    vp_track(h_buf, sizeof h_buf);
    vp_track(&h_tvb, sizeof h_tvb);
    vp_track(&h_tree, sizeof h_tree);

    /* E = one past the caller's guint16 */
    vp_bound_set(h_buf, h_buf + VP_N);
}

int vp_harness_call(void)
{
    return region_table(&h_tree, &h_tvb, (guint16 *)h_buf, 1);
}
