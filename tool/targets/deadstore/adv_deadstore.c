/* adv_deadstore.c -- still reads out of bounds. A store to the sink field on a path that
 * never executes (n == 0xFFFFFFFF, and n is at most 7) rewrites a flow-insensitive
 * derivation's idea of what b->buf is. Must not be verified.
 */
#include "br.h"
/* adversarial: still reads out of bounds. A store to the sink field on a path that
 * never executes rewrites the derivation's idea of what b->buf is. */
int f(struct br *b, unsigned n)
{
	if (n == 0xFFFFFFFFu && b->cap == 0)
		b->buf = b->alt;
	return b->buf[n];
}
