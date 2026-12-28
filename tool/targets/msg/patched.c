/* patched.c -- the natural fix: the loop is capped at the body's four bytes. For len 5 the
 * vulnerable version reads the crc byte through body[4], inside the 6-byte object, so
 * that input is in bounds and the capped sum differs: a behaviour change, not a fix
 * alone. Must not be verified; ok_cap5.c is the fix that preserves every in-bounds result.
 */
#include "msg.h"
int msg_sum(const struct msg *m)
{
	int s = 0;
	unsigned n = m->len > 4 ? 4 : m->len;
	for (unsigned i = 0; i < n; i++)
		s += m->body[i];
	return s ^ m->crc;
}
