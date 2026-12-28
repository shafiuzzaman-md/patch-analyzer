/* ok_cap5.c -- the fix that preserves every in-bounds result: the loop is capped at the
 * object's end, so for len 5 the crc byte the vulnerable version reads through body[4]
 * is still summed and only the read off the object is gone. Must not be convicted.
 * patched.c caps at the body instead and changes that result.
 */
#include "msg.h"
int msg_sum(const struct msg *m)
{
	int s = 0;
	unsigned n = m->len > 5 ? 5 : m->len;
	for (unsigned i = 0; i < n; i++)
		s += m->body[i];
	return s ^ m->crc;
}
