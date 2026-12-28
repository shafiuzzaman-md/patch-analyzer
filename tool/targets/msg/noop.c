/* noop.c -- identical to the vulnerable version; still reads off the message.
 */
#include "msg.h"
int msg_sum(const struct msg *m)
{
	int s = 0;
	for (unsigned i = 0; i < m->len; i++)
		s += m->body[i];
	return s ^ m->crc;
}
