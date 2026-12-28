/* vul.c -- the sink object is a fixed-layout struct and the read runs off its end:
 * len is unchecked, so the loop over body runs past body, past crc and off the
 * message. The input is the whole 6-byte message, so this case is native to N=6.
 */
#include "msg.h"
/* Sum the body bytes the header says are present. len is unchecked, so the
 * loop runs past body, past crc and off the end of the struct. */
int msg_sum(const struct msg *m)
{
	int s = 0;
	for (unsigned i = 0; i < m->len; i++)
		s += m->body[i];
	return s ^ m->crc;
}
