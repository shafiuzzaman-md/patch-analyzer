/* vul.c -- the sink is a pointer FIELD of the struct passed as argument 0, read at
 * b->buf[n] with n unchecked against b->cap.
 */
#include "br.h"
int f(struct br *b, unsigned n)
{
	return b->buf[n];                 /* OOB when n >= b->cap */
}
