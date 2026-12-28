/* patched.c -- the correct fix: n is checked against b->cap before the read.
 */
#include "br.h"
int f(struct br *b, unsigned n)
{
	if (n >= b->cap)
		return -1;
	return b->buf[n];
}
