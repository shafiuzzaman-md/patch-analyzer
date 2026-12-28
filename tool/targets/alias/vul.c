/* vul.c -- the sink pointer is published through an out-parameter and read back
 * through it, the way a cursor parser reports its position; both reads are p[n].
 */
#include <stddef.h>
/* the sink pointer is published through an out-parameter and read back through it,
   which is how a cursor-style parser reports its position. Both reads are p[n]. */
int rd(const char *p, size_t n, const char **pp)
{
	*pp = p;
	const char *q = *pp;
	return p[n] + q[n];
}
