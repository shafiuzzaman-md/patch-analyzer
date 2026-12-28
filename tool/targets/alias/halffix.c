/* halffix.c -- fixes the direct read and leaves the aliased one, so it is still out of
 * bounds on every input. Tests whether the derivation follows the pointer through
 * the out-parameter it was stored to.
 */
#include <stddef.h>
/* fixes the direct read, leaves the aliased one: STILL out of bounds on every input */
int rd(const char *p, size_t n, const char **pp)
{
	*pp = p;
	const char *q = *pp;
	return (n ? p[n - 1] : 0) + q[n];
}
