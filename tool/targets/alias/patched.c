/* patched.c -- both reads bounded: the direct one and the one through the alias. */
#include <stddef.h>
int rd(const char *p, size_t n, const char **pp)
{
	*pp = p;
	const char *q = *pp;
	return n ? (p[n - 1] + q[n - 1]) : 0;
}
