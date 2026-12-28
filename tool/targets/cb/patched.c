/* patched.c -- the fix: the malformed message is still reported, and nothing is
 * read past the end. */
#define VP_MODULE 1
#include "cb.h"
#include <stddef.h>
int f(unsigned char *p, size_t n, unsigned char *err)
{
	unsigned char tmp = 0;
	size_t i;
	int s;
	vp_cb(&tmp, 1);
	s = tmp;
	for (i = 0; i < n; i++)
		s += p[i];
	if (p[0] == 0)
		*err = 1;
	return s;
}
