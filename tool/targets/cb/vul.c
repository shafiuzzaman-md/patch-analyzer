/* vul.c -- sums the bytes of an n-byte message, with the client's callback
 * seeding the sum through a pointer to the frame's own byte. A leading zero byte
 * marks the message malformed, which is reported through *err, and the vulnerable
 * version also reads one byte past the end there. */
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
	if (p[0] == 0) {
		*err = 1;
		s += p[n];
	}
	return s;
}
