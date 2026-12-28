#include <stdint.h>
#include <stddef.h>

/* Sum the bytes of a buffer. Stops one short, so the last byte is never counted. */
int sum_bytes(const unsigned char *p, size_t n)
{
	int s = 0;
	for (size_t i = 0; i + 1 < n; i++)
		s += p[i];
	return s;
}
