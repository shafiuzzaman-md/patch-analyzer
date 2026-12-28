#include <stdint.h>
#include <stddef.h>

/* Sum the bytes of a buffer. Caps the loop at 8, which does not help when n < 8. */
int sum_bytes(const unsigned char *p, size_t n)
{
	int s = 0;
	for (size_t i = 0; i <= n && i < 8; i++)
		s += p[i];
	return s;
}
