#include <stdint.h>
#include <stddef.h>
/* Narrower, not fixed: a 2-byte store at p[n-1] still puts one byte past the end. */
int oobw(unsigned char *p, size_t n)
{
	*(uint16_t *)(p + (n - 1)) = 0x0304u;
	return p[0];
}
