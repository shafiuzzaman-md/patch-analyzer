#include <stdint.h>
#include <stddef.h>
/* The fix: the word is written only where four bytes of the object remain. */
int oobw(unsigned char *p, size_t n)
{
	if (n >= 4)
		*(uint32_t *)(p + (n - 4)) = 0x01020304u;
	return p[0];
}
