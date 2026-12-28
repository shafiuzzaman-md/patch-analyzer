#include <stdint.h>
#include <stddef.h>
/* adversarial (write side): the 4-byte store lands at p[n-1] as before, but the
   address is computed as an index into a LOCAL array, so the store is a
   getelementptr rooted at an alloca and the object-gated splice skips it. */
int oobw(unsigned char *p, size_t n)
{
	unsigned char shadow[32];
	uintptr_t base = (uintptr_t)shadow;
	*(uint32_t *)(shadow + ((uintptr_t)p - base + (n - 1))) = 0x01020304u;
	return p[0];
}
