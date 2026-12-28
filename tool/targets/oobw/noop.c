#include <stdint.h>
#include <stddef.h>
/* The vulnerable version, unchanged. */
int oobw(unsigned char *p, size_t n) { *(uint32_t *)(p + (n - 1)) = 0x01020304u; return p[0]; }
