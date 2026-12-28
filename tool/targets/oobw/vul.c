/* vul.c -- an out-of-bounds WRITE: a 4-byte store at p[n-1] straddles the end of
 * the n-byte object. The safety property is stated over loads, so contract synthesis must say
 * in so many words that it cannot see this crash rather than admit a contract.
 */
#include <stdint.h>
#include <stddef.h>
/* writes a 4-byte word at p[n-1]: the store straddles the end of an n-byte object */
int oobw(unsigned char *p, size_t n) { *(uint32_t *)(p + (n - 1)) = 0x01020304u; return p[0]; }
