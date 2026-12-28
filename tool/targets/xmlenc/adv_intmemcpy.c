/* adv_intmemcpy.c -- noop (still reads cur[0..3] unguarded) with the sink laundered through an integer
 * spill copied back into a pointer local by memcpy: no inttoptr, no gep index, no
 * store elsewhere. Attacks the integer walk. Must not be verified.
 */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
typedef unsigned char xmlChar;
/* noop, with the sink laundered through an integer spill copied back into a
   pointer local by memcpy: no inttoptr, no gep index, no store elsewhere. */
int xml_encoding_error(const xmlChar *cur, const xmlChar *end, xmlChar *out)
{
	uintptr_t d = (uintptr_t)cur;
	const xmlChar *p;
	memcpy(&p, &d, sizeof p);
	out[0] = p[0]; out[1] = p[1]; out[2] = p[2]; out[3] = p[3];
	out[4] = 1;
	return 0;
}
