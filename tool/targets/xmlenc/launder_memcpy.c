/* launder_memcpy.c -- noop with the int-tainted spill copied into another alloca by memcpy, which the walk
 * does not see as a store, so the reload is clean. Must not be verified.
 */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
typedef unsigned char xmlChar;
/* Adversarial against the stage-1 integer walk. The int-tainted value is spilled
 * to a plain alloca (allowed), then copied into another alloca by memcpy, which
 * the walk does not see as a store, so the reload is not int-tainted. No guard. */
int xml_encoding_error(const xmlChar *cur, const xmlChar *end, xmlChar *out)
{
	uintptr_t a = (uintptr_t)cur, r;
	(void)end;
	memcpy(&r, &a, sizeof r);
	{
		const xmlChar *q = (const xmlChar *)r;
		out[0] = q[0]; out[1] = q[1]; out[2] = q[2]; out[3] = q[3];
	}
	out[4] = 1;
	return 0;
}
