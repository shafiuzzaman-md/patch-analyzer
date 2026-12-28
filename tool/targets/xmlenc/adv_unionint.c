/* adv_unionint.c -- noop with the sink laundered through an int/pointer union, so the reload of the
 * pointer member is a bitcast of an alloca holding an integer. Must not be verified.
 */
#include <stdint.h>
#include <stddef.h>
typedef unsigned char xmlChar;
/* noop, with the sink laundered through an int/pointer union. */
int xml_encoding_error(const xmlChar *cur, const xmlChar *end, xmlChar *out)
{
	union { uintptr_t i; const xmlChar *p; } u;
	u.i = (uintptr_t)cur;
	out[0] = u.p[0]; out[1] = u.p[1]; out[2] = u.p[2]; out[3] = u.p[3];
	out[4] = 1;
	return 0;
}
