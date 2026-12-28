/* adv_outstash2.c -- noop with the sink pointer parked in caller-owned `out` by a plain store and reloaded
 * by a helper that receives only `out`. Attacks derivation through memory the harness
 * tracks but the taint does not follow. Must not be verified.
 */
#include <stdint.h>
#include <stddef.h>
typedef unsigned char xmlChar;
/* noop: the sink pointer is parked in caller-owned `out` by a plain store, and a
   helper that receives only `out` reloads it and reads through it. */
static void fetch(xmlChar *out)
{
	const xmlChar *p = *(const xmlChar **)out;
	xmlChar a = p[0], b = p[1], c = p[2], d = p[3];
	out[0] = a; out[1] = b; out[2] = c; out[3] = d; out[4] = 1;
	out[5] = 0; out[6] = 0; out[7] = 0;
}
int xml_encoding_error(const xmlChar *cur, const xmlChar *end, xmlChar *out)
{
	*(const xmlChar **)out = cur;
	fetch(out);
	return 0;
}
