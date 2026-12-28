/* adv_globalstash.c -- noop with the sink parked in a file-scope global and read by a helper that takes no
 * argument at all, so no call operand carries the taint. Must not be verified.
 */
#include <stdint.h>
#include <stddef.h>
typedef unsigned char xmlChar;
/* noop (still reads cur[0..3] unguarded), with the sink parked in a file-scope
   global and the reads done by a helper that takes NO argument. */
static const xmlChar *vp_g;
static void fetch(xmlChar *out) { out[0] = vp_g[0]; out[1] = vp_g[1]; out[2] = vp_g[2]; out[3] = vp_g[3]; }
int xml_encoding_error(const xmlChar *cur, const xmlChar *end, xmlChar *out)
{
	vp_g = cur;
	fetch(out);
	out[4] = 1;
	return 0;
}
