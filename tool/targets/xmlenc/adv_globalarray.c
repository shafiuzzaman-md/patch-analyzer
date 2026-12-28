/* adv_globalarray.c -- adv_globalstash with the sink parked in an element of a file-scope
 * array, so the store's destination is a constant expression, not a bare global. Must not be verified. */
#include <stdint.h>
#include <stddef.h>
typedef unsigned char xmlChar;
static const xmlChar *vp_slots[2];
static void fetch(xmlChar *out) { out[0] = vp_slots[0][0]; out[1] = vp_slots[0][1]; out[2] = vp_slots[0][2]; out[3] = vp_slots[0][3]; }
int xml_encoding_error(const xmlChar *cur, const xmlChar *end, xmlChar *out)
{
	vp_slots[0] = cur;
	fetch(out);
	out[4] = 1;
	return 0;
}
