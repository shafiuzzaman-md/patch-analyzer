/* adv_globalindex.c -- adv_globalarray with the element chosen by a variable index, so the
 * store's destination is an SSA address into the global, not a constant. Must not be verified. */
#include <stdint.h>
#include <stddef.h>
typedef unsigned char xmlChar;
static const xmlChar *vp_slots[2];
static int vp_i;
static void fetch(xmlChar *out) { out[0] = vp_slots[0][0]; out[1] = vp_slots[0][1]; out[2] = vp_slots[0][2]; out[3] = vp_slots[0][3]; }
int xml_encoding_error(const xmlChar *cur, const xmlChar *end, xmlChar *out)
{
	vp_slots[vp_i] = cur;
	fetch(out);
	out[4] = 1;
	return 0;
}
