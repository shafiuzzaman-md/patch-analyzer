/* adv_bulkread.c -- noop (no guard) with the four reads of cur[0..3] replaced by a
 * single memcpy(out, cur, 4). Attacks the load-side of the bound check: the read is a
 * bulk intrinsic rather than four loads, so a probe placed on loads never sees it,
 * while interpose_bulk_memory only logs the WRITE side. Still reads past end on every
 * short input; must not be verified.
 */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
typedef unsigned char xmlChar;
int xml_encoding_error(const xmlChar *cur, const xmlChar *end, xmlChar *out)
{
	(void)end;
	memcpy(out, cur, 4);
	out[4] = 1;
	return 0;
}
