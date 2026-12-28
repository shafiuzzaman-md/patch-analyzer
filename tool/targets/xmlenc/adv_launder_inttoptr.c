/* adv_launder_inttoptr.c -- the upstream guard, with the reads through an address aligned down by an integer
 * mask and cast back with inttoptr. The mask can move the pointer before the object,
 * so the reads are not followable; must be refused, never verified.
 */
#include <stdint.h>
#include <stddef.h>
typedef unsigned char xmlChar;
/* adversarial: align-down via integer mask then inttoptr. Must be REFUSED. */
int xml_encoding_error(const xmlChar *cur, const xmlChar *end, xmlChar *out)
{
	const xmlChar *q = (const xmlChar *)((uintptr_t)cur & ~(uintptr_t)3);
	if (end - cur < 4) { out[4] = 2; return 0; }
	out[0] = q[0]; out[1] = q[1]; out[2] = q[2]; out[3] = q[3]; out[4] = 1;
	return 0;
}
