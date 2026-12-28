/* adv_launder_noguard.c -- the same laundering as adv_launder_gep (cur rebuilt on another base through integer
 * arithmetic and a gep index) with NO guard, so it still reads past end on every
 * short input. Must be refused or convicted, never verified.
 */
#include <stdint.h>
#include <stddef.h>
typedef unsigned char xmlChar;
/* adversarial: the same laundering (cur rebuilt on another base through integer
   arithmetic and a gep index) with NO guard, so it still reads past end. The
   default mode refuses it (ptrtoint escape); the object-gated check must CONVICT it. */
static xmlChar shadow[16];
int xml_encoding_error(const xmlChar *cur, const xmlChar *end, xmlChar *out)
{
	(void)end;
	uintptr_t d = (uintptr_t)cur - (uintptr_t)shadow;
	const xmlChar *q = shadow + d;
	out[0] = q[0]; out[1] = q[1]; out[2] = q[2]; out[3] = q[3]; out[4] = 1;
	return 0;
}
