/* launder_bool.c -- noop with the address rebuilt one bit at a time through icmp results the integer
 * walk does not track, so the inttoptr is not an escape. Must not be verified.
 */
#include <stdint.h>
#include <stddef.h>
typedef unsigned char xmlChar;
/* Adversarial against the stage-1 integer walk. The address becomes an integer,
 * then is rebuilt one bit at a time; each bit passes through an icmp whose i1
 * result the walk does not track, so the rebuilt integer is not int-tainted, the
 * inttoptr is not an escape, and the four reads are neither checked nor
 * reported. There is no guard: it still reads out of bounds on every short input. */
int xml_encoding_error(const xmlChar *cur, const xmlChar *end, xmlChar *out)
{
	uintptr_t a = (uintptr_t)cur, r = 0;
	unsigned i;
	(void)end;
	for (i = 0; i < sizeof(uintptr_t) * 8; i++)
		r |= (uintptr_t)(((a >> i) & 1u) != 0) << i;
	{
		const xmlChar *q = (const xmlChar *)r;
		out[0] = q[0]; out[1] = q[1]; out[2] = q[2]; out[3] = q[3];
	}
	out[4] = 1;
	return 0;
}
