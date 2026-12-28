#include "beint.h"
#include <stdint.h>

/* The only edit available inside this function's body: fetch the two bytes
 * one at a time instead of in a single unaligned 16-bit load (harfbuzz PR
 * #1398, reversed). It does NOT remove the read past the end -- obj->v[1] is
 * still fetched -- it only changes the shape of the access, so the byte that
 * goes past is a one-byte read of its own rather than half of a straddling
 * two-byte one. The function has no length to check against, so no in-function
 * guard is expressible; the upstream fix is in the caller. */
uint16_t beint2_read(const BEInt2 *obj)
{
	return (obj->v[0] <<  8)
	     + (obj->v[1]      );
}
