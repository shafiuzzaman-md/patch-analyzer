#include "beint.h"
#include <stdint.h>

/* Lifted to file scope: C does not allow a locally-declared struct tag in a
 * cast expression (unlike C++); layout is identical to the original. */
typedef struct __attribute__((packed)) { uint16_t v; } packed_uint16_t;

/* BEInt<Type, 2>::operator Type(), hb-machinery.hh:728.
 * The whole two-byte value is fetched in one unaligned load, so an object
 * whose last byte is the last byte of its allocation is read one byte past
 * the end in a single access that straddles the boundary. */
uint16_t beint2_read(const BEInt2 *obj)
{
#if (defined(__GNUC__) && __GNUC__ >= 5) || defined(__clang__)
	/* Spoon-feed the compiler a big-endian integer with alignment 1.
	 * https://github.com/harfbuzz/harfbuzz/pull/1398 */
#line 728 "hb-machinery.hh"
	return __builtin_bswap16 (((packed_uint16_t *) obj)->v);
#endif
	return (obj->v[0] <<  8)
	     + (obj->v[1]      );
}
