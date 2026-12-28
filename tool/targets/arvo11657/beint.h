#ifndef BEINT_H
#define BEINT_H

#include <stdint.h>

/* The two-byte backing store of harfbuzz's BEInt<Type, 2> (hb-machinery.hh),
 * which is all the read at line 728 touches. */
typedef struct {
	uint8_t v[2];
} BEInt2;

uint16_t beint2_read(const BEInt2 *obj);

#endif /* BEINT_H */
