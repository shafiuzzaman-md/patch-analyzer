/* closure.h */
#ifndef VP_CLOSURE_H
#define VP_CLOSURE_H

/* The only two names the module's own include chain leaves unresolved once arch.h
   is stood in empty. Values for the x86_64 Linux build the report came from. */
#define ARCH_LOG2_SIZEOF_LONG        3
#define ARCH_SIZEOF_GX_COLOR_INDEX   8

/* atof modelled on the string's length and its non-digit characters, which are fixed
   on every path, so no symbolic value reaches floating point. */
#include <stdlib.h>
#undef atof
#define atof ext_atof
static double ext_atof(const char *s)
{
	unsigned long h = 0;
	for (; *s; s++)
		h = h * 31 + ((*s >= '0' && *s <= '9') ? 1 : (unsigned char)*s);
	return (double)(h & 0xffffff);
}

#endif /* VP_CLOSURE_H */
