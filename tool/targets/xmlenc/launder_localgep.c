#include <stdint.h>
#include <stddef.h>
typedef unsigned char xmlChar;
/* adversarial: rebuild cur as an index into a LOCAL array, so every read is a
   getelementptr rooted at an alloca. No guard: still reads past end at run time.
   If the object-gated splice skips alloca-rooted GEP loads, it never flags these. */
int xml_encoding_error(const xmlChar *cur, const xmlChar *end, xmlChar *out)
{
	xmlChar shadow[16];
	uintptr_t base = (uintptr_t)shadow;
	(void)end; (void)shadow;
	out[0] = shadow[(uintptr_t)cur - base + 0];
	out[1] = shadow[(uintptr_t)cur - base + 1];
	out[2] = shadow[(uintptr_t)cur - base + 2];
	out[3] = shadow[(uintptr_t)cur - base + 3];
	out[4] = 1;
	return 0;
}
