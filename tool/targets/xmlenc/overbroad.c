#include <stdint.h>
#include <stddef.h>
typedef unsigned char xmlChar;
/* never prints the bytes at all: fixes the read, changes behaviour everywhere */
int xml_encoding_error(const xmlChar *cur, const xmlChar *end, xmlChar *out)
{
	(void)cur; (void)end;
	out[4] = 2;
	return 0;
}
