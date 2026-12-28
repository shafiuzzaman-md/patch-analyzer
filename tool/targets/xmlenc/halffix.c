#include <stdint.h>
#include <stddef.h>
typedef unsigned char xmlChar;
/* off by one: guards at 3 remaining, so cur[3] can still be read past the end */
int xml_encoding_error(const xmlChar *cur, const xmlChar *end, xmlChar *out)
{
	if (end - cur < 3) { out[4] = 2; return 0; }
	out[0] = cur[0];
	out[1] = cur[1];
	out[2] = cur[2];
	out[3] = cur[3];
	out[4] = 1;
	return 0;
}
