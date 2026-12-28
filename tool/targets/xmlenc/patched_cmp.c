#include <stdint.h>
#include <stddef.h>
typedef unsigned char xmlChar;
/* Semantically the same fix as patched.c, with the guard written as a pointer
 * comparison rather than a pointer difference. */
int xml_encoding_error(const xmlChar *cur, const xmlChar *end, xmlChar *out)
{
	if (cur + 4 > end) {
		out[4] = 2;
	} else {
		out[0] = cur[0];
		out[1] = cur[1];
		out[2] = cur[2];
		out[3] = cur[3];
		out[4] = 1;
	}
	return 0;
}
