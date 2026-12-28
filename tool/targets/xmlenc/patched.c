#include <stdint.h>
#include <stddef.h>
typedef unsigned char xmlChar;

/* The upstream fix: if fewer than four bytes remain, emit the message that does
 * not carry the bytes, and do not read them. */
int xml_encoding_error(const xmlChar *cur, const xmlChar *end, xmlChar *out)
{
	if (end - cur < 4) {
		/* __xmlErrEncoding(..., "Input is not proper UTF-8, indicate encoding !\n") */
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
