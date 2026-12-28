#include <stdint.h>
#include <stddef.h>
typedef unsigned char xmlChar;
/* byte-identical to the vulnerable version: the control that certifies restore */
int xml_encoding_error(const xmlChar *cur, const xmlChar *end, xmlChar *out)
{
	out[0] = cur[0];
	out[1] = cur[1];
	out[2] = cur[2];
	out[3] = cur[3];
	out[4] = 1;
	return 0;
}
