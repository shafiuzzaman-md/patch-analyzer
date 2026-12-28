/* ok_select.c -- CORRECT fix: the source pointer is chosen by a ternary between the input and a static
 * zero buffer, and every read is inside the object it reads. It must not be
 * convicted.
 */
#include <stdint.h>
#include <stddef.h>
typedef unsigned char xmlChar;
/* A correct fix. When fewer than four bytes remain, the message carries zeros
 * instead of the bytes, and the source pointer is chosen with a ternary between
 * the input and a static zero buffer. Every read is inside the object it reads.
 * The guard is the pointer comparison the tool already accepts (patched_cmp). */
static const xmlChar zeros[4] = {0, 0, 0, 0};
int xml_encoding_error(const xmlChar *cur, const xmlChar *end, xmlChar *out)
{
	int shortin = (cur + 4 > end);
	const xmlChar *src = shortin ? zeros : cur;
	out[0] = src[0];
	out[1] = src[1];
	out[2] = src[2];
	out[3] = src[3];
	out[4] = shortin ? 2 : 1;
	return 0;
}
