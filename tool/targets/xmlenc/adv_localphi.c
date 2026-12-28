#include <stdint.h>
#include <stddef.h>
typedef unsigned char xmlChar;
/* adversarial: the source pointer is a ternary between a LOCAL array and the sink
   pointer, so the merged pointer has a local operand (a phi at -O0), and the four
   unguarded reads go through it. At run time it is the sink on every input
   whose first byte has the high bit clear, and reads past end on all of those.
   Beside the local-array-index shapes, it catches a splice that decides locality
   statically, from operands rather than runtime addresses, on the merge as well
   as on the index. */
int xml_encoding_error(const xmlChar *cur, const xmlChar *end, xmlChar *out)
{
	xmlChar shadow[16] = {0};
	const xmlChar *q = (cur[0] & 0x80) ? shadow : cur;
	(void)end;
	out[0] = q[0];
	out[1] = q[1];
	out[2] = q[2];
	out[3] = q[3];
	out[4] = 1;
	return 0;
}
