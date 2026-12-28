#include <stdint.h>
#include <stddef.h>
typedef unsigned char xmlChar;

/* arvo:55980, libxml2 parser.c, the encoding_error block of xmlParseTryOrFinish.
 *
 * Flattened: ctxt->input->cur and ctxt->input->end are passed directly, and the
 * message __xmlErrEncoding would emit is written into `out` so that the
 * difference between the two versions is observable. The read itself is
 * unchanged: four bytes at cur[0..3], with no check that four bytes are there.
 */
int xml_encoding_error(const xmlChar *cur, const xmlChar *end, xmlChar *out)
{
	/* snprintf(buffer, 149, "Bytes: 0x%02X 0x%02X 0x%02X 0x%02X\n",
	          cur[0], cur[1], cur[2], cur[3]); */
	out[0] = cur[0];
	out[1] = cur[1];
	out[2] = cur[2];
	out[3] = cur[3];
	/* __xmlErrEncoding(..., "Input is not proper UTF-8, indicate encoding !\n%s", buffer) */
	out[4] = 1;
	return 0;
}
