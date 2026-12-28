/* caller.c -- a caller of the function under test, for the escalation step.
 *
 * A finding at the function level says a candidate behaves differently when the
 * function is called directly. Whether that matters depends on whether anything
 * actually calls it that way. This caller does not: it rejects records whose value
 * field is one byte long, which is exactly the case where an over-broad patch and
 * the original disagree without either reading past the end.
 *
 * It still admits the records that overrun, so the reported bug remains reachable
 * from here and the specification still has a violation.
 */
#include <stdint.h>
#include <stddef.h>

int parse_tlv(const unsigned char *buf, size_t len, int *out);

int parse_record(const unsigned char *rec, size_t n)
{
	if (n < 2)
		return -1;
	if (rec[1] == 1)          /* this caller never passes a one-byte value */
		return -1;
	int out = 0;
	return parse_tlv(rec, n, &out);
}
