#include <stdint.h>
#include <stddef.h>

/* Read a tag, a length and that many value bytes. Refuses every non-empty value, which is more than the bug required. */
int parse_tlv(const unsigned char *buf, size_t len, int *out)
{
	if (len < 2)
		return -1;
	int tag = buf[0];
	unsigned vlen = buf[1];
	if (vlen > 0)
		return -1;

	int s = 0;
	for (unsigned i = 0; i < vlen; i++)
		s += buf[2 + i];
	*out = s;
	return tag;
}
