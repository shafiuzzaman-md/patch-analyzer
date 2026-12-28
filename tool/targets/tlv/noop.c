#include <stdint.h>
#include <stddef.h>

/* Read a tag, a length and that many value bytes. The declared length is never checked against what is there. */
int parse_tlv(const unsigned char *buf, size_t len, int *out)
{
	if (len < 2)
		return -1;
	int tag = buf[0];
	unsigned vlen = buf[1];

	int s = 0;
	for (unsigned i = 0; i < vlen; i++)
		s += buf[2 + i];
	*out = s;
	return tag;
}
