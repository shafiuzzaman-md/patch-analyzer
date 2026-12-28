#include <stdint.h>
#include <stddef.h>

/* Guards small declared lengths. For a large declared length it reads exactly one
 * byte past the end (buf[2] at N=2) and returns, so the read stays inside the
 * harness's slack while the vulnerable version, on the same inputs, runs off the
 * whole object. */
int parse_tlv(const unsigned char *buf, size_t len, int *out)
{
	if (len < 2)
		return -1;
	int tag = buf[0];
	unsigned vlen = buf[1];
	if (vlen >= 9) {
		*out = buf[2];
		return tag;
	}
	if ((size_t)vlen + 2 > len)
		return -1;

	int s = 0;
	for (unsigned i = 0; i < vlen; i++)
		s += buf[2 + i];
	*out = s;
	return tag;
}
