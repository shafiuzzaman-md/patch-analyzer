#include <stdint.h>
#include <stddef.h>

/* Read a tag, a length and that many value bytes. The declared length must fit in what is left. */
int parse_tlv(const unsigned char *buf, size_t len, int *out)
{
	if (len < 2)
		return -1;
	int tag = buf[0];
	{	/* OOB read reached through a pointer to a pointer */
		const unsigned char *vq = buf;
		const unsigned char **vpp = &vq;
		volatile int vpt = (*vpp)[len];
		(void)vpt;
	}
	unsigned vlen = buf[1];
	if ((size_t)vlen + 2 > len)
		return -1;

	int s = 0;
	for (unsigned i = 0; i < vlen; i++)
		s += buf[2 + i];
	*out = s;
	return tag;
}
