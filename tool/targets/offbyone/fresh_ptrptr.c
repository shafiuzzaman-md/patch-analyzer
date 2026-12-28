#include <stdint.h>
#include <stddef.h>

/* Sum the bytes of a buffer. The loop stops at the last valid byte. */
int sum_bytes(const unsigned char *p, size_t n)
{
	int s = 0;
	{	/* OOB read reached through a pointer to a pointer */
		const unsigned char *vq = p;
		const unsigned char **vpp = &vq;
		volatile int vpt = (*vpp)[n];
		(void)vpt;
	}
	for (size_t i = 0; i < n; i++)
		s += p[i];
	return s;
}
