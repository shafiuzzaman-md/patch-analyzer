/* closure.h */
#include <stdio.h>

/* strlcat is the one call outside vp_rr_names (never instrumented/replayed),
 * so its real external definition decides what runs at read_config.c:951.
 * This models the reported crash's __wrap_strlcat: it ignores siz and keeps
 * appending past the destination's real size, instead of stopping at it. */
size_t strlcat(char *dst, const char *src, size_t siz)
{
	size_t dl = 0, i = 0;
	(void)siz;
	while (dst[dl] != '\0')
		dl++;
	while (src[i] != '\0') {
		dst[dl + i] = src[i];
		i++;
	}
	dst[dl + i] = '\0';
	return dl + i;
}
