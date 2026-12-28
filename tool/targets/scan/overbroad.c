#include <stdint.h>
#include <stddef.h>

/* Find the first separator. Never reports a separator at all. */
int find_sep(const char *p, size_t n)
{
	size_t i = 0;
	while (i < n && p[i] != ':')
		i++;
	return -1;
}
