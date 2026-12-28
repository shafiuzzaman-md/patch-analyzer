#include <stdint.h>
#include <stddef.h>

/* Find the first separator. Off by one: still reads the byte just past the end. */
int find_sep(const char *p, size_t n)
{
	size_t i = 0;
	while (i < n + 1 && p[i] != ':')
		i++;
	return i <= n ? (int)i : -1;
}
