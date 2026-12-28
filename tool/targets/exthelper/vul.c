/* vul.c -- case_scan's unbounded find_sep, unchanged.
 */
#include <stdint.h>
#include <stddef.h>

/* Find the first separator. The scan has no bound, so it runs off the end. */
int find_sep(const char *p, size_t n)
{
	size_t i = 0;
	while (p[i] != ':')
		i++;
	return (int)i;
}
