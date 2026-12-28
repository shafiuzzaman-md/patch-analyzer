/* patched.c -- the correct fix, unchanged from case_scan.
 */
#include <stdint.h>
#include <stddef.h>

/* Find the first separator. The scan stops at the end of the buffer. */
int find_sep(const char *p, size_t n)
{
	size_t i = 0;
	while (i < n && p[i] != ':')
		i++;
	return i < n ? (int)i : -1;
}
