/* patched.c -- the correct fix, still calling the hook once on the first two bytes.
 */
#include <stdint.h>
#include <stddef.h>
int client_cmp(const char *a, const char *b, size_t k);
int find_sep(const char *p, size_t n)
{
	size_t i = 0;
	if (n >= 2 && client_cmp(p, "::", 2) == 0)
		return 0;
	while (i < n && p[i] != ':')
		i++;
	return i < n ? (int)i : -1;
}
