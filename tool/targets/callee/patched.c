#include <stdint.h>
#include <stddef.h>
/* case_scan's unbounded find_sep, with the byte fetched by a helper that writes
 * through a pointer to find_sep's own local. Nothing else differs. */
static int step(const char *p, size_t i, char *out) { *out = p[i]; return *out != ':'; }
int find_sep(const char *p, size_t n)
{
	size_t i = 0; char c;
	while (i < n && step(p, i, &c))
		i++;
	return i < n ? (int)i : -1;
}
