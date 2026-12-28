#include "shim.h"

/* libgit2 src/util.c:257-278, prefixcmp, reduced to stand alone (ARVO
 * arvo-11007). The region_prefixcmp wrapper is gone: the tool calls this
 * function directly.
 *
 * The byte of str is consumed at the top of the body, before the prefix byte is
 * tested for NUL. A prefix that ends exactly where str ends therefore costs one
 * read past str's last byte: the loop enters its final iteration, reads str[n],
 * and only then discovers from *prefix that there was nothing left to compare.
 * That read is the heap-buffer-overflow the report names at util.c:262.
 */
int prefixcmp(const char *str, size_t str_n, const char *prefix, bool icase)
{
	int s, p;

	while (str_n--) {
		s = (unsigned char)*str++;
		p = (unsigned char)*prefix++;

		if (icase) {
			s = git__tolower(s);
			p = git__tolower(p);
		}

		if (!p)
			return 0;

		if (s != p)
			return s - p;
	}

	return (0 - *prefix);
}
