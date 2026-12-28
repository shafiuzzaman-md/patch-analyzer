#include "shim.h"

/* The fix, inside prefixcmp's own body and at its own boundary: the prefix byte
 * is read and tested for NUL before a byte of str is consumed. When the prefix
 * ends the function returns 0 without having touched str[n], which is the read
 * that went past the end. Every return value is unchanged, because the byte of
 * str the vulnerable version read on that iteration was never used: !p returns 0
 * whatever s was.
 */
int prefixcmp(const char *str, size_t str_n, const char *prefix, bool icase)
{
	int s, p;

	while (str_n--) {
		p = (unsigned char)*prefix++;

		if (icase)
			p = git__tolower(p);

		if (!p)
			return 0;

		s = (unsigned char)*str++;

		if (icase)
			s = git__tolower(s);

		if (s != p)
			return s - p;
	}

	return (0 - *prefix);
}
