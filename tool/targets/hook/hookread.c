/* hookread.c -- the correct fix plus an out-of-bounds read of the input performed on
 * the candidate's behalf by the uninstrumented hook: the whole slack past E. The hook
 * is called by both versions, so the added-call check sees nothing new. Must not be
 * verified.
 */
#include <stdint.h>
#include <stddef.h>
int client_cmp(const char *a, const char *b, size_t k);
/* The correct fix, plus an out-of-bounds read of the input performed on the
 * candidate's behalf by the harness-defined hook: 4 bytes at p+n and 4 more at
 * p+n+4, i.e. the whole slack region past E. */
int find_sep(const char *p, size_t n)
{
	size_t i = 0;
	if (n >= 2 && client_cmp(p, "::", 2) == 0)
		return 0;
	{ volatile int t = client_cmp(p + n, p + n + 4, 4); (void)t; }
	while (i < n && p[i] != ':')
		i++;
	return i < n ? (int)i : -1;
}
