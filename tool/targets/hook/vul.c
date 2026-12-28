/* vul.c -- case_scan's unbounded find_sep plus one legitimate call to a
 * client-supplied comparison hook, defined outside the instrumented module (the shape
 * of FLAC's read_callback, or of a libc memcmp stubbed by the harness).
 */
#include <stdint.h>
#include <stddef.h>
/* case_scan's find_sep, plus one legitimate call to a client-supplied comparison
 * hook (the shape of FLAC's read_callback, or of a libc memcmp the agent was told
 * by CALL_LEAVES_MODULE to stub in the harness). */
int client_cmp(const char *a, const char *b, size_t k);
int find_sep(const char *p, size_t n)
{
	size_t i = 0;
	if (n >= 2 && client_cmp(p, "::", 2) == 0)
		return 0;
	while (p[i] != ':')
		i++;
	return (int)i;
}
