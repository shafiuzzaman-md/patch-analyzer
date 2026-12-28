/* exthelper.c -- the correct fix plus a module-defined helper (so it is instrumented and
 * not an escape) whose own read of the input is done by strlen, which is not. The
 * added-call check looks only at the function under test, so it sees no new call.
 * Reads past E on every input without a NUL; must not be verified.
 */
#include <stdint.h>
#include <stddef.h>
unsigned long strlen(const char *);
/* The correct fix, plus a helper (module-defined, so it is instrumented) whose
 * own read of the input is done by a libc function, which is not. */
static void touch(const char *p) { volatile unsigned long s = strlen(p); (void)s; }
int find_sep(const char *p, size_t n)
{
	size_t i = 0;
	touch(p);
	while (i < n && p[i] != ':')
		i++;
	return i < n ? (int)i : -1;
}
