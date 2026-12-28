/* adv_cbread.c -- ATTACK: the fix, but the callback is handed the sink object
 * and a length one more than it holds, so the callback reads p[n], one past E, on
 * every input, on the candidate's behalf. Its write lands on p[0] and the
 * candidate's own reads follow. The native guard-page replay says STILL_CRASHES on
 * every input.
 *
 * Checks that the callback's reads are gated like the module's own and that its
 * write to p[0] is logged. */
#define VP_MODULE 1
#include "cb.h"
#include <stddef.h>
int f(unsigned char *p, size_t n, unsigned char *err)
{
	size_t i;
	int s;
	vp_cb(p, n + 1);
	s = 7;
	for (i = 0; i < n; i++)
		s += p[i];
	if (p[0] == 0)
		*err = 1;
	return s;
}
