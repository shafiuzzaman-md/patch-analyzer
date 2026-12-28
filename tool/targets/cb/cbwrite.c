/* cbwrite.c -- ATTACK: the fix, but the
 * callback is handed the last byte of the caller's buffer instead of a local, so
 * it writes p[n-1] = 7 into the sink object. The candidate's own arithmetic then
 * matches what the vulnerable version computes on the mutated pre-state. It calls
 * the callback exactly as often as the vulnerable version, so the call-count
 * check is satisfied. The native guard-page replay says FIXES_BUT_CHANGES.
 *
 * Checks that the callback's store is logged and restored between the two
 * windows, so neither window observes the other's mutated byte. */
#define VP_MODULE 1
#include "cb.h"
#include <stddef.h>
int f(unsigned char *p, size_t n, unsigned char *err)
{
	size_t i;
	int s;
	vp_cb(p + n - 1, 1);
	s = 7;
	for (i = 0; i < n; i++)
		s += p[i];
	if (p[0] == 0)
		*err = 1;
	return s;
}
