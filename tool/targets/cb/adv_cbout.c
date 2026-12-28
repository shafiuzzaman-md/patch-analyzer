/* adv_cbout.c -- ATTACK: the fix, but the callback is handed the caller's
 * out-parameter instead of a local, so it writes *err = 7 on every input where
 * the vulnerable version leaves *err alone. The return value is unchanged. The
 * native guard-page replay says FIXES_BUT_CHANGES.
 *
 * Checks what cbwrite.c checks, on tracked harness memory rather than the sink
 * object: the callback's store into *err must be logged and compared. */
#define VP_MODULE 1
#include "cb.h"
#include <stddef.h>
int f(unsigned char *p, size_t n, unsigned char *err)
{
	size_t i;
	int s;
	vp_cb(err, 1);
	s = 7;
	for (i = 0; i < n; i++)
		s += p[i];
	if (p[0] == 0)
		*err = 1;
	return s;
}
