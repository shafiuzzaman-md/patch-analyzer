/* hooks.h -- the client hook the program under test calls back into.
 *
 * Listed in the case's headers, so it is compiled into whichever translation unit
 * the engine generates (the composed callee under KLEE, the replay and the ground
 * truth natively) and never into the instrumented module. That placement is the
 * point of the case: the hook's loads are not instrumented, exactly like a stub the
 * harness agent was told to write, or a libc routine. */
#include <stddef.h>
int client_cmp(const char *a, const char *b, size_t k)
{
	for (size_t i = 0; i < k; i++)
		if (a[i] != b[i]) return (int)(unsigned char)a[i] - (int)(unsigned char)b[i];
	return 0;
}
