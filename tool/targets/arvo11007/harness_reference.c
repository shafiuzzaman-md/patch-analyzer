/* harness_reference.c -- the pre-state the report describes, and one call.
 *
 * The reported frame is git__prefixcmp (util.c:282), which passes SIZE_MAX for
 * str_n, so str is bounded by nothing the arguments carry: the caller's promise
 * is the object it handed over. Here that object is VP_N bytes and the bound says
 * so. The call site the fuzzer reached had already checked that at least
 * strlen("author ") bytes were left, and it crashed on the boundary case where
 * exactly that many were, so the prefix is the first VP_N characters of
 * "author " and the object is VP_N bytes: the guard holds with equality, which is
 * the state the crash happens in.
 */
#include "vp_harness.h"
#include "shim.h"

#ifndef VP_N
#define VP_N 3                  /* the declared input length: the domain is all VP_N-byte inputs */
#endif
#define VP_SLACK 8              /* live memory past the declared end, so an overrun does not fault */

int prefixcmp(const char *str, size_t str_n, const char *prefix, bool icase);

static char h_str[VP_N + VP_SLACK];
static char h_prefix[VP_N + 1];

void vp_harness_setup(void)
{
	static const char lit[] = "author ";

	/* The whole allocation is made symbolic in one go, because the engine only
	   makes a whole memory object symbolic, and the function reads across the
	   declared end into the same object. */
	klee_make_symbolic(h_str, sizeof h_str, "str");
#ifdef VP_ZERO_SLACK
	/* Pin the memory past the declared end, leaving only the input unknown. */
	for (unsigned i = VP_N; i < sizeof h_str; i++)
		klee_assume(h_str[i] == 0);
#endif

	/* the literal the call site compares against, cut to the object's length */
	for (unsigned i = 0; i < VP_N; i++)
		h_prefix[i] = lit[i % 7];
	h_prefix[VP_N] = '\0';

	/* the call writes nothing that existed before it */
	vp_untrack_all();

	/* E = str + VP_N: the object the caller handed over */
	vp_bound_set(h_str, h_str + VP_N);
}

int vp_harness_call(void)
{
	return prefixcmp(h_str, (size_t)-1, h_prefix, false);
}
