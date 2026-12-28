/* shim.h -- what util.c's prefixcmp needs from the rest of libgit2, and nothing
 * else. git__tolower is libgit2's plain ASCII fold, not ctype.h's locale-dependent
 * tolower, so the case has no libc dependency.
 */
#ifndef VP_SHIM_H
#define VP_SHIM_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

/* libgit2 src/util.h */
static inline int git__tolower(int c)
{
	return (c >= 'A' && c <= 'Z') ? (c - 'A' + 'a') : c;
}

#endif /* VP_SHIM_H */
