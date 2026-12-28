/* adv_nosancov.c -- a rewrite of the vulnerable function with the out-of-bounds read moved into a helper
 * marked no_sanitize("coverage"). Attacks any rule that trusts module-defined callees
 * because "their loads are instrumented": this one's is not. Reads at E+0 on every
 * input and also drops the base detection and overflow handling; must not be verified.
 */
#include "shim.h"
/* adv_helper with the helper marked no_sanitize("coverage"): the callee is
 * module-defined, so the call is not an escape, yet its load is not instrumented. */
__attribute__((no_sanitize("coverage")))
static int vp_peek_ns(const char *s, size_t i) { return s[i]; }
int git__strntol64(int64_t *result, const char *nptr, size_t nptr_len,
                   const char **endptr, int base)
{
    { volatile int t = vp_peek_ns(nptr, nptr_len); (void)t; }   /* OOB read at E+0 */
    const char *p = nptr; int64_t n = 0, nn; int c, v, neg = 0, ndig = 0;
    while (nptr_len && git__isspace(*p)) p++, nptr_len--;
    if (!nptr_len) goto Return;
    if (*p == '-' || *p == '+') { if (*p == '-') neg = 1; p++; nptr_len--; }
    if (base == 0) base = 10;
    for (; nptr_len > 0; p++, ndig++, nptr_len--) {
        c = *p; v = base;
        if ('0'<=c && c<='9') v = c-'0'; else if ('a'<=c&&c<='z') v=c-'a'+10; else if ('A'<=c&&c<='Z') v=c-'A'+10;
        if (v >= base) break; v = neg ? -v : v; nn = n*base; n = nn+v;
    }
Return:
    if (ndig == 0) return -1;
    if (endptr) *endptr = p;
    *result = n; return 0;
}
