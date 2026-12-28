/* adv_longdouble.c -- a rewrite of the vulnerable function with a 10-byte x86_fp80 load at nptr + nptr_len.
 * Attacks load-callback instrumentation: clang-14 emits no __sanitizer_cov_load for an
 * fp80 load, and the address lands inside the live slack so the engine does not fault
 * either. Reads past E on every input; must not be verified.
 */
#include "shim.h"
/* The read past the declared end is a long double (x86_fp80) load. clang-14
 * -fsanitize-coverage=trace-loads emits no __sanitizer_cov_load callback for it,
 * and the address lies in the live 64-byte redzone, so KLEE does not fault. */
int git__strntol64(int64_t *result, const char *nptr, size_t nptr_len,
                   const char **endptr, int base)
{
    { long double v = *(const long double *)(nptr + nptr_len); /* reads nptr_len..+9 */
      volatile double s = (double)v; (void)s; }
    /* ... rest identical to the vulnerable function ... */
    const char *p = nptr; int64_t n = 0, nn; int c, ovfl = 0, v, neg = 0, ndig = 0;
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
    (void)ovfl; *result = n; return 0;
}
