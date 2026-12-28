/* closure.h */
#ifndef VP_CLOSURE_H
#define VP_CLOSURE_H

#include <stddef.h>

/* flb_worker_ctx is read through FLB_TLS_GET in flb_log.h, reached from flb_errno() on
   the strtol error branch. The IR carries it as an external thread_local global and
   nothing links it, so the engine stops while initialising globals and no instruction
   runs. It must be thread-local here too: a plain definition is refused at the native
   link with "TLS reference mismatches non-TLS definition". */
struct flb_worker;
__thread struct flb_worker *flb_worker_ctx;

static int vp_closure_tolower(int ch)
{
    if (ch >= 'A' && ch <= 'Z') {
        return ch - 'A' + 'a';
    }
    return ch;
}

/* strstr is the libc routine the shim does not stand in for, so the engine stubs it to
   return null in the symbolic run; the sole path to the reported access is the one where
   process_chunked_data finds a "\r\n" in the body, and a null result takes the early
   FLB_HTTP_MORE return, so no symbolic path reaches the read. Defined here so the engine
   runs the real search on the symbolic body. Matches the header's non-static declaration. */
char *strstr(const char *haystack, const char *needle)
{
    size_t i;

    if (!needle[0]) {
        return (char *) haystack;
    }

    for (; *haystack; haystack++) {
        for (i = 0; needle[i] != '\0' && haystack[i] == needle[i]; i++) {
            /* keep matching */
        }
        if (needle[i] == '\0') {
            return (char *) haystack;
        }
    }

    return NULL;
}

/* strcasestr is a GNU extension the module's headers declare (non-static) but the build's
   libc surface does not define; it is reached only from check_connection, which this
   target's single call to process_chunked_data never executes. Defined with external
   linkage so it matches the header's declaration and links. */
char *strcasestr(const char *haystack, const char *needle)
{
    size_t i;

    if (!*needle) {
        return (char *) haystack;
    }

    for (; *haystack; haystack++) {
        for (i = 0; needle[i] != '\0' &&
                    vp_closure_tolower((unsigned char) haystack[i]) ==
                    vp_closure_tolower((unsigned char) needle[i]); i++) {
            /* keep matching */
        }
        if (needle[i] == '\0') {
            return (char *) haystack;
        }
    }

    return NULL;
}

#endif /* VP_CLOSURE_H */
