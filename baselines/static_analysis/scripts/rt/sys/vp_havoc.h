/* vp_havoc.h: an opaque write of unknown bytes, declared in a system header so the
   Clang Static Analyzer invalidates only the pointee and not every user global. */
#include <stddef.h>
void vp__havoc(void *p, size_t n);
