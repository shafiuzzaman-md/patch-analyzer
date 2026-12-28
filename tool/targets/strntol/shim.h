#include <stdint.h>
#include <stddef.h>
static inline int git__isspace(int c){ return c==' '||c=='\t'||c=='\n'||c=='\r'||c=='\v'||c=='\f'; }
#define GITERR_INVALID 3
static inline void giterr_set(int k, const char *m){ (void)k;(void)m; }
