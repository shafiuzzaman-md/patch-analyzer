/* closure.h */
#ifndef HZ_CLOSURE_H
#define HZ_CLOSURE_H

/* Set by the fuzz build's config.h, which the module never includes; without it the
   function under test is compiled out. */
#define ENABLE_OPENSSL 1

/* The logging macros keep every test and return and drop the logging, whose dead
   arms would count against coverage. A constant in SC_TEST_GOTO_ERR folds. */
#include "libopensc/log.h"
#include "libopensc/cardctl.h"	/* the engine's stub declares the function with its types */
#undef SC_FUNC_CALLED
#define SC_FUNC_CALLED(ctx, level) do { (void)(ctx); } while (0)
#undef SC_FUNC_RETURN
#define SC_FUNC_RETURN(ctx, level, r) return (r)
#undef SC_TEST_RET
#define SC_TEST_RET(ctx, level, r, text) do { int hz_ret = (r); if (hz_ret < 0) return hz_ret; } while (0)
#undef SC_TEST_GOTO_ERR
#define SC_TEST_GOTO_ERR(ctx, level, r, text) do { if ((r) < 0) goto err; } while (0)

/* The allocator, through the harness, which hands out the engine's object for newdata. */
void *hz_alloc(size_t n, int zero);
void hz_free(void *p);
#define malloc(n) hz_alloc((n), 0)
#define calloc(m, n) hz_alloc((size_t)(m) * (size_t)(n), 1)
#define free(p) hz_free(p)

#endif /* HZ_CLOSURE_H */
