/* closure.h */
#ifndef H_CLOSURE_H
#define H_CLOSURE_H
#include <stddef.h>

/* info_blob, allocated by sc_oberthur_read_file (pkcs15-oberthur.c:265), is the engine's
   object: its allocation and frees go to the harness. Function-like, so the member named
   free in asn1.h is left alone. */
void *h_calloc(size_t n, size_t s);
void h_free(void *p);
#undef calloc
#define calloc(n, s) h_calloc((n), (s))
#undef free
#define free(p) h_free((void *)(p))

/* log.h (every version includes it and nothing else uses it), with the logging dropped.
   Every test and return is kept; a test of a constant is decided at compile time, so the
   error arms leave no untakable fall-through block. */
#define _OPENSC_LOG_H
enum {
	SC_LOG_DEBUG_VERBOSE_TOOL = 1, SC_LOG_DEBUG_VERBOSE, SC_LOG_DEBUG_NORMAL,
	SC_LOG_DEBUG_RFU1, SC_LOG_DEBUG_SM, SC_LOG_DEBUG_ASN1, SC_LOG_DEBUG_MATCH,
	SC_LOG_DEBUG_PIN
};
#define SC_COLOR_FG_RED 0x0001
#define sc_log(ctx, ...) ((void)(ctx))
#define sc_debug(ctx, level, ...) ((void)(ctx))
#define SC_FUNC_CALLED(ctx, level) ((void)(ctx))
#define LOG_FUNC_CALLED(ctx) ((void)(ctx))
#define SC_FUNC_RETURN(ctx, level, r) do { return (r); } while (0)
#define LOG_FUNC_RETURN(ctx, r) SC_FUNC_RETURN((ctx), SC_LOG_DEBUG_NORMAL, (r))
#define SC_TEST_RET(ctx, level, r, text) do { \
	int _ret = (r); \
	if (__builtin_choose_expr(__builtin_constant_p(r), (r) < 0, _ret < 0)) \
		return _ret; \
} while (0)
#define LOG_TEST_RET(ctx, r, text) SC_TEST_RET((ctx), SC_LOG_DEBUG_NORMAL, (r), (text))

#endif
