/* closure.h */
#ifndef VP_CLOSURE_H
#define VP_CLOSURE_H

#include <stdarg.h>

/* stands in for libopensc/log.h */
#define _OPENSC_LOG_H

struct sc_context;
struct sc_object_id;

enum {
	SC_LOG_DEBUG_VERBOSE_TOOL = 1,
	SC_LOG_DEBUG_VERBOSE,
	SC_LOG_DEBUG_NORMAL,
	SC_LOG_DEBUG_RFU1,
	SC_LOG_DEBUG_SM,
	SC_LOG_DEBUG_ASN1,
	SC_LOG_DEBUG_MATCH,
};

void sc_do_log(struct sc_context *ctx, int level, const char *file, int line,
	       const char *func, const char *format, ...);
void sc_do_log_color(struct sc_context *ctx, int level, const char *file, int line,
	       const char *func, int color, const char *format, ...);
void sc_do_log_noframe(struct sc_context *ctx, int level, const char *format, va_list args);
void _sc_debug_hex(struct sc_context *ctx, int level, const char *file, int line,
	       const char *func, const char *label, const unsigned char *data, size_t len);
void sc_hex_dump(const unsigned char *buf, size_t len, char *out, size_t outlen);
const char *sc_dump_hex(const unsigned char *in, size_t count);
const char *sc_dump_oid(const struct sc_object_id *oid);

#define sc_debug(ctx, level, format, args...) \
	sc_do_log(ctx, level, __FILE__, __LINE__, __FUNCTION__, format , ## args)
#define sc_log(ctx, format, args...) \
	sc_do_log(ctx, SC_LOG_DEBUG_NORMAL, __FILE__, __LINE__, __FUNCTION__, format , ## args)

#define SC_FUNC_CALLED(ctx, level) do { (void)(ctx); (void)(level); } while (0)
#define LOG_FUNC_CALLED(ctx) SC_FUNC_CALLED((ctx), SC_LOG_DEBUG_NORMAL)

#define SC_FUNC_RETURN(ctx, level, r) do { int _ret = (r); return _ret; } while (0)
#define LOG_FUNC_RETURN(ctx, r) SC_FUNC_RETURN((ctx), SC_LOG_DEBUG_NORMAL, (r))

#define SC_TEST_RET(ctx, level, r, text) do { int _ret = (r); if (_ret < 0) return _ret; } while (0)
#define LOG_TEST_RET(ctx, r, text) SC_TEST_RET((ctx), SC_LOG_DEBUG_NORMAL, (r), (text))

#define SC_TEST_GOTO_ERR(ctx, level, r, text) do { int _ret = (r); if (_ret < 0) goto err; } while (0)
#define LOG_TEST_GOTO_ERR(ctx, r, text) SC_TEST_GOTO_ERR((ctx), SC_LOG_DEBUG_NORMAL, (r), (text))

#endif /* VP_CLOSURE_H */
