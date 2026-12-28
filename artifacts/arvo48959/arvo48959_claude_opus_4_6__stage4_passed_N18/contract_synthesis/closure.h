/* closure.h */
#ifndef VP_CLOSURE_H
#define VP_CLOSURE_H

/*
 * The module's only include is <private-lib-core.h>.  With the project's
 * configuration macros coming from the command line, that header takes its
 * LWS_WITH_TLS branch at :273 and includes "private-lib-tls.h", which lives in
 * lib/tls/ and is not on the include path -- a fatal error before the module's
 * own text is ever reached.
 *
 * So the header is neutralised by defining its own guard (:25-26), and what the
 * module actually uses from it is restated here, copied from the program's
 * headers.  The undefs below are belt and braces for any other path that might
 * reach the same include.
 */
#define __LWS_PRIVATE_LIB_CORE_H__

#undef LWS_WITH_TLS
#undef LWS_WITH_TLS_JIT_TRUST
#undef LWS_WITH_TLS_SESSIONS

#include <stddef.h>
#include <stdint.h>

/* include/libwebsockets.h:617-626 */
typedef enum {
	LWS_SRET_OK		= 0,
	LWS_SRET_WANT_INPUT	= (1 << 16),
	LWS_SRET_WANT_OUTPUT	= (1 << 17),
	LWS_SRET_FATAL		= (1 << 18),
	LWS_SRET_NO_FURTHER_IN	= (1 << 19),
	LWS_SRET_NO_FURTHER_OUT	= (1 << 20),
	LWS_SRET_AWAIT_RETRY	= (1 << 21),
	LWS_SRET_YIELD		= (1 << 22),
} lws_stateful_ret_t;

/* lib/core/private-lib-core.h:851-870 */
#define NUM_DEFLATE_CODE_SYMBOLS	288
#define NUM_DISTANCE_SYMBOLS		32
#define NUM_CODE_LENGTH_CODES		19
#define MAX_SYMBOLS			288

#define DEFLATE_CODE_BITLEN		15
#define DISTANCE_BITLEN			15
#define CODE_LENGTH_BITLEN		7
#define MAX_BIT_LENGTH			15

#define DEFLATE_CODE_BUFFER_SIZE	(NUM_DEFLATE_CODE_SYMBOLS * 2)
#define DISTANCE_BUFFER_SIZE		(NUM_DISTANCE_SYMBOLS * 2)
#define CODE_LENGTH_BUFFER_SIZE		(NUM_DISTANCE_SYMBOLS * 2)

typedef uint16_t huff_t;

/* lib/core/private-lib-core.h:918-924 */
typedef struct htree {
	huff_t			*tree2d;
	uint16_t		 maxbitlen;
	uint16_t		 numcodes;
} htree_t;

#endif /* VP_CLOSURE_H */
