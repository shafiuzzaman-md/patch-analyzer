/* closure.h */
#ifndef VP_CLOSURE_H
#define VP_CLOSURE_H

/* mem.h and ut.h reach lock_ops.h, which #errors without a locking method; dprint.h's
   printer is varargs and an indirect call. Their guards are defined, and what the
   module uses from them is written out below. */
#define mem_h 1
#define ut_h 1
#define dprint_h 1
#define _PARSE_CONTENT_H 1

/* parse_content.h */
#define TYPE_TEXT 1
#define TYPE_MESSAGE 2
#define TYPE_APPLICATION 3
#define TYPE_MULTIPART 4
#define TYPE_ALL 0xfe
#define TYPE_UNKNOWN 0xff

#define SUBTYPE_PLAIN 1
#define SUBTYPE_CPIM 2
#define SUBTYPE_SDP 3
#define SUBTYPE_CPLXML 4
#define SUBTYPE_PIDFXML 5
#define SUBTYPE_RLMIXML 6
#define SUBTYPE_RELATED 7
#define SUBTYPE_LPIDFXML 8
#define SUBTYPE_XPIDFXML 9
#define SUBTYPE_WATCHERINFOXML 10
#define SUBTYPE_EXTERNAL_BODY 11
#define SUBTYPE_XML_MSRTC_PIDF 12
#define SUBTYPE_CPIM_PIDFXML 13
#define SUBTYPE_MIXED 14
#define SUBTYPE_ISUP 15
#define SUBTYPE_ALL 0xfe
#define SUBTYPE_UNKNOWN 0xff

/* the log printer: arguments evaluated at the call site, as LOG_FX does */
extern volatile long vp_log_sink;

static void vp_log(long v) { vp_log_sink = v; }

#define VP_LSEL(_1, _2, _3, _4, _5, _6, _7, _8, _9, NAME, ...) NAME
#define VP_L0(f) vp_log(0)
#define VP_L1(f, a) vp_log((long)(a))
#define VP_L2(f, a, b) vp_log((long)(a) + (long)(b))
#define VP_L3(f, a, b, c) vp_log((long)(a) + (long)(b) + (long)(c))
#define VP_L4(f, a, b, c, d) vp_log((long)(a) + (long)(b) + (long)(c) + (long)(d))
#define VP_L5(f, a, b, c, d, e) vp_log((long)(a) + (long)(b) + (long)(c) + (long)(d) + (long)(e))
#define VP_L6(f, a, b, c, d, e, g) vp_log((long)(a) + (long)(b) + (long)(c) + (long)(d) + (long)(e) + (long)(g))
#define VP_L7(f, a, b, c, d, e, g, h) vp_log((long)(a) + (long)(b) + (long)(c) + (long)(d) + (long)(e) + (long)(g) + (long)(h))
#define VP_L8(f, a, b, c, d, e, g, h, i) vp_log((long)(a) + (long)(b) + (long)(c) + (long)(d) + (long)(e) + (long)(g) + (long)(h) + (long)(i))

#define VP_LOG(...) \
	VP_LSEL(__VA_ARGS__, VP_L8, VP_L7, VP_L6, VP_L5, VP_L4, VP_L3, VP_L2, VP_L1, VP_L0, 0)(__VA_ARGS__)

#define LM_ERR(...) VP_LOG(__VA_ARGS__)
#define LM_CRIT(...) VP_LOG(__VA_ARGS__)
#define LM_ALERT(...) VP_LOG(__VA_ARGS__)
#define LM_BUG(...) VP_LOG(__VA_ARGS__)
#define LM_WARN(...) VP_LOG(__VA_ARGS__)
#define LM_NOTICE(...) VP_LOG(__VA_ARGS__)
#define LM_INFO(...) VP_LOG(__VA_ARGS__)
#define LM_DBG(...) VP_LOG(__VA_ARGS__)
#define LOG(level, ...) VP_LOG(__VA_ARGS__)
#define DBG(...) VP_LOG(__VA_ARGS__)

#endif /* VP_CLOSURE_H */
