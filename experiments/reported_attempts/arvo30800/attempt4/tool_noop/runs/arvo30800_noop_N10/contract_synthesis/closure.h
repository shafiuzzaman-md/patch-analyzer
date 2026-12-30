/* closure.h */
#ifndef VP_CLOSURE_H
#define VP_CLOSURE_H

#include <stddef.h>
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
#define sc_debug_hex(ctx, level, label, data, len) \
	do { (void)(ctx); (void)(level); (void)(label); (void)(data); (void)(len); } while (0)
#define sc_log_hex(ctx, label, data, len) \
	do { (void)(ctx); (void)(label); (void)(data); (void)(len); } while (0)

#define SC_FUNC_RETURN(ctx, level, r) do { int _ret = (r); return _ret; } while (0)
#define LOG_FUNC_RETURN(ctx, r) SC_FUNC_RETURN((ctx), SC_LOG_DEBUG_NORMAL, (r))

#define SC_TEST_RET(ctx, level, r, text) do { int _ret = (r); if (_ret < 0) return _ret; } while (0)
#define LOG_TEST_RET(ctx, r, text) SC_TEST_RET((ctx), SC_LOG_DEBUG_NORMAL, (r), (text))

#define SC_TEST_GOTO_ERR(ctx, level, r, text) do { int _ret = (r); if (_ret < 0) goto err; } while (0)
#define LOG_TEST_GOTO_ERR(ctx, r, text) SC_TEST_GOTO_ERR((ctx), SC_LOG_DEBUG_NORMAL, (r), (text))

/* asn1.c's tag reader and tag search, verbatim; asn1.h's declarations then name these */
#define sc_asn1_read_tag closure_sc_asn1_read_tag
#define sc_asn1_find_tag closure_sc_asn1_find_tag

#define CLOSURE_SUCCESS                   0        /* SC_SUCCESS */
#define CLOSURE_ERROR_INVALID_ASN1_OBJECT (-1401)  /* SC_ERROR_INVALID_ASN1_OBJECT */
#define CLOSURE_ERROR_ASN1_END_OF_CONTENTS (-1403) /* SC_ERROR_ASN1_END_OF_CONTENTS */
#define CLOSURE_ASN1_TAGNUM_SIZE          3        /* SC_ASN1_TAGNUM_SIZE */
#define CLOSURE_ASN1_TAG_CLASS            0xC0     /* SC_ASN1_TAG_CLASS */
#define CLOSURE_ASN1_TAG_CONSTRUCTED      0x20     /* SC_ASN1_TAG_CONSTRUCTED */
#define CLOSURE_ASN1_TAG_PRIMITIVE        0x1F     /* SC_ASN1_TAG_PRIMITIVE */
#define CLOSURE_ASN1_TAG_EOC              0        /* SC_ASN1_TAG_EOC */

static int closure_sc_asn1_read_tag(const unsigned char ** buf, size_t buflen,
		     unsigned int *cla_out, unsigned int *tag_out, size_t *taglen)
{
	const unsigned char *p = *buf;
	size_t left = buflen, len;
	unsigned int cla, tag, i;

	*buf = NULL;

	if (left == 0 || !p)
		return CLOSURE_ERROR_INVALID_ASN1_OBJECT;
	if (*p == 0xff || *p == 0) {
		/* end of data reached */
		*taglen = 0;
		*tag_out = CLOSURE_ASN1_TAG_EOC;
		return CLOSURE_SUCCESS;
	}

	cla = (*p & CLOSURE_ASN1_TAG_CLASS) | (*p & CLOSURE_ASN1_TAG_CONSTRUCTED);
	tag = *p & CLOSURE_ASN1_TAG_PRIMITIVE;
	p++;
	left--;
	if (tag == CLOSURE_ASN1_TAG_PRIMITIVE) {
		/* high tag number */
		size_t n = CLOSURE_ASN1_TAGNUM_SIZE - 1;
		/* search the last tag octet */
		do {
			if (left == 0 || n == 0)
				return CLOSURE_ERROR_INVALID_ASN1_OBJECT;
			tag <<= 8;
			tag |= *p;
			p++;
			left--;
			n--;
		} while (tag & 0x80);
	}

	/* parse length byte(s) */
	if (left == 0)
		return CLOSURE_ERROR_INVALID_ASN1_OBJECT;
	len = *p;
	p++;
	left--;
	if (len & 0x80) {
		len &= 0x7f;
		unsigned int a = 0;
		if (len > sizeof a || len > left)
			return CLOSURE_ERROR_INVALID_ASN1_OBJECT;
		for (i = 0; i < len; i++) {
			a <<= 8;
			a |= *p;
			p++;
			left--;
		}
		len = a;
	}

	*cla_out = cla;
	*tag_out = tag;
	*taglen = len;
	*buf = p;

	if (len > left)
		return CLOSURE_ERROR_ASN1_END_OF_CONTENTS;

	return CLOSURE_SUCCESS;
}

static const unsigned char *closure_sc_asn1_find_tag(struct sc_context *ctx,
	const unsigned char * buf, size_t buflen, unsigned int tag_in, size_t *taglen_in)
{
	size_t left = buflen, taglen;
	const unsigned char *p = buf;

	(void)ctx;
	*taglen_in = 0;
	while (left >= 2) {
		unsigned int cla = 0, tag, mask = 0xff00;

		buf = p;
		/* read a tag */
		if (closure_sc_asn1_read_tag(&p, left, &cla, &tag, &taglen) != CLOSURE_SUCCESS
				|| p == NULL)
			return NULL;

		left -= (p - buf);
		/* we need to shift the class byte to the leftmost
		 * byte of the tag */
		while ((tag & mask) != 0) {
			cla  <<= 8;
			mask <<= 8;
		}
		/* compare the read tag with the given tag */
		if ((tag | cla) == tag_in) {
			/* we have a match => return length and value part */
			if (taglen > left)
				return NULL;
			*taglen_in = taglen;
			return p;
		}
		/* otherwise continue reading tags */
		left -= taglen;
		p += taglen;
	}
	return NULL;
}

/* structs the stand-ins below need; card-iasecc.c is one big #ifdef ENABLE_OPENSSL */
#ifndef ENABLE_OPENSSL
#define ENABLE_OPENSSL 1
#endif
#include "opensc.h"

/* rv = iso_ops->process_fci(...) is on the only way to the reported read. iso_ops is
   card-iasecc.c's own NULL file-static; renaming it makes the module's line the
   definition of closure_iso_ops. A callee that returns SC_SUCCESS and writes nothing the
   rest of the function reads stands in for the ISO parse. */
static int
closure_iso_process_fci(struct sc_card *card, struct sc_file *file,
		const unsigned char *buf, size_t buflen)
{
	(void)card; (void)file; (void)buf; (void)buflen;
	return SC_SUCCESS;
}

static const struct sc_card_operations closure_iso_ops_impl = {
	.process_fci = closure_iso_process_fci
};

static const struct sc_card_operations *closure_iso_ops;
#define iso_ops closure_iso_ops

/* every card-iasecc.c function runs this at entry; it points the module's own iso_ops at
   the table above, in the module's unit so the module's copy of the static is the one set */
#define SC_FUNC_CALLED(ctx, level) do { closure_iso_ops = &closure_iso_ops_impl; (void)(ctx); (void)(level); } while (0)
#define LOG_FUNC_CALLED(ctx) SC_FUNC_CALLED((ctx), SC_LOG_DEBUG_NORMAL)

struct iasecc_se_info;

/* the two names card-iasecc.c's own file no longer supplies; neither is reachable from
   iasecc_process_fci */
__attribute__((unused)) static int
iasecc_se_cache_info(struct sc_card *card, struct iasecc_se_info *se)
{
	(void)card; (void)se;
	return SC_SUCCESS;
}

__attribute__((unused)) static int
iasecc_se_get_info_from_cache(struct sc_card *card, struct iasecc_se_info *se)
{
	(void)card; (void)se;
	return SC_ERROR_OBJECT_NOT_FOUND;
}

#endif /* VP_CLOSURE_H */
