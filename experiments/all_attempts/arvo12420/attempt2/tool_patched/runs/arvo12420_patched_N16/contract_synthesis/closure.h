/* closure.h */
#ifndef VP_CLOSURE_H
#define VP_CLOSURE_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#ifndef _GL_ATTRIBUTE_PURE
#define _GL_ATTRIBUTE_PURE
#endif
#ifndef _GL_ATTRIBUTE_CONST
#define _GL_ATTRIBUTE_CONST
#endif
#ifndef _GL_ARG_NONNULL
#define _GL_ARG_NONNULL(params)
#endif

#define IDN2_LABEL_MAX_LENGTH 63
#define IDN2_DOMAIN_MAX_LENGTH 255

typedef enum
{
  IDN2_NFC_INPUT = 1,
  IDN2_ALABEL_ROUNDTRIP = 2,
  IDN2_TRANSITIONAL = 4,
  IDN2_NONTRANSITIONAL = 8,
  IDN2_ALLOW_UNASSIGNED = 16,
  IDN2_USE_STD3_ASCII_RULES = 32,
  IDN2_NO_TR46 = 64
} idn2_flags;

typedef enum
{
  IDN2_OK = 0,
  IDN2_MALLOC = -100,
  IDN2_NO_CODESET = -101,
  IDN2_ICONV_FAIL = -102,
  IDN2_ENCODING_ERROR = -200,
  IDN2_NFC = -201,
  IDN2_PUNYCODE_BAD_INPUT = -202,
  IDN2_PUNYCODE_BIG_OUTPUT = -203,
  IDN2_PUNYCODE_OVERFLOW = -204,
  IDN2_TOO_BIG_DOMAIN = -205,
  IDN2_TOO_BIG_LABEL = -206,
  IDN2_INVALID_ALABEL = -207,
  IDN2_UALABEL_MISMATCH = -208,
  IDN2_INVALID_FLAGS = -209,
  IDN2_NOT_NFC = -300,
  IDN2_2HYPHEN = -301,
  IDN2_HYPHEN_STARTEND = -302,
  IDN2_LEADING_COMBINING = -303,
  IDN2_DISALLOWED = -304,
  IDN2_CONTEXTJ = -305,
  IDN2_CONTEXTJ_NO_RULE = -306,
  IDN2_CONTEXTO = -307,
  IDN2_CONTEXTO_NO_RULE = -308,
  IDN2_UNASSIGNED = -309,
  IDN2_BIDI = -310,
  IDN2_DOT_IN_LABEL = -311,
  IDN2_INVALID_TRANSITIONAL = -312,
  IDN2_INVALID_NONTRANSITIONAL = -313
} idn2_rc;

extern char *strchrnul (const char *s, int c);

extern size_t u8_strlen (const uint8_t *s);
extern uint32_t *u32_cpy (uint32_t *dest, const uint32_t *src, size_t n);
extern uint8_t *u32_to_u8 (const uint32_t *s, size_t n, uint8_t *resultbuf,
			   size_t *lengthp);
extern uint32_t *u8_to_u32 (const uint8_t *s, size_t n, uint32_t *resultbuf,
			    size_t *lengthp);

typedef const struct vp_unicode_normalization_form *uninorm_t;
#define UNINORM_NFC ((uninorm_t) 0)
extern uint32_t *u32_normalize (uninorm_t nf, const uint32_t *s, size_t n,
				uint32_t *resultbuf, size_t *lengthp);

#endif /* VP_CLOSURE_H */
