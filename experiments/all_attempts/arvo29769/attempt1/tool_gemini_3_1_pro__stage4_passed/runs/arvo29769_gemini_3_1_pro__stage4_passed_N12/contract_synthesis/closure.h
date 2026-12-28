/* closure.h */
/* closure.h: a minimal crypto backend for kex.c. The cryptographic operations are
   harness stand-ins (fk_*); the string_buf parsers of misc.c are copied verbatim. */
#ifndef FK_CLOSURE_H
#define FK_CLOSURE_H

#define HAVE_SYS_UIO_H 1
#define HAVE_INTTYPES_H 1
#define HAVE_UNISTD_H 1
#define HAVE_STDLIB_H 1
#include <sys/uio.h>

#define LIBSSH2_RSA 0
#define LIBSSH2_DSA 0
#define LIBSSH2_ED25519 0
#define LIBSSH2_MD5 0
#define LIBSSH2_HMAC_RIPEMD 0
#define LIBSSH2_AES_CTR 0
#define LIBSSH2_AES 0
#define LIBSSH2_BLOWFISH 0
#define LIBSSH2_RC4 0
#define LIBSSH2_CAST 0
#define LIBSSH2_3DES 0

#define SHA_DIGEST_LENGTH 20
#define SHA256_DIGEST_LENGTH 32
#define SHA384_DIGEST_LENGTH 48
#define SHA512_DIGEST_LENGTH 64
#define EC_MAX_POINT_LEN ((528 * 2 / 8) + 1)

struct fk_md { int alg; };
struct fk_bn { int bits; };
struct fk_ec_key { int curve; };

int fk_md_init(struct fk_md **ctx, int alg);
int fk_md_update(struct fk_md *ctx, const void *data, size_t len);
int fk_md_final(struct fk_md *ctx, unsigned char *out, int alg);
struct fk_bn *fk_bn_new(void);
void fk_bn_free(struct fk_bn *bn);
int fk_bn_set_word(struct fk_bn *bn, unsigned long val);
struct fk_bn *fk_bn_from_bin(struct fk_bn *bn, int len, const unsigned char *val);
int fk_bn_to_bin(const struct fk_bn *bn, unsigned char *val);
int fk_bn_bytes(const struct fk_bn *bn);
int fk_bn_bits(const struct fk_bn *bn);
int fk_dh_init(struct fk_bn **dh);
int fk_dh_key_pair(struct fk_bn **dh, struct fk_bn *pub, struct fk_bn *g, struct fk_bn *p, int group_order, struct fk_bn *ctx);
int fk_dh_secret(struct fk_bn **dh, struct fk_bn *secret, struct fk_bn *f, struct fk_bn *p, struct fk_bn *ctx);
void fk_dh_dtor(struct fk_bn **dh);
int fk_random(unsigned char *buf, int len);
void fk_ec_free(struct fk_ec_key *key);

#define libssh2_sha1_ctx struct fk_md *
#define libssh2_sha1_init(x) fk_md_init((x), 1)
#define libssh2_sha1_update(ctx, data, len) fk_md_update((ctx), (data), (len))
#define libssh2_sha1_final(ctx, out) fk_md_final((ctx), (out), 1)
#define libssh2_sha256_ctx struct fk_md *
#define libssh2_sha256_init(x) fk_md_init((x), 256)
#define libssh2_sha256_update(ctx, data, len) fk_md_update((ctx), (data), (len))
#define libssh2_sha256_final(ctx, out) fk_md_final((ctx), (out), 256)
#define libssh2_sha384_ctx struct fk_md *
#define libssh2_sha384_init(x) fk_md_init((x), 384)
#define libssh2_sha384_update(ctx, data, len) fk_md_update((ctx), (data), (len))
#define libssh2_sha384_final(ctx, out) fk_md_final((ctx), (out), 384)
#define libssh2_sha512_ctx struct fk_md *
#define libssh2_sha512_init(x) fk_md_init((x), 512)
#define libssh2_sha512_update(ctx, data, len) fk_md_update((ctx), (data), (len))
#define libssh2_sha512_final(ctx, out) fk_md_final((ctx), (out), 512)

#define libssh2_prepare_iovec(vec, len)
#define _libssh2_random(buf, len) fk_random((buf), (len))

#define _libssh2_bn struct fk_bn
#define _libssh2_bn_ctx struct fk_bn
#define _libssh2_bn_ctx_new() fk_bn_new()
#define _libssh2_bn_ctx_free(bnctx) fk_bn_free(bnctx)
#define _libssh2_bn_init() fk_bn_new()
#define _libssh2_bn_init_from_bin() fk_bn_new()
#define _libssh2_bn_set_word(bn, val) fk_bn_set_word((bn), (val))
#define _libssh2_bn_from_bin(bn, len, val) fk_bn_from_bin((bn), (len), (val))
#define _libssh2_bn_to_bin(bn, val) fk_bn_to_bin((bn), (val))
#define _libssh2_bn_bytes(bn) fk_bn_bytes(bn)
#define _libssh2_bn_bits(bn) fk_bn_bits(bn)
#define _libssh2_bn_free(bn) fk_bn_free(bn)
#define _libssh2_dh_ctx struct fk_bn *
#define libssh2_dh_init(dhctx) fk_dh_init(dhctx)
#define libssh2_dh_key_pair(dhctx, public, g, p, group_order, bnctx) \
    fk_dh_key_pair((dhctx), (public), (g), (p), (group_order), (bnctx))
#define libssh2_dh_secret(dhctx, secret, f, p, bnctx) \
    fk_dh_secret((dhctx), (secret), (f), (p), (bnctx))
#define libssh2_dh_dtor(dhctx) fk_dh_dtor(dhctx)

typedef enum {
    LIBSSH2_EC_CURVE_NISTP256 = 415,
    LIBSSH2_EC_CURVE_NISTP384 = 715,
    LIBSSH2_EC_CURVE_NISTP521 = 716
} libssh2_curve_type;
#define libssh2_ecdsa_ctx struct fk_ec_key
#define _libssh2_ec_key struct fk_ec_key
#define _libssh2_ecdsa_free(ecdsactx) fk_ec_free(ecdsactx)

#define _libssh2_cipher_type(name) int name
#define _libssh2_cipher_ctx int
#define _libssh2_cipher_dtor(ctx) ((void)0)

/* misc.c's parsers, kept static so every version compiles its own copy */
#define _libssh2_ntohu32 fk_ntohu32
#define _libssh2_htonu32 fk_htonu32
#define _libssh2_get_u32 fk_get_u32
#define _libssh2_check_length fk_check_length
#define _libssh2_get_string fk_get_string
#define _libssh2_copy_string fk_copy_string
struct string_buf;
struct _LIBSSH2_SESSION;
static unsigned int fk_ntohu32(const unsigned char *buf);
static void fk_htonu32(unsigned char *buf, uint32_t value);
static int fk_get_u32(struct string_buf *buf, uint32_t *out);
static int fk_check_length(struct string_buf *buf, size_t len);
static int fk_get_string(struct string_buf *buf, unsigned char **outbuf,
                         size_t *outlen);
static int fk_copy_string(struct _LIBSSH2_SESSION *session,
                          struct string_buf *buf, unsigned char **outbuf,
                          size_t *outlen);

#include "libssh2_priv.h"

static unsigned int fk_ntohu32(const unsigned char *buf)
{
    return (((unsigned int)buf[0] << 24)
           | ((unsigned int)buf[1] << 16)
           | ((unsigned int)buf[2] << 8)
           | ((unsigned int)buf[3]));
}

static void fk_htonu32(unsigned char *buf, uint32_t value)
{
    buf[0] = (value >> 24) & 0xFF;
    buf[1] = (value >> 16) & 0xFF;
    buf[2] = (value >> 8) & 0xFF;
    buf[3] = value & 0xFF;
}

static int fk_check_length(struct string_buf *buf, size_t len)
{
    unsigned char *endp = &buf->data[buf->len];
    size_t left = endp - buf->dataptr;
    return ((len <= left) && (left <= buf->len));
}

static int fk_get_u32(struct string_buf *buf, uint32_t *out)
{
    if(!fk_check_length(buf, 4)) {
        return -1;
    }

    *out = fk_ntohu32(buf->dataptr);
    buf->dataptr += 4;
    return 0;
}

static int fk_get_string(struct string_buf *buf, unsigned char **outbuf,
                         size_t *outlen)
{
    uint32_t data_len;
    if(fk_get_u32(buf, &data_len) != 0) {
        return -1;
    }
    if(!fk_check_length(buf, data_len)) {
        return -1;
    }
    *outbuf = buf->dataptr;
    buf->dataptr += data_len;

    if(outlen)
        *outlen = (size_t)data_len;

    return 0;
}

static int fk_copy_string(LIBSSH2_SESSION *session, struct string_buf *buf,
                          unsigned char **outbuf, size_t *outlen)
{
    size_t str_len;
    unsigned char *str;

    if(fk_get_string(buf, &str, &str_len)) {
        return -1;
    }

    *outbuf = LIBSSH2_ALLOC(session, str_len);
    if(*outbuf) {
        memcpy(*outbuf, str, str_len);
    }
    else {
        return -1;
    }

    if(outlen)
        *outlen = str_len;

    return 0;
}

#endif /* FK_CLOSURE_H */
