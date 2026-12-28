/* closure.h */
#ifndef VP_CLOSURE_H
#define VP_CLOSURE_H

#include <stddef.h>

/* ------------------------------------------------------------------ *
 * What the program's build hands the module and the tree does not.
 *
 * src/crypto.h picks one of openssl.h / libgcrypt.h / mbedtls.h /
 * os400qc3.h / wincng.h and #errors when none is selected; not one of
 * those libraries is present here.  So crypto.h's own guard is defined
 * below, which makes its body a no-op, and the backend it would have
 * pulled in is stood in for -- names, shapes and values taken from
 * src/openssl.h, which is what the reported build used.  Nothing the
 * entry reaches computes a hash or a bignum, so these are declarations
 * only; none of them is defined.
 * ------------------------------------------------------------------ */

#define LIBSSH2_CRYPTO_H            /* stands in for src/crypto.h */
#define LIBSSH2_CRYPTO_ENGINE libssh2_vp

/* libssh2_priv.h:1009 takes a const struct iovec[] in a prototype and
   defines the struct itself only on _WIN32/_3DS; HAVE_SYS_UIO_H is not
   set here, so <sys/uio.h> is not pulled in either. */
struct iovec {
    void *iov_base;
    size_t iov_len;
};

/* Feature switches a backend header defines (openssl.h, mbedtls.h:81-112).
   crypto_config.h is included by those headers only, so it stays out. */
#define LIBSSH2_MD5             0
#define LIBSSH2_MD5_PEM         0
#define LIBSSH2_HMAC_RIPEMD     0
#define LIBSSH2_HMAC_SHA256     0
#define LIBSSH2_HMAC_SHA512     0
#define LIBSSH2_AES_GCM         0
#define LIBSSH2_AES_CBC         0
#define LIBSSH2_AES_CTR         0
#define LIBSSH2_BLOWFISH        0
#define LIBSSH2_RC4             0
#define LIBSSH2_CAST            0
#define LIBSSH2_3DES            0
#define LIBSSH2_RSA             0
#define LIBSSH2_RSA_SHA1        0
#define LIBSSH2_RSA_SHA2        0
#define LIBSSH2_DSA             0
#define LIBSSH2_ECDSA           0
#define LIBSSH2_ED25519         0

/* Digest lengths (openssl.h, mbedtls.h:117-124).  libssh2_priv.h:211
   sizes kmdhgGPshakex_state_t.h_sig_comp from SHA512_DIGEST_LENGTH. */
#define MD5_DIGEST_LENGTH       16
#define SHA_DIGEST_LENGTH       20
#define SHA256_DIGEST_LENGTH    32
#define SHA384_DIGEST_LENGTH    48
#define SHA512_DIGEST_LENGTH    64

#define EC_MAX_POINT_LEN ((528 * 2 / 8) + 1)

/* Backend types (openssl.h:433-503).  Only pointers to these are formed,
   so the structs stay incomplete. */
typedef struct vp_bn_st      _libssh2_bn;
typedef struct vp_bn_ctx_st  _libssh2_bn_ctx;
#define _libssh2_ec_key void
#define _libssh2_cipher_type(name) int (*name)(void)
#define _libssh2_cipher_ctx void *
#define _libssh2_dh_ctx _libssh2_bn *

/* SHA contexts and their operations.  kex.c:111-180 passes a context by
   address to init and by value to update and final, and casts a void *
   to a pointer to one, so each is a single object-sized type. */
typedef void *libssh2_sha1_ctx;
typedef void *libssh2_sha256_ctx;
typedef void *libssh2_sha384_ctx;
typedef void *libssh2_sha512_ctx;

int  libssh2_sha1_init(libssh2_sha1_ctx *ctx);
void libssh2_sha1_update(libssh2_sha1_ctx ctx, const void *data, size_t len);
void libssh2_sha1_final(libssh2_sha1_ctx ctx, void *out);
int  libssh2_sha256_init(libssh2_sha256_ctx *ctx);
void libssh2_sha256_update(libssh2_sha256_ctx ctx, const void *data,
                           size_t len);
void libssh2_sha256_final(libssh2_sha256_ctx ctx, void *out);
int  libssh2_sha384_init(libssh2_sha384_ctx *ctx);
void libssh2_sha384_update(libssh2_sha384_ctx ctx, const void *data,
                           size_t len);
void libssh2_sha384_final(libssh2_sha384_ctx ctx, void *out);
int  libssh2_sha512_init(libssh2_sha512_ctx *ctx);
void libssh2_sha512_update(libssh2_sha512_ctx ctx, const void *data,
                           size_t len);
void libssh2_sha512_final(libssh2_sha512_ctx ctx, void *out);

/* Diffie-Hellman group sizes (openssl.h:497-501). */
#define LIBSSH2_DH_GEX_MINGROUP     2048
#define LIBSSH2_DH_GEX_OPTGROUP     4096
#define LIBSSH2_DH_GEX_MAXGROUP     8192
#define LIBSSH2_DH_MAX_MODULUS_BITS 16384

/* Bignum and DH operations (openssl.h:484-518), which the backend spells
   as macros over its own library and which are plain functions here. */
_libssh2_bn_ctx *_libssh2_bn_ctx_new(void);
void _libssh2_bn_ctx_free(_libssh2_bn_ctx *bnctx);
_libssh2_bn *_libssh2_bn_init(void);
_libssh2_bn *_libssh2_bn_init_from_bin(void);
int _libssh2_bn_set_word(_libssh2_bn *bn, unsigned long val);
_libssh2_bn *_libssh2_bn_from_bin(_libssh2_bn *bn, size_t len,
                                  const unsigned char *val);
int _libssh2_bn_to_bin(_libssh2_bn *bn, unsigned char *val);
int _libssh2_bn_bytes(_libssh2_bn *bn);
int _libssh2_bn_bits(_libssh2_bn *bn);
void _libssh2_bn_free(_libssh2_bn *bn);

void libssh2_dh_init(_libssh2_dh_ctx *dhctx);
int  libssh2_dh_key_pair(_libssh2_dh_ctx *dhctx, _libssh2_bn *pub,
                         _libssh2_bn *g, _libssh2_bn *p, int group_order,
                         _libssh2_bn_ctx *bnctx);
int  libssh2_dh_secret(_libssh2_dh_ctx *dhctx, _libssh2_bn *secret,
                       _libssh2_bn *f, _libssh2_bn *p,
                       _libssh2_bn_ctx *bnctx);
void libssh2_dh_dtor(_libssh2_dh_ctx *dhctx);

int _libssh2_random(void *buf, size_t len);

#define libssh2_prepare_iovec(vec, len)  /* Empty, as in openssl.h. */

#endif /* VP_CLOSURE_H */
