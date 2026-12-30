/* closure.h */
#ifndef VP_CLOSURE_H
#define VP_CLOSURE_H

/* What config.h would have given buffer.c's headers (priv.h:43, priv.h:173). */
#define HAVE_STRTOULL 1
#define HAVE_STRNDUP 1
#define HAVE_COMPILER__FUNC__ 1

#include "libssh/priv.h"

/* string.c:56, string.c:264 and string.c:249, and misc.c's explicit_bzero, kept in
 * the module under their own static names so the module's calls bind here. A
 * string is packed { uint32_t size; unsigned char data[1]; }, size big endian. */
__attribute__((unused))
static void h_explicit_bzero(void *s, size_t n)
{
	volatile unsigned char *p = (volatile unsigned char *)s;
	size_t i;

	for (i = 0; i < n; i++)
		p[i] = 0;
}

__attribute__((unused))
static struct ssh_string_struct *h_string_new(size_t size)
{
	unsigned char *str;
	size_t k;

	if (size > 0x10000000)
		return NULL;
	/* the length is at most what the buffer holds; counting up to it keeps the
	   allocation size concrete on each path */
	for (k = 0; k < size; k++)
		;
	str = malloc(4 + 1 + k);
	if (str == NULL)
		return NULL;
	str[0] = (unsigned char)(size >> 24);
	str[1] = (unsigned char)(size >> 16);
	str[2] = (unsigned char)(size >> 8);
	str[3] = (unsigned char)size;
	str[4] = 0;
	return (struct ssh_string_struct *)str;
}

__attribute__((unused))
static void *h_string_data(struct ssh_string_struct *s)
{
	if (s == NULL)
		return NULL;
	return (unsigned char *)s + 4;
}

__attribute__((unused))
static void h_string_burn(struct ssh_string_struct *s)
{
	unsigned char *b = (unsigned char *)s;
	size_t n;

	if (b == NULL)
		return;
	n = ((size_t)b[0] << 24) | ((size_t)b[1] << 16) | ((size_t)b[2] << 8) | b[3];
	if (n == 0)
		return;
	h_explicit_bzero(b + 4, n);
}

__attribute__((unused))
static uint32_t h_ntohl(uint32_t x)
{
	return ((x & 0xffu) << 24) | ((x & 0xff00u) << 8) | ((x >> 8) & 0xff00u) | (x >> 24);
}

__attribute__((unused))
static uint16_t h_ntohs(uint16_t x)
{
	return (uint16_t)(((x & 0xffu) << 8) | (x >> 8));
}

#undef ntohl
#define ntohl h_ntohl
#undef ntohs
#define ntohs h_ntohs
#define explicit_bzero h_explicit_bzero
#define ssh_string_new h_string_new
#define ssh_string_data h_string_data
#define ssh_string_burn h_string_burn

/* va_copy and va_end as the x86-64 ABI defines them: va_list is one 24-byte
 * __va_list_tag, copied as bytes, and va_end does nothing. Written out so the
 * module makes no llvm.va_copy or llvm.va_end call; va_arg is inline code.
 * The copy is inline so it stays a store to the function's own local. */
#undef va_copy
#define va_copy(d, s) do { \
	unsigned char *h_d_ = (unsigned char *)(d); \
	const unsigned char *h_s_ = (const unsigned char *)(s); \
	size_t h_i_; \
	for (h_i_ = 0; h_i_ < sizeof(va_list); h_i_++) \
		h_d_[h_i_] = h_s_[h_i_]; \
} while (0)
#undef va_end
#define va_end(ap) ((void)(ap))

#endif /* VP_CLOSURE_H */
