/* closure.h */
#ifndef VP_CLOSURE_H
#define VP_CLOSURE_H

struct vp_opaque_bfd_signed_vma { long vp_v; };

#define TC_DWARF2_EMIT_OFFSET(SYM, SIZE) ((void) (SYM), (void) (SIZE))

#define xrealloc hz_xrealloc

#undef memset
#define memset hz_memset
__attribute__((unused))
static void *hz_memset(void *d, int c, size_t n)
{
	unsigned char *p = (unsigned char *) d;
	unsigned long long w = (unsigned char) c * 0x0101010101010101ULL;

	while (n > 0 && ((unsigned long) p & 7UL) != 0) {
		*p++ = (unsigned char) c;
		n--;
	}
	while (n >= 8) {
		*(unsigned long long *) p = w;
		p += 8;
		n -= 8;
	}
	while (n > 0) {
		*p++ = (unsigned char) c;
		n--;
	}
	return d;
}

#endif /* VP_CLOSURE_H */
