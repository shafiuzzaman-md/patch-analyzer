/* closure.h */
#ifndef VP_CLOSURE_H
#define VP_CLOSURE_H

/* offsetT: as.h typedefs bfd_signed_vma to offsetT and the stand-in leaves it
   opaque; struct relax_type needs a complete type, nothing reachable reads one. */
struct vp_opaque_bfd_signed_vma { long vp_v; };

/* Keeps generic_dwarf2_emit_offset, which assigns to an offsetT, out of the module. */
#define TC_DWARF2_EMIT_OFFSET(SYM, SIZE) ((void) (SYM), (void) (SIZE))

/* XRESIZEVEC expands to libiberty's xrealloc, which the module does not define:
   route the declaration and the call at :689 to the harness's stand-in. */
#define xrealloc hz_xrealloc

/* memset in 8-byte stores: an ordinary slot clears at least 1024 bytes, which one
   byte per store would spend the engine's 1024-entry undo log on. */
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
