/* closure.h */
#ifndef VP_CLOSURE_H
#define VP_CLOSURE_H

/* arch.h stood in empty: the one name the module's own headers still want. */
#define ARCH_SIZEOF_GX_COLOR_INDEX 8

/* strncat is the callee that performs the reported access, and it is libc. Give the
 * module a strncat of its own, expanded at the call site so the accesses are the
 * module's, on the line the report names. It does what strncat does and nothing more. */
#if defined(__has_include)
#  if __has_include(<string.h>)
#    include <string.h>
#  endif
#else
#  include <string.h>
#endif

#undef strncat
#define strncat(vp_dst_, vp_src_, vp_cnt_) (__extension__ ({                   \
	char *vp_d = (char *)(vp_dst_);                                            \
	const char *vp_s = (const char *)(vp_src_);                                \
	unsigned long vp_n = (unsigned long)(vp_cnt_);                             \
	unsigned long vp_e = 0, vp_i = 0;                                          \
	while (vp_d[vp_e] != '\0')                                                 \
		vp_e++;                                                                \
	while (vp_i < vp_n && vp_s[vp_i] != '\0') {                                \
		vp_d[vp_e + vp_i] = vp_s[vp_i];                                        \
		vp_i++;                                                                \
	}                                                                          \
	vp_d[vp_e + vp_i] = '\0';                                                  \
	vp_d;                                                                      \
}))

#endif /* VP_CLOSURE_H */
