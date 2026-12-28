/* closure.h */
#ifndef VP_CLOSURE_H
#define VP_CLOSURE_H

#ifndef ARCH_SIZEOF_GX_COLOR_INDEX
#define ARCH_SIZEOF_GX_COLOR_INDEX 8
#endif

/* Everything below is for the module translation unit only. The engine units (native
   replay, wrapper) also include this header, and ghostpdf.h redefines stderr to gs_stderr
   and stdin to gs_stdin, which those units use and do not declare. */
#ifndef VP_ENGINE_TU

static int gs_log_error(int err, const char *file, int line){ (void)file;(void)line; return err; }

#include "ghostpdf.h"

extern void *hp_basefont, *hp_csi, *hp_reg, *hp_ord, *hp_mname, *hp_regord, *hp_ctx;
extern int hc_have_csi, hc_have_regord, hc_fontmap_str, hc_open_ok, hc_fname_big;

static int mm_key_is(const char *key, const char *want)
{
	int i;
	if (key == NULL) return 0;
	for (i = 0; want[i]; i++) if (key[i] != want[i]) return 0;
	return key[i] == '\0';
}

static int pdfi_dict_get(pdf_context *ctx, pdf_dict *d, const char *Key, pdf_obj **o)
{
	(void)ctx; (void)d;
	if (mm_key_is(Key, "BaseFont"))      { *o = (pdf_obj *)hp_basefont; return 0; }
	if (mm_key_is(Key, "CIDSystemInfo")) { if (!hc_have_csi) { *o = 0; return gs_error_undefined; } *o = (pdf_obj *)hp_csi; return 0; }
	if (mm_key_is(Key, "Registry"))      { if (!hc_have_regord) { *o = 0; return gs_error_undefined; } *o = (pdf_obj *)hp_reg; return 0; }
	if (mm_key_is(Key, "Ordering"))      { if (!hc_have_regord) { *o = 0; return gs_error_undefined; } *o = (pdf_obj *)hp_ord; return 0; }
	*o = 0; return gs_error_undefined;
}

static int pdf_fontmap_lookup_cidfont(pdf_context *ctx, pdf_dict *fdict, pdf_name *name, pdf_obj **mname, int *findex)
{
	(void)ctx; (void)fdict; (void)name; (void)findex;
	if (hc_fontmap_str) { *mname = (pdf_obj *)hp_mname; return 0; }
	*mname = 0; return gs_error_undefined;
}

static int pdfi_name_alloc(pdf_context *ctx, byte *key, uint32_t size, pdf_obj **o)
{
	(void)ctx; (void)key; (void)size;
	*o = (pdf_obj *)hp_regord; return 0;
}

static int pdfi_open_resource_file(pdf_context *ctx, const char *fname, const int fnamelen, stream **s)
{
	(void)ctx; (void)fname; (void)fnamelen;
	if (hc_open_ok) { *s = (stream *)hp_ctx; return 0; }
	*s = 0; return gs_error_invalidfont;
}

static int sfilename(stream *s, gs_const_string *fname)
{
	(void)s;
	fname->data = (const byte *)hp_ctx;
	fname->size = hc_fname_big ? (gp_file_name_sizeof + 1) : 12;
	return 0;
}

/* memcpy performs the reported access; shim.h made it a function, so expand it at the call
   site (the report's line) and copy in words so the undo log is not flooded. */
#undef memcpy
#define memcpy(mm_d_, mm_s_, mm_n_) (__extension__ ({                    \
	char *mm_d = (char *)(mm_d_);                                        \
	const char *mm_s = (const char *)(mm_s_);                            \
	unsigned long mm_n = (unsigned long)(mm_n_), mm_i = 0;               \
	for (; mm_i + 8 <= mm_n; mm_i += 8)                                  \
		*(unsigned long *)(mm_d + mm_i) = *(const unsigned long *)(mm_s + mm_i); \
	for (; mm_i < mm_n; mm_i++)                                          \
		mm_d[mm_i] = mm_s[mm_i];                                         \
	mm_d;                                                                \
}))

#endif /* VP_ENGINE_TU */
#endif /* VP_CLOSURE_H */
