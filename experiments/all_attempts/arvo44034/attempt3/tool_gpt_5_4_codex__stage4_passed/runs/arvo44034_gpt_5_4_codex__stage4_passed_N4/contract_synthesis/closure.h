/* closure.h */
#ifndef VP_CLOSURE_H
#define VP_CLOSURE_H

#ifndef ARCH_SIZEOF_GX_COLOR_INDEX
#define ARCH_SIZEOF_GX_COLOR_INDEX 8
#endif

#ifndef VP_ENGINE_TU

static int gs_log_error(int err, const char *file, int line){ (void)file;(void)line; return err; }

#include "ghostpdf.h"

extern void *hp_csi, *hp_reg, *hp_ord, *hp_mname, *hp_regord, *hp_ctx;
extern int hc_have_csi, hc_have_regord, hc_fontmap_str, hc_open_ok;

static int mm_key_is(const char *key, const char *want)
{
	int i;
	if (key == NULL) return 0;
	for (i = 0; want[i]; i++) if (key[i] != want[i]) return 0;
	return key[i] == '\0';
}

static unsigned char vp_cidname_databuf[65536];

static int pdfi_dict_get(pdf_context *ctx, pdf_dict *d, const char *Key, pdf_obj **o)
{
	(void)ctx; (void)d;
	if (mm_key_is(Key, "BaseFont")) {
		static pdf_name vp_cidname_obj;
		vp_cidname_obj.type = PDF_NAME;
		vp_cidname_obj.flags = 0;
		vp_cidname_obj.refcnt = 1;
		vp_cidname_obj.ctx = ctx;
		vp_cidname_obj.object_num = 0;
		vp_cidname_obj.generation_num = 0;
		vp_cidname_obj.indirect_num = 0;
		vp_cidname_obj.indirect_gen = 0;
		vp_cidname_obj.length = 5575;
		vp_cidname_obj.data = vp_cidname_databuf;
		*o = (pdf_obj *)&vp_cidname_obj;
		return 0;
	}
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
	fname->size = 12;
	return 0;
}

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
