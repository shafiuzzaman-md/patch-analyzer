/* closure.h */
#ifndef ARVO53210_CLOSURE_H
#define ARVO53210_CLOSURE_H
/* Scalar types the engine's generated units (stub.c, replay.c) take from the json
   signature (gchar **, gconstpointer). These are glib's own definitions, so the module
   translation unit's real headers redefine them to the same types, which C permits. */
typedef char gchar;
typedef void *gpointer;
typedef const void *gconstpointer;
typedef unsigned int guint;
typedef int gint;
typedef int gboolean;
#ifndef VP_ENGINE_TU
#include <gst/gst.h>
/* G_DEFINE_TYPE builds gst_sub_parse_get_type with a g_once_init_enter, an atomic load the
   checker cannot read (ACCESS_NOT_CHECKABLE). The function is never reached from
   subrip_fix_up_markup, so emit a trivial get_type with no atomic and no class_init, while
   still defining the parent_class the file's change_state uses. */
#undef G_DEFINE_TYPE
#define G_DEFINE_TYPE(TN, t_n, T_P) \
  static gpointer t_n##_parent_class = ((gpointer)0); \
  GType t_n##_get_type(void) { static GType vp_id = 0; if (!vp_id) vp_id = 1; return vp_id; }
/* debug globals the GST_LOG sites reference; they live in libgstreamer, which is not
   linked. With the minimum level at NONE the log branch is kept but never taken. */
GstDebugLevel _gst_debug_min = GST_LEVEL_NONE;
GstDebugCategory *sub_parse_debug = ((GstDebugCategory *)0);

/* --- the small GLib subset the tag loop and reconstruction use; real GLib is not linked.
   Scratch comes from malloc (the engine routes the module's malloc to a window-aware
   allocator, so stores into it are sound and it is not pre-state), and nothing is freed
   (g_free is a no-op: the reconstruction calls g_free on *p_txt, which would be the engine's
   sink object). The one observed effect is mm_recon, a small module static the reconstruction
   writes the finished text into: content the two versions can be compared on, with no
   pointer values that would differ between the separately compiled modules. --- */
#include <stdlib.h>
static char mm_recon[256];               /* the observation: the rebuilt *p_txt text */
static unsigned long mm_len(const char *s) { unsigned long n = 0; while (s[n]) n++; return n; }

guint g_strv_length(gchar **v) { guint n = 0; if (v) while (v[n]) n++; return n; }

void g_free(gpointer p) { (void)p; }        /* no-op: never free the engine's sink object */

/* g_strconcat is variadic and reached (a variadic function body would be CALL_LEAVES_MODULE),
   so expand it to a NULL-terminated array via a compound literal: no va_start, any arity. */
static gchar *mm_concat_v(const char *const *parts)
{
	unsigned long tot = 0, i, k, j = 0;
	char *r;
	for (i = 0; parts[i]; i++) tot += mm_len(parts[i]);
	r = (char *)malloc(tot + 1);
	for (i = 0; parts[i]; i++) for (k = 0; parts[i][k]; k++) r[j++] = parts[i][k];
	r[j] = '\0';
	return r;
}
#undef g_strconcat
#define g_strconcat(...) mm_concat_v((const char *[]){ __VA_ARGS__ })

struct mm_regex { char tag[16]; };
struct mm_match { int matched; int len; const char *src; };

GRegex *g_regex_new(const gchar *pattern, GRegexCompileFlags cf, GRegexMatchFlags mf, GError **err)
{
	struct mm_regex *r = (struct mm_regex *)malloc(sizeof *r);
	int i = 0; const char *p = pattern;
	(void)cf; (void)mf; (void)err;
	if (*p == '<') p++;
	while (*p && *p != '\\' && *p != '>' && i < 15) r->tag[i++] = *p++;
	r->tag[i] = '\0';
	return (GRegex *)r;
}

gboolean g_regex_match(const GRegex *rg, const gchar *str, GRegexMatchFlags mf, GMatchInfo **mi)
{
	struct mm_regex *r = (struct mm_regex *)rg;
	struct mm_match *m = (struct mm_match *)malloc(sizeof *m);
	unsigned long tl = mm_len(r->tag), k;
	(void)mf;
	m->matched = 0; m->len = 0; m->src = str;
	if (str[0] == '<') {
		int same = 1;
		for (k = 0; k < tl; k++) if (str[1 + k] != r->tag[k]) { same = 0; break; }
		if (same) {
			unsigned long jj = 1 + tl;
			while (str[jj] && str[jj] != '>' &&
			       ((str[jj] >= 'a' && str[jj] <= 'z') || (str[jj] >= 'A' && str[jj] <= 'Z') ||
			        (str[jj] >= '0' && str[jj] <= '9') || str[jj] == '.' || str[jj] == ' ' ||
			        str[jj] == '\t' || str[jj] == '(' || str[jj] == ')'))
				jj++;
			if (str[jj] == '>') { m->matched = 1; m->len = (int)(jj + 1); }
		}
	}
	*mi = (GMatchInfo *)m;
	return m->matched;
}

gboolean g_match_info_matches(const GMatchInfo *mi) { return ((struct mm_match *)mi)->matched; }

gchar *g_match_info_fetch(const GMatchInfo *mi, gint n)
{
	struct mm_match *m = (struct mm_match *)mi;
	char *w; int i;
	(void)n;
	w = (char *)malloc(m->len + 1);
	for (i = 0; i < m->len; i++) w[i] = m->src[i];
	w[m->len] = '\0';
	return w;
}

gboolean g_match_info_fetch_pos(const GMatchInfo *mi, gint n, gint *start, gint *end)
{
	struct mm_match *m = (struct mm_match *)mi;
	(void)n;
	if (start) *start = m->matched ? 0 : -1;
	if (end) *end = m->matched ? m->len : -1;
	return m->matched;
}

void g_match_info_free(GMatchInfo *mi) { (void)mi; }
void g_regex_unref(GRegex *rg) { (void)rg; }

gchar *g_ascii_strdown(const gchar *s, gssize len)
{
	unsigned long n = (len < 0) ? mm_len(s) : (unsigned long)len, i;
	char *r = (char *)malloc(n + 1);
	for (i = 0; i < n; i++) { char c = s[i]; r[i] = (c >= 'A' && c <= 'Z') ? c + 32 : c; }
	r[n] = '\0';
	return r;
}

gint g_ascii_strncasecmp(const gchar *a, const gchar *b, gsize n)
{
	gsize i;
	for (i = 0; i < n; i++) {
		char ca = a[i], cb = b[i];
		if (ca >= 'A' && ca <= 'Z') ca += 32;
		if (cb >= 'A' && cb <= 'Z') cb += 32;
		if (ca != cb) return (int)(unsigned char)ca - (int)(unsigned char)cb;
		if (!ca) break;
	}
	return 0;
}

/* GPtrArray with GLib's public layout, so g_ptr_array_index (a macro over ->pdata) works. */
struct mm_pa { gpointer *pdata; guint len; GDestroyNotify ff; gpointer buf[64]; };

GPtrArray *g_ptr_array_new_with_free_func(GDestroyNotify ff)
{
	struct mm_pa *a = (struct mm_pa *)malloc(sizeof *a);
	a->pdata = a->buf; a->len = 0; a->ff = ff;
	return (GPtrArray *)a;
}

void g_ptr_array_add(GPtrArray *arr, gpointer d)
{
	struct mm_pa *a = (struct mm_pa *)arr;
	if (a->len < 64) a->buf[a->len++] = d;
	a->pdata = a->buf;
}

gpointer g_ptr_array_remove_index(GPtrArray *arr, guint i)
{
	struct mm_pa *a = (struct mm_pa *)arr;
	gpointer x = a->buf[i];
	guint k;
	for (k = i; k + 1 < a->len; k++) a->buf[k] = a->buf[k + 1];
	if (a->len) a->len--;
	return x;
}

gpointer *g_ptr_array_free(GPtrArray *arr, gboolean free_seg) { (void)arr; (void)free_seg; return (gpointer *)0; }

/* GString over malloc; g_string_append_c is an inline over ->str/->len/->allocated_len. */
GString *g_string_new(const gchar *init)
{
	GString *s = (GString *)malloc(sizeof *s);
	unsigned long n = init ? mm_len(init) : 0, i;
	s->allocated_len = 1024;
	s->str = (char *)malloc(s->allocated_len);
	for (i = 0; i < n; i++) s->str[i] = init[i];
	s->str[n] = '\0';
	s->len = n;
	return s;
}

GString *g_string_append(GString *s, const gchar *val)
{
	unsigned long n = mm_len(val), i;
	for (i = 0; i < n && s->len + 1 < s->allocated_len; i++) s->str[s->len++] = val[i];
	s->str[s->len] = '\0';
	return s;
}

/* Return the finished text in a fixed module static (the observation), copied in words so
   the undo log is not flooded and holding no pointer that would differ across the versions. */
gchar *g_string_free(GString *s, gboolean free_segment)
{
	unsigned long n = s->len, i;
	(void)free_segment;
	if (n > sizeof mm_recon - 1) n = sizeof mm_recon - 1;
	for (i = 0; i < sizeof mm_recon; i += 8) *(unsigned long *)(mm_recon + i) = 0;
	for (i = 0; i < n; i++) mm_recon[i] = s->str[i];
	mm_recon[n] = '\0';
	return mm_recon;
}
#endif
#endif
