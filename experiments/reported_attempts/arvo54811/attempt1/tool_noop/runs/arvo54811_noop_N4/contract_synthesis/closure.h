/* closure.h */
/* The GStreamer headers the module includes, taken over by their include guards:
   in their place the types, macros and declarations the file uses, spelled as
   gst/gsttypefind.h, gst/gstcaps.h, gst/gstutils.h and gst/base/gstbytereader.h
   spell them. Logging macros expand to nothing, the same for every version. */
#ifndef VP_CLOSURE_H
#define VP_CLOSURE_H

#define __GST_H__
#define __GST_PB_UTILS_BASE_UTILS_H__
#define __GST_BYTE_READER_H__
#define __GST_TYPE_FIND_FUNCTIONS_PLUGIN_H__

#include <glib.h>

/* glib */
typedef gsize GType;
#define G_TYPE_BOOLEAN ((GType) (5 << 2))
#define G_TYPE_INT ((GType) (6 << 2))
#define G_TYPE_STRING ((GType) (16 << 2))
#define G_LITTLE_ENDIAN 1234
#define G_BIG_ENDIAN 4321
#define G_BYTE_ORDER G_LITTLE_ENDIAN
#define G_GINT64_MODIFIER "l"
#define G_GUINT64_FORMAT "lu"
#define G_GUINT64_CONSTANT(val) (val##UL)
#define GUINT16_SWAP_LE_BE(val) ((guint16) ((guint16) (val) >> 8 | (guint16) (val) << 8))
#define G_PASTE_ARGS(a, b) a##b
#define G_PASTE(a, b) G_PASTE_ARGS (a, b)
#undef MAX
#define MAX(a, b) (((a) > (b)) ? (a) : (b))
#undef MIN
#define MIN(a, b) (((a) < (b)) ? (a) : (b))
#undef ABS
#define ABS(a) (((a) < 0) ? -(a) : (a))
#undef CLAMP
#define CLAMP(x, low, high) (((x) > (high)) ? (high) : (((x) < (low)) ? (low) : (x)))

/* the ASCII classes of glib's g_ascii_table, as ranges */
#define g_ascii_isdigit(c) ((guchar) (c) >= '0' && (guchar) (c) <= '9')
#define g_ascii_isupper(c) ((guchar) (c) >= 'A' && (guchar) (c) <= 'Z')
#define g_ascii_islower(c) ((guchar) (c) >= 'a' && (guchar) (c) <= 'z')
#define g_ascii_isalpha(c) (g_ascii_isupper (c) || g_ascii_islower (c))
#define g_ascii_isalnum(c) (g_ascii_isalpha (c) || g_ascii_isdigit (c))
#define g_ascii_isprint(c) ((guchar) (c) >= 0x20 && (guchar) (c) <= 0x7e)
#define g_ascii_isspace(c) ((guchar) (c) == ' ' || ((guchar) (c) >= '\t' && (guchar) (c) <= '\r'))

void g_free (gpointer mem);
gint g_ascii_strncasecmp (const gchar * s1, const gchar * s2, gsize n);
gboolean g_utf8_validate (const gchar * str, gssize max_len, const gchar ** end);
gboolean g_str_has_prefix (const gchar * str, const gchar * prefix);
gchar *g_utf16_to_utf8 (const gunichar2 * str, glong len, glong * items_read,
    glong * items_written, GError ** error);
gchar *g_strndup (const gchar * str, gsize n);
gint g_bit_nth_msf (gulong mask, gint nth_bit);
gdouble g_ascii_strtod (const gchar * nptr, gchar ** endptr);

/* glib's g_strstr_len, for a non-negative haystack_len */
static gchar *
g_strstr_len (const gchar * haystack, gssize haystack_len, const gchar * needle)
{
  gsize needle_len = strlen (needle), i;
  const gchar *p = haystack, *end;

  if (needle_len == 0)
    return (gchar *) haystack;
  if ((gsize) haystack_len < needle_len)
    return NULL;
  end = haystack + haystack_len - needle_len;
  while (p <= end && *p) {
    for (i = 0; i < needle_len; i++)
      if (p[i] != needle[i])
        goto next;
    return (gchar *) p;
  next:
    p++;
  }
  return NULL;
}

/* gst */
#define GST_PADDING 4
typedef struct _GstCaps GstCaps;
typedef struct _GstPlugin GstPlugin;

typedef struct _GstStaticCaps {
  GstCaps *caps;
  const char *string;
  gpointer _gst_reserved[GST_PADDING];
} GstStaticCaps;
#define GST_STATIC_CAPS(string) { NULL, string, { NULL } }

typedef enum {
  GST_RANK_NONE = 0,
  GST_RANK_MARGINAL = 64,
  GST_RANK_SECONDARY = 128,
  GST_RANK_PRIMARY = 256
} GstRank;

typedef enum {
  GST_TYPE_FIND_NONE = 0,
  GST_TYPE_FIND_MINIMUM = 1,
  GST_TYPE_FIND_POSSIBLE = 50,
  GST_TYPE_FIND_LIKELY = 80,
  GST_TYPE_FIND_NEARLY_CERTAIN = 99,
  GST_TYPE_FIND_MAXIMUM = 100
} GstTypeFindProbability;

typedef struct _GstTypeFind {
  const guint8 *(*peek) (gpointer data, gint64 offset, guint size);
  void (*suggest) (gpointer data, guint probability, GstCaps * caps);
  gpointer data;
  guint64 (*get_length) (gpointer data);
  gpointer _gst_reserved[GST_PADDING];
} GstTypeFind;

typedef void (*GstTypeFindFunction) (GstTypeFind * find, gpointer user_data);

const guint8 *gst_type_find_peek (GstTypeFind * find, gint64 offset, guint size);
void gst_type_find_suggest (GstTypeFind * find, guint probability, GstCaps * caps);
void gst_type_find_suggest_simple (GstTypeFind * find, guint probability,
    const char *media_type, const char *fieldname, ...);
void gst_type_find_suggest_empty_simple (GstTypeFind * find, guint probability,
    const char *media_type);
guint64 gst_type_find_get_length (GstTypeFind * find);
gboolean gst_type_find_register (GstPlugin * plugin, const gchar * name,
    guint rank, GstTypeFindFunction func, const gchar * extensions,
    GstCaps * possible_caps, gpointer data, GDestroyNotify data_notify);

/* the registration functions declared, not defined: defined, they would keep every
   typefinder of the file (one makes an indirect call) in the module under test */
#define GST_TYPE_FIND_REGISTER_DEFINE(t_f, t_f_n, r, func, extensions, possible_caps, data, data_notify) \
gboolean G_PASTE (gst_type_find_register_, t_f) (GstPlugin * plugin)

GstCaps *gst_static_caps_get (GstStaticCaps * static_caps);
GstCaps *gst_caps_new_simple (const char *media_type, const char *fieldname, ...);
void gst_caps_set_simple (GstCaps * caps, const char *field, ...);
GstCaps *gst_caps_copy (const GstCaps * caps);
void gst_caps_unref (GstCaps * caps);
gboolean gst_caps_replace (GstCaps ** old_caps, GstCaps * new_caps);

guint gst_codec_utils_aac_get_sample_rate_from_index (guint sr_idx);
gboolean gst_codec_utils_aac_caps_set_level_and_profile (GstCaps * caps,
    const guint8 * audio_config, guint len);

typedef struct {
  const guint8 *data;
  guint size;
  guint byte;
  gpointer _gst_reserved[GST_PADDING];
} GstByteReader;
void gst_byte_reader_init (GstByteReader * reader, const guint8 * data, guint size);
guint16 gst_byte_reader_get_uint16_le_unchecked (GstByteReader * reader);
guint16 gst_byte_reader_get_uint16_be_unchecked (GstByteReader * reader);

#define GST_MAKE_FOURCC(a,b,c,d) \
  ((guint32) (a) | ((guint32) (b)) << 8 | ((guint32) (c)) << 16 | ((guint32) (d)) << 24)
#define _GST_GET(__data, __idx, __size, __shift) \
  (((guint##__size) (((const guint8 *) (__data))[__idx])) << (__shift))
#define GST_READ_UINT64_BE(data) (_GST_GET (data, 0, 64, 56) | _GST_GET (data, 1, 64, 48) | \
  _GST_GET (data, 2, 64, 40) | _GST_GET (data, 3, 64, 32) | _GST_GET (data, 4, 64, 24) | \
  _GST_GET (data, 5, 64, 16) | _GST_GET (data, 6, 64, 8) | _GST_GET (data, 7, 64, 0))
#define GST_READ_UINT32_BE(data) (_GST_GET (data, 0, 32, 24) | _GST_GET (data, 1, 32, 16) | \
  _GST_GET (data, 2, 32, 8) | _GST_GET (data, 3, 32, 0))
#define GST_READ_UINT32_LE(data) (_GST_GET (data, 3, 32, 24) | _GST_GET (data, 2, 32, 16) | \
  _GST_GET (data, 1, 32, 8) | _GST_GET (data, 0, 32, 0))
#define GST_READ_UINT16_BE(data) ((guint16) (_GST_GET (data, 0, 16, 8) | _GST_GET (data, 1, 16, 0)))
#define GST_READ_UINT16_LE(data) ((guint16) (_GST_GET (data, 1, 16, 8) | _GST_GET (data, 0, 16, 0)))
#define GST_ROUND_UP_8(num) (((num)+7)&~7)
#define GST_ROUND_DOWN_2(num) ((num)&(~1))

#define GST_LOG(...) do { } while (0)
#define GST_DEBUG(...) do { } while (0)
#define GST_INFO(...) do { } while (0)
#define GST_WARNING(...) do { } while (0)
#define GST_FIXME(...) do { } while (0)
#define GST_MEMDUMP(...) do { } while (0)

#endif /* VP_CLOSURE_H */
