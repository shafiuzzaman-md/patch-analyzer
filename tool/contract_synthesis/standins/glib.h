/* glib.h, stood in: the types and the few macros of GLib that a program's own
   headers name. No function is declared here; a routine the module calls is the
   closure's to declare and the engine's to stand in at link. */
#ifndef VP_STANDIN_GLIB_H
#define VP_STANDIN_GLIB_H
#include <stddef.h>
#include <stdint.h>
#include <stdarg.h>
typedef char gchar; typedef unsigned char guchar; typedef short gshort; typedef unsigned short gushort;
typedef int gint; typedef unsigned int guint; typedef long glong; typedef unsigned long gulong;
typedef int gboolean; typedef float gfloat; typedef double gdouble; typedef size_t gsize; typedef long gssize;
typedef int8_t gint8; typedef uint8_t guint8; typedef int16_t gint16; typedef uint16_t guint16;
typedef int32_t gint32; typedef uint32_t guint32; typedef int64_t gint64; typedef uint64_t guint64;
typedef void *gpointer; typedef const void *gconstpointer; typedef uint32_t gunichar; typedef uint16_t gunichar2;
typedef intptr_t gintptr; typedef uintptr_t guintptr; typedef long goffset; typedef int GQuark;
typedef struct _GHashTable GHashTable; typedef struct _GSList GSList; typedef struct _GList GList;
typedef struct _GString GString; typedef struct _GIOChannel GIOChannel; typedef struct _GError GError;
typedef struct _GTimeVal GTimeVal; typedef struct _GPtrArray GPtrArray; typedef struct _GArray GArray;
typedef struct _GByteArray GByteArray; typedef struct _GRegex GRegex; typedef struct _GMainLoop GMainLoop;
typedef struct _GQueue GQueue; typedef struct _GTree GTree; typedef struct _GNode GNode; typedef struct _GMutex GMutex;
typedef void (*GDestroyNotify)(gpointer); typedef gboolean (*GEqualFunc)(gconstpointer, gconstpointer);
typedef guint (*GHashFunc)(gconstpointer); typedef gint (*GCompareFunc)(gconstpointer, gconstpointer);
typedef void (*GFunc)(gpointer, gpointer); typedef void (*GHFunc)(gpointer, gpointer, gpointer);
#ifndef TRUE
#define TRUE 1
#endif
#ifndef FALSE
#define FALSE 0
#endif
#define G_N_ELEMENTS(a) (sizeof (a) / sizeof ((a)[0]))
#define G_MAXINT INT32_MAX
#define G_MAXUINT UINT32_MAX
#define G_MAXUINT8 UINT8_MAX
#define G_MAXUINT16 UINT16_MAX
#define G_MAXUINT32 UINT32_MAX
#define G_MAXINT64 INT64_MAX
#define G_MAXUINT64 UINT64_MAX
#define G_MAXSIZE SIZE_MAX
#define G_LIKELY(x) (x)
#define G_UNLIKELY(x) (x)
#define G_STMT_START do
#define G_STMT_END while (0)
#define G_GNUC_UNUSED
#define G_GNUC_PRINTF(a, b)
#define G_GNUC_NORETURN
#define G_GNUC_CONST
#define G_GNUC_PURE
#define G_GNUC_WARN_UNUSED_RESULT
#define G_GNUC_DEPRECATED
#define G_GNUC_DEPRECATED_FOR(f)
#define G_GNUC_INTERNAL
#define G_GNUC_MALLOC
#define G_GNUC_NULL_TERMINATED
#define G_GNUC_FORMAT(a)
#define G_GNUC_SCANF(a, b)
#define G_GNUC_NO_INLINE
#define G_GNUC_FALLTHROUGH
#define G_GNUC_BEGIN_IGNORE_DEPRECATIONS
#define G_GNUC_END_IGNORE_DEPRECATIONS
#define G_INLINE_FUNC static inline
#define G_BEGIN_DECLS
#define G_END_DECLS
#define GINT_TO_POINTER(i) ((gpointer)(intptr_t)(i))
#define GPOINTER_TO_INT(p) ((gint)(intptr_t)(p))
#define GUINT_TO_POINTER(u) ((gpointer)(uintptr_t)(u))
#define GPOINTER_TO_UINT(p) ((guint)(uintptr_t)(p))
#define GSIZE_TO_POINTER(s) ((gpointer)(uintptr_t)(s))
#define GPOINTER_TO_SIZE(p) ((gsize)(uintptr_t)(p))
#define g_return_if_fail(e) do { if (!(e)) return; } while (0)
#define g_return_val_if_fail(e, v) do { if (!(e)) return (v); } while (0)
#define g_return_if_reached() return
#define g_return_val_if_reached(v) return (v)
#define g_assert(e) do { if (!(e)) abort(); } while (0)
#define g_assert_not_reached() abort()
#define G_STRFUNC ""
#define G_STRLOC ""
#define G_MININT INT32_MIN
#define G_MINSHORT SHRT_MIN
#define G_MAXSHORT SHRT_MAX
#define G_MAXUSHORT USHRT_MAX
#endif
