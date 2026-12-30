/* closure.h */
/* What packet-zbee-security.c needs from the program and the tree does not give it. */

/* glib.h stands in empty; GSList is glib's two-field cons cell. */
struct _GSList { void *data; struct _GSList *next; };

/* The glib and epan calls the key ring path makes; the harness supplies them. */
struct _GHashTable;
void *g_hash_table_lookup(struct _GHashTable *table, const void *key);
void  g_hash_table_insert(struct _GHashTable *table, void *key, void *value);
void *g_malloc0(unsigned long n);
void *g_memdup(const void *p, unsigned int n);
struct _GSList *g_slist_prepend(struct _GSList *list, void *data);

static int g_ascii_isprint(int c)
{
	return c >= 0x20 && c < 0x7f;
}

static int g_ascii_isxdigit(int c)
{
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

static int g_ascii_xdigit_value(int c)
{
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'a' && c <= 'f') return c - 'a' + 10;
	if (c >= 'A' && c <= 'F') return c - 'A' + 10;
	return -1;
}
