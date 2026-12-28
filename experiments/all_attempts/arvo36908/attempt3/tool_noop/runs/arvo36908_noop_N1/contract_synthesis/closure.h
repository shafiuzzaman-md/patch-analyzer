/* closure.h */
/* closure.h: the config file system, the allocator's first block and logging, for read_config */
#include <dirent.h>
#include <strings.h>

/* logging dropped, every test and return kept */
#define NETSNMP_NO_DEBUGGING 1
#define _NETSNMP_ATTRIBUTE_FORMAT_H_
#define NETSNMP_ATTRIBUTE_FORMAT(type, formatArg, firstArg)
#define netsnmp_config_error(s, ...) rcfg_error(s)
#define netsnmp_config_warn(s, ...) rcfg_warn(s)
#undef va_start
#define va_start(ap, p) ((void)0)
#undef va_end
#define va_end(ap) ((void)0)

/* from the harness */
void *rcfg_obj_get(void);
const unsigned char *rcfg_tail_get(void);
unsigned rcfg_tail_len(void);
extern unsigned char rcfg_poc_buf[1];

static int rcfg_errno;
#undef errno
#define errno rcfg_errno

/* the files: the top one is fixed lines, then the input bytes */
static const char rcfg_top[] =
	"includefile /cfg/sub.conf\n"
	"includefile nx1\n"
	"includefile nx2\n"
	"includefile nx3\n"
	"includefile\n"
	"includedir\n"
	"includedir /x\n"
	"includedir /d\n"
	"includesearch\n"
	"includesearch x.conf\n"
	"include\n"
	"includex v\n"
	"[a\n"
	"[a]\n"
	"tok\n"
	"tok v\n"
	"includefile /cfg/nomem.conf\n";
static const char rcfg_sub[] = "includefile nx1\n";
static const char rcfg_nomem_txt[] = "x\n";

struct rcfg_file { const char *a; unsigned alen; const unsigned char *b; unsigned blen; unsigned pos; int open; };
static struct rcfg_file rcfg_files[24];
static int rcfg_nomem;

static FILE *rcfg_fopen(const char *name, const char *mode)
{
	const char *a;
	unsigned alen;
	const unsigned char *b = 0;
	unsigned blen = 0;
	if (!strcmp(name, "top.conf")) {
		a = rcfg_top; alen = sizeof rcfg_top - 1;
		b = rcfg_tail_get(); blen = rcfg_tail_len();
	} else if (!strcmp(name, "/cfg/sub.conf")) {
		a = rcfg_sub; alen = sizeof rcfg_sub - 1;
	} else if (!strcmp(name, "/cfg/nomem.conf")) {
		a = rcfg_nomem_txt; alen = sizeof rcfg_nomem_txt - 1;
		rcfg_nomem = 1;
	} else if (!strcmp(name, "/tmp/libfuzzer-29120.config")) {
		a = (const char *)rcfg_poc_buf; alen = 1;
	} else if (!strcmp(name, "nx1") || !strcmp(name, "/cfg/nx1")) {
		rcfg_errno = ENOENT; return 0;
	} else if (!strcmp(name, "nx2")) {
		rcfg_errno = EACCES; return 0;
	} else if (!strcmp(name, "nx3")) {
		rcfg_errno = EIO; return 0;
	} else {
		return (fopen)(name, mode);
	}
	for (int i = 0; i < 24; i++)
		if (!rcfg_files[i].open) {
			struct rcfg_file *f = &rcfg_files[i];
			f->a = a; f->alen = alen; f->b = b; f->blen = blen; f->pos = 0; f->open = 1;
			return (FILE *)f;
		}
	rcfg_errno = EMFILE;
	return 0;
}

static struct rcfg_file *rcfg_own(FILE *f)
{
	struct rcfg_file *r = (struct rcfg_file *)f;
	return (r >= rcfg_files && r < rcfg_files + 24) ? r : 0;
}

static char *rcfg_fgets(char *s, int n, FILE *fp)
{
	struct rcfg_file *f = rcfg_own(fp);
	if (!f)
		return (fgets)(s, n, fp);
	unsigned total = f->alen + f->blen, pos = f->pos;
	int k = 0;
	if (pos >= total)
		return 0;
	while (k < n - 1 && pos < total) {
		char c = pos < f->alen ? f->a[pos] : (char)f->b[pos - f->alen];
		pos++;
		s[k++] = c;
		if (c == '\n')
			break;
	}
	s[k] = 0;
	f->pos = pos;
	return s;
}

static int rcfg_fclose(FILE *fp)
{
	struct rcfg_file *f = rcfg_own(fp);
	if (!f)
		return (fclose)(fp);
	f->open = 0;
	return 0;
}

#define fopen(p, m) rcfg_fopen(p, m)
#define fgets(s, n, f) rcfg_fgets(s, n, f)
#define fclose(f) rcfg_fclose(f)

/* the line buffer's first block is the engine's object; an included file's is its own */
static int rcfg_given;
static void *rcfg_realloc(void *p, size_t n)
{
	if (rcfg_nomem) {
		rcfg_nomem = 0;
		return 0;
	}
	if (!p && !rcfg_given) {
		rcfg_given = 1;
		return rcfg_obj_get();
	}
	return (realloc)(p, n);
}
#define realloc(p, n) rcfg_realloc(p, n)
/* the engine owns its object: freeing it is left to the engine */
static void rcfg_free(void *p)
{
	if (p && p == rcfg_obj_get())
		return;
	(free)(p);
}
#define free(p) rcfg_free(p)

/* one directory, /d */
static struct dirent rcfg_ents[2] = { { .d_name = ".x" }, { .d_name = "ab" } };
static int rcfg_dirpos;
static char rcfg_dirtag;
static DIR *rcfg_opendir(const char *name)
{
	if (strcmp(name, "/d")) {
		rcfg_errno = ENOENT;
		return 0;
	}
	rcfg_dirpos = 0;
	return (DIR *)&rcfg_dirtag;
}
static struct dirent *rcfg_readdir(DIR *d)
{
	(void)d;
	return rcfg_dirpos < 2 ? &rcfg_ents[rcfg_dirpos++] : 0;
}
static int rcfg_closedir(DIR *d) { (void)d; return 0; }
#define opendir rcfg_opendir
#define readdir rcfg_readdir
#define closedir rcfg_closedir

static int rcfg_strncasecmp(const char *a, const char *b, size_t n)
{
	for (size_t i = 0; i < n; i++) {
		int x = (unsigned char)a[i], y = (unsigned char)b[i];
		x += (x >= 'A' && x <= 'Z') ? 32 : 0;
		y += (y >= 'A' && y <= 'Z') ? 32 : 0;
		if (x != y)
			return x - y;
		if (!x)
			return 0;
	}
	return 0;
}
static int rcfg_strcasecmp(const char *a, const char *b) { return rcfg_strncasecmp(a, b, (size_t)-1); }
#define strncasecmp rcfg_strncasecmp
#define strcasecmp rcfg_strcasecmp

static char *rcfg_strrchr(const char *s, int c)
{
	const char *r = 0;
	for (;; s++) {
		if (*s == (char)c)
			r = s;
		if (!*s)
			return (char *)r;
	}
}
#define strrchr rcfg_strrchr

static size_t rcfg_strlcpy(char *d, const char *s, size_t n)
{
	size_t l = strlen(s);
	if (n) {
		size_t k = l < n - 1 ? l : n - 1;
		memcpy(d, s, k);
		d[k] = 0;
	}
	return l;
}
static size_t rcfg_strlcat(char *d, const char *s, size_t n)
{
	size_t dl = strnlen(d, n);
	if (dl == n)
		return n + strlen(s);
	return dl + rcfg_strlcpy(d + dl, s, n - dl);
}
#define strlcpy rcfg_strlcpy
#define strlcat rcfg_strlcat

/* the logging functions, without their arguments */
void rcfg_error(const char *);
void rcfg_warn(const char *);
