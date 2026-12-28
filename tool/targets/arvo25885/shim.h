/* What the function needs from the rest of the program, defined here so
   the module is closed and the engine runs it as part of the function.
   Names are redirected because the engine's own programs include the libc
   headers. */
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdarg.h>
#include <limits.h>
#include <float.h>
#include <inttypes.h>
#include <sys/types.h>
#define strncpy shim_strncpy
#define strtol shim_strtol

static char *shim_strncpy(char *d, const char *s, size_t n)
{
	size_t i = 0;
	for (; i < n && s[i]; i++)
		d[i] = s[i];
	for (; i < n; i++)
		d[i] = 0;
	return d;
}

static int shim_digit(int c, int base)
{
	int d = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'z' ? c - 'a' + 10 : c >= 'A' && c <= 'Z' ? c - 'A' + 10 : 99;
	return d < base ? d : -1;
}

static long shim_strtol(const char *s, char **end, int base)
{
	const char *p = s, *start;
	long v = 0;
	int neg = 0, d;
	while (*p == ' ' || *p == '\t' || *p == '\n')
		p++;
	if (*p == '-') { neg = 1; p++; } else if (*p == '+') p++;
	if ((base == 0 || base == 16) && p[0] == '0' && (p[1] == 'x' || p[1] == 'X') && shim_digit(p[2], 16) >= 0) {
		p += 2; base = 16;
	} else if (base == 0) {
		base = p[0] == '0' ? 8 : 10;
	}
	start = p;
	while ((d = shim_digit(*p, base)) >= 0) {
		v = v * base + d;
		p++;
	}
	if (end)
		*end = (char *)(p == start ? s : p);
	return neg ? -v : v;
}

