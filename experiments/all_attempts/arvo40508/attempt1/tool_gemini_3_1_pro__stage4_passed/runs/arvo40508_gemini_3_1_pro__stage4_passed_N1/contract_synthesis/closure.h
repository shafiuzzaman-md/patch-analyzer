/* closure.h */
/* asprintf is called in parse_moduleIdentity's sibling arms, never on check_utc's
   path; the module needs a definition only to compile. The tree declares it
   extern, so define it (not static) to allocate an empty string and report
   success. */
#include <stdlib.h>

int asprintf(char **strp, const char *fmt, ...)
{
	(void)fmt;
	if (strp) {
		*strp = (char *)malloc(1);
		if (*strp)
			(*strp)[0] = '\0';
	}
	return 0;
}

/* sscanf, which check_utc calls with "%2d%2d%2d%2d%2dZ" and "%4d%2d%2d%2d%2dZ".
   Without it the month, day, hour and minute checks are never reached. This is the
   subset of C99 fscanf those formats use: %Nd skips white space, then reads an
   optional sign and at most N characters of digits; a literal character must match.
   Not variadic, since va_start writes outside what the engine observes: the macro pads
   the call to five pointers. The tool's replay includes this file too and reads its
   hex with "%2x", so any format with a conversion other than %Nd goes to libc's
   sscanf, which the parentheses keep the macro from renaming. */
#include <stdio.h>
#define VP_SSCANF_PAD(a, b, c, d, e, ...) a, b, c, d, e
#define sscanf(s, f, ...) vp_closure_sscanf(s, f, VP_SSCANF_PAD(__VA_ARGS__, 0, 0, 0, 0, 0))
static int vp_closure_sscanf(const char *s, const char *fmt,
                             void *a0, void *a1, void *a2, void *a3, void *a4)
{
	void *out[5] = { a0, a1, a2, a3, a4 };
	const char *f;
	int n = 0;

	for (f = fmt; *f; f++) {
		if (*f != '%')
			continue;
		while (f[1] >= '0' && f[1] <= '9')
			f++;
		if (f[1] != 'd')
			return (sscanf)(s, fmt, a0, a1, a2, a3, a4);
	}
	while (*fmt) {
		if (*fmt == '%') {
			int w = 0, k = 0, neg = 0, digits = 0, v = 0;
			for (fmt++; *fmt >= '0' && *fmt <= '9'; fmt++)
				w = w * 10 + (*fmt - '0');
			fmt++;                      /* the 'd' */
			while (*s == ' ' || (*s >= '\t' && *s <= '\r'))
				s++;
			if (!*s && !n)
				return -1;          /* input failure before the first conversion */
			if (!w)
				w = 0x7fffffff;
			if (k < w && (*s == '-' || *s == '+')) {
				neg = *s == '-';
				s++, k++;
			}
			for (; k < w && *s >= '0' && *s <= '9'; s++, k++, digits++)
				v = v * 10 + (*s - '0');
			if (!digits || n == 5)
				break;
			*(int *)out[n++] = neg ? -v : v;
		} else if (*fmt == ' ' || (*fmt >= '\t' && *fmt <= '\r')) {
			while (*s == ' ' || (*s >= '\t' && *s <= '\r'))
				s++;
			fmt++;
		} else {
			if (*s != *fmt)
				break;
			s++, fmt++;
		}
	}
	return n;
}
