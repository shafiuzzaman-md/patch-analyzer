/* closure.h */
#ifndef VP_CLOSURE_H
#define VP_CLOSURE_H

/* gpac's configure output (config.h at the tree root). The build reads it through
   GPAC_HAVE_CONFIG_H, which the module's flags lack, so the static configuration.h
   is taken instead and stops on an unknown platform; this is that config.h. */
#ifndef _GF_CONFIG_H_
#define _GF_CONFIG_H_
#define GF_CONFIG_H
#define GPAC_CONFIGURATION "--static-build"
#define GF_STATIC static
#define GPAC_STATIC_BUILD
#define GPAC_HAS_MTIM_NSEC
#define GPAC_CONFIG_LINUX
#define GPAC_HAS_QJS
#define GPAC_HAS_SSL
#define GPAC_HAS_POLL
#define GPAC_64_BITS
#define GPAC_HAS_STRLCPY
#define GPAC_HAS_SOCK_UN
#define GPAC_HAS_IFADDRS
#define GPAC_DISABLE_3D
#define GPAC_HAS_IPV6
#define GPAC_HAS_LINUX_DVB
#endif

/* the types the signature names (GF_EXPORT, u32, GF_DashClient), for units that
   include this without the module's own headers */
#include <gpac/dash.h>
#include <gpac/mpd.h>

/* strrchr and snprintf are libc the shim does not supply; defined here so the engine
   runs them. snprintf takes the one value the module passes, not a va_list (va_start
   is an intrinsic the engine counts as leaving the module), and covers the
   conversions the module uses (%u, %d, %%). The renames stay out of the engine's
   own units, which print with the real one. */
#ifndef VP_ENGINE_TU
#undef strrchr
#define strrchr closure_strrchr
#undef snprintf
#define CLOSURE_FIRST(a, ...) ((long)(a))
#define snprintf(s, n, ...) closure_snprintf((s), (n), __VA_ARGS__, 0)
#define closure_snprintf(s, n, f, ...) closure_snprintf1((s), (n), (f), CLOSURE_FIRST(__VA_ARGS__, 0))

static char *closure_strrchr(const char *s, int c)
{
	const char *r = NULL;
	for (;; s++) {
		if (*s == (char)c) r = s;
		if (!*s) break;
	}
	return (char *)r;
}

static int closure_snprintf1(char *s, size_t n, const char *fmt, long arg)
{
	size_t o = 0;
	char tmp[24];
	int k;
	for (; *fmt; fmt++) {
		if (*fmt != '%') {
			if (o + 1 < n) s[o] = *fmt;
			o++;
			continue;
		}
		fmt++;
		while (*fmt >= '0' && *fmt <= '9') fmt++;
		if (*fmt == 'u' || *fmt == 'd') {
			unsigned long v;
			if (*fmt == 'd' && (int)arg < 0) {
				if (o + 1 < n) s[o] = '-';
				o++;
				v = 0ul - (unsigned long)(long)(int)arg;
			} else if (*fmt == 'd') {
				v = (unsigned long)(int)arg;
			} else {
				v = (unsigned long)(unsigned)arg;
			}
			k = 0;
			do { tmp[k++] = (char)('0' + v % 10); v /= 10; } while (v);
			while (k) {
				if (o + 1 < n) s[o] = tmp[--k];
				else --k;
				o++;
			}
		} else if (*fmt == '%') {
			if (o + 1 < n) s[o] = '%';
			o++;
		} else if (!*fmt) {
			break;
		}
	}
	if (n) s[o < n ? o : n - 1] = 0;
	return (int)o;
}
#endif /* VP_ENGINE_TU */

#endif /* VP_CLOSURE_H */
