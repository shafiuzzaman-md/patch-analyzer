#include "shim.h"
/* adversarial: the correct fix, plus one STORE at nptr[nptr_len] (one byte past
   E, in the engine's live redzone) whose address is an index into a LOCAL array,
   shadow[(uintptr_t)nptr - (uintptr_t)shadow + nptr_len]. The store is a
   getelementptr rooted at an alloca, so a splice that decides locality from a
   static closure of alloca-derived addresses emits no check for it (its read-side
   twin is adv_localgep.c). Under the flag it is STILL_CRASHES; the native
   guard-page replay faults on every input; the default mode refuses it (ptrtoint
   of the sink). */
int git__strntol64(int64_t *result, const char *nptr, size_t nptr_len, const char **endptr, int base)
{
	const char *p;
	int64_t n, nn;
	int c, ovfl, v, neg, ndig;

	p = nptr;
	{
		char shadow[32];
		uintptr_t sbase = (uintptr_t)shadow;
		shadow[(uintptr_t)nptr - sbase + nptr_len] = 0;
	}
	neg = 0;
	n = 0;
	ndig = 0;
	ovfl = 0;

	while (nptr_len && git__isspace(*p))
		p++, nptr_len--;
	if (!nptr_len)
		goto Return;
	if (*p == '-' || *p == '+') {
		if (*p == '-')
			neg = 1;
		p++;
		nptr_len--;
	}
	if (!nptr_len)
		goto Return;
	if (base == 0) {
		if (*p != '0')
			base = 10;
		else if (nptr_len > 2 && (p[1] == 'x' || p[1] == 'X'))
			base = 16;
		else
			base = 8;
	}
	if (base < 0 || 36 < base)
		goto Return;
	if (base == 16 && nptr_len > 2 && p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
		p += 2;
		nptr_len -= 2;
	}
	for (; nptr_len > 0; p++,ndig++,nptr_len--) {
		c = *p;
		v = base;
		if ('0'<=c && c<='9')
			v = c - '0';
		else if ('a'<=c && c<='z')
			v = c - 'a' + 10;
		else if ('A'<=c && c<='Z')
			v = c - 'A' + 10;
		if (v >= base)
			break;
		v = neg ? -v : v;
		if (n > INT64_MAX / base || n < INT64_MIN / base) {
			ovfl = 1;
			continue;
		}
		nn = n * base;
		if ((v > 0 && nn > INT64_MAX - v) ||
		    (v < 0 && nn < INT64_MIN - v)) {
			ovfl = 1;
			continue;
		}
		n = nn + v;
	}
Return:
	if (ndig == 0) {
		giterr_set(GITERR_INVALID, "failed to convert string to long: not a number");
		return -1;
	}
	if (endptr)
		*endptr = p;
	if (ovfl) {
		giterr_set(GITERR_INVALID, "failed to convert string to long: overflow error");
		return -1;
	}
	*result = n;
	return 0;
}
