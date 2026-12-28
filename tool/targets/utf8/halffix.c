#include <stdint.h>
#include <stddef.h>

/* Decode one code point. Off by one: allows a sequence that ends one byte past the end. */
int utf8_decode(const unsigned char *p, size_t n)
{
	if (n == 0)
		return -1;
	unsigned c = p[0];
	int extra = c < 0x80 ? 0 : c < 0xC0 ? -1 : c < 0xE0 ? 1 : c < 0xF0 ? 2 : 3;
	if (extra < 0)
		return -1;
	if ((size_t)extra > n)
		return -1;

	int v = (int)(c & (0x7Fu >> extra));
	for (int i = 1; i <= extra; i++)
		v = (v << 6) | (p[i] & 0x3F);
	return v;
}
