#include <stddef.h>
struct br { const unsigned char *buf; unsigned cap; const unsigned char *alt; };
int f(struct br *b, unsigned n);
