/* A patch that swaps two arguments changes what the call does. The blocks differ
   only in which local is loaded, which per-block renaming alone cannot see. */
void h(char *a, char *b, int n);
void f(char *dst, char *src, int n) { if (n > 0) h(dst, src, n); }
