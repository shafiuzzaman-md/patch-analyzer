/* closure.h */
/* malloc at an exact size: a symbolic request forks once per value it can take */
static void *h_malloc_exact(size_t n)
{
	size_t k = 0;

	while (k < n)
		k++;
	return (malloc)(k);
}
#define malloc(n) h_malloc_exact(n)
