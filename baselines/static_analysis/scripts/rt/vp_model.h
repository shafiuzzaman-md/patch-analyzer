/* vp_model.h: the engine runtime's API (vp_harness.h) as the static analyzers see it.
   The sink object is a heap block of VP_S bytes, the contract's size, and the input (its
   first VP_N bytes, or VP_N bytes of its own under VP_IN_OWN) holds unknown bytes.
   main() runs the harness's setup and then its one call. */
#include <stdlib.h>
#include <stdint.h>
#ifdef __IKOS__
#include <ikos/analyzer/intrinsic.h>
#define VP__HAVOC(p, n) __ikos_forget_mem((p), (n))
#else
#include <vp_havoc.h>
#define VP__HAVOC(p, n) vp__havoc((p), (n))
#endif
#define VP__TRACKED 64
static void *vp__obj;
static const char *vp__tp[VP__TRACKED];
static size_t vp__tn[VP__TRACKED];
static int vp__tk;
void *vp_sink_object(void)
{
	void *p = malloc(VP_S);
	if (!p)
		exit(0);
	VP__HAVOC(p, VP_S);
	vp__obj = p;
	return p;
}
void *vp_input(void)
{
	void *p;
	if (!VP_IN_OWN)
		return vp__obj;
	p = malloc(VP_N);
	if (!p)
		exit(0);
	VP__HAVOC(p, VP_N);
	return p;
}
size_t vp_input_size(void) { return VP_N; }
void vp_sink_request(size_t n) { (void)n; }
void vp_sink_own_extent(size_t n) { (void)n; }
void vp_sink_extent(size_t n) { (void)n; }
void vp_own_view_differs(void) {}
void vp_dynamic_bound(void) {}
void vp_track(const void *p, size_t n)
{
	if (vp__tk < VP__TRACKED) {
		vp__tp[vp__tk] = p;
		vp__tn[vp__tk++] = n;
	}
}
void vp_untrack_all(void) { vp__tk = 0; }
/* the end of the sink object or of a tracked region p lies in, else 0 */
unsigned long vp_object_end(const void *p)
{
	const char *q = p, *b = vp__obj;
	int i;
	if (b && q >= b && q <= b + VP_S)
		return (unsigned long)(uintptr_t)(b + VP_S);
	for (i = 0; i < vp__tk; i++)
		if (q >= vp__tp[i] && q <= vp__tp[i] + vp__tn[i])
			return (unsigned long)(uintptr_t)(vp__tp[i] + vp__tn[i]);
	return 0;
}
void vp_bound_set(const void *b, const void *e) { (void)b; (void)e; }
size_t vp_bounded_at(const char *name, size_t real, size_t per_t, size_t value)
{
	(void)name; (void)real; (void)per_t;
	return value;
}
void vp_make_symbolic(void *p, size_t n, const char *name) { (void)name; VP__HAVOC(p, n); }
void klee_assume(uintptr_t c) { if (!c) exit(0); }
void vp_hv_begin(int key) { (void)key; }
uint64_t vp_hv_word(int slot)
{
	uint64_t v;
	(void)slot;
	VP__HAVOC(&v, sizeof v);
	return v;
}
void vp_hv_out(int slot, void *p, uint64_t size, const uint64_t *ptrs, int nptrs)
{
	(void)slot; (void)ptrs; (void)nptrs;
	VP__HAVOC(p, size);
}
int vp_g2_symbolic(void) { return 1; }
void vp_g2_assume(uintptr_t c) { if (!c) exit(0); }
void vp_g2_native(unsigned long long v) { (void)v; }
int main(void)
{
	vp_harness_setup();
	vp_harness_call();
	return 0;
}
