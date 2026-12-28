/* qpe_main2.c -- the implementation's input model over a harness: one unsigned scalar argument,
 * the return value compared. d's low bytes are the declared input (the object's first
 * VP_N bytes, or the input's own memory), and any further byte the harness declares
 * symbolic comes from d's next bytes. The object is ordinary memory, zeroed, with a
 * redzone either side: the implementation has no memory-safety oracle, so nothing guards it. */
#include <stddef.h>
#include <stdint.h>

void vp_harness_setup(void);
int  vp_harness_call(void);

#define Q_SLACK 4096
static unsigned char q_obj[VP_S + 2 * VP_RZ + Q_SLACK];
static unsigned char q_in[VP_N + 2 * VP_RZ];
static unsigned q_d, q_cur;

void *vp_sink_object(void) { return q_obj + VP_RZ; }
void *vp_input(void) { return VP_IN_OWN ? q_in + VP_RZ : q_obj + VP_RZ; }
size_t vp_input_size(void) { return VP_N; }
void *vp_sink_local(void) { return q_obj + VP_RZ; }
/* A function that calls itself: its first live activation holds the object, each deeper one a zeroed block of its own,
 * as in PatchAnalyzer's runtime. */
#define Q_ACTS 64
static unsigned char q_act[Q_ACTS][VP_S + 2 * VP_RZ];
static int q_nact;
void *vp_sink_local_push(void) {
    int i = q_nact++;
    if (i == 0) return vp_sink_local();
    i = (i - 1) % Q_ACTS;
    for (size_t k = 0; k < sizeof q_act[i]; k++) q_act[i][k] = 0;
    return q_act[i] + VP_RZ;
}
void vp_sink_local_pop(const void *q) { (void)q; if (q_nact > 0) q_nact--; }
void ext_local_size(unsigned long n) { (void)n; }
void vp_sink_request(size_t n) { (void)n; }
void vp_sink_own_extent(size_t n) { (void)n; }
void vp_sink_extent(size_t n) { (void)n; }
void vp_own_view_differs(void) { }
void vp_dynamic_bound(void) { }
int vp_sink_resize(void *p, size_t n) { (void)n; return p == (void *)(q_obj + VP_RZ); }
int vp__sink_resize(void *p, size_t n) { (void)n; return p == (void *)(q_obj + VP_RZ); }
size_t vp_bounded_at(const char *name, size_t real, size_t per_t, size_t value) { (void)name; (void)real; (void)per_t; return value; }
void vp_track(const void *p, size_t n) { (void)p; (void)n; }
void vp_untrack_all(void) { }
void vp_bound_set(const void *b, const void *e) { (void)b; (void)e; }
void vp_make_symbolic(void *p, size_t n, const char *name) {
    unsigned char *q = p; (void)name;
    if ((q >= q_obj && q < q_obj + sizeof q_obj) || (q >= q_in && q < q_in + sizeof q_in)) return;
    for (size_t i = 0; i < n; i++) { q[i] = q_cur < 4 ? (unsigned char)(q_d >> (8 * q_cur)) : 0; q_cur++; }
}
void klee_make_symbolic(void *p, size_t n, const char *name) { vp_make_symbolic(p, n, name); }
void klee_assume(uintptr_t c) { (void)c; }
int klee_range(int b, int e, const char *n) { (void)e; (void)n; return b; }
int klee_int(const char *n) { (void)n; return 0; }
void klee_silent_exit(int s) { (void)s; }
void klee_abort(void) { }
void klee_report_error(const char *f, int l, const char *m, const char *s) { (void)f; (void)l; (void)m; (void)s; }
size_t klee_get_obj_size(void *p) { (void)p; return 0; }
void klee_print_expr(const char *m, ...) { (void)m; }
unsigned klee_is_symbolic(uintptr_t n) { (void)n; return 1; }
void klee_warning(const char *m) { (void)m; }
void klee_warning_once(const char *m) { (void)m; }
void klee_prefer_cex(void *o, uintptr_t c) { (void)o; (void)c; }
void klee_posix_prefer_cex(void *o, uintptr_t c) { (void)o; (void)c; }
void klee_mark_global(void *o) { (void)o; }
void klee_check_memory_access(const void *a, size_t n) { (void)a; (void)n; }
void klee_set_forking(unsigned e) { (void)e; }
void klee_stack_trace(void) { }
void klee_open_merge(void) { }
void klee_close_merge(void) { }
void klee_define_fixed_object(void *a, size_t n) { (void)a; (void)n; }

#include "qpe_pf.h"

__attribute__((noinline)) int qpe_entry(unsigned d)
{
    unsigned char *t = VP_IN_OWN ? q_in + VP_RZ : q_obj + VP_RZ;
    q_d = d; q_cur = VP_N;
    for (int i = 0; i < VP_N; i++) t[i] = (unsigned char)(d >> (8 * i));
    vp_harness_setup();
    return vp_harness_call();
}

int main(int argc, char **argv) { (void)argv; return qpe_entry((unsigned)argc); }
