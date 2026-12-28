/* harness_probe.c -- run the harness's setup natively and print the declared bound span,
 * the symbolic bytes and the number of declarations. Under VP_SINK_OBJECT=1 a second line
 * gives the object size, the base and E offsets, the declaration error, and the objects the
 * harness made symbolic itself. */
#include <stdio.h>
#include <stddef.h>
#include <stdint.h>
#include <unistd.h>

void   vp_harness_setup(void);
size_t vp_bound_span(void);

#ifndef VP_S
#define VP_S VP_N                  /* the sink object is the input unless the engine says otherwise */
#endif
#ifndef VP_IN_OWN
#define VP_IN_OWN 0                /* the input is the object's first VP_N bytes unless declared own */
#endif
#ifdef VP_SINK_OBJECT
void vp_sink_configure(size_t, size_t);
void vp_input_configure(size_t);
void vp_input_within(size_t);
int  vp_sink_decl_error(void);
void vp_sink_info(const void **, size_t *, const void **, const void **);
#endif

/* engine intrinsics, inert here; declarations are counted and their bytes totalled */
static int    h_other_symbolic;
static size_t h_declared_bytes;
static int    h_declarations;
void klee_make_symbolic(void *p, size_t n, const char *name)
{
    (void)p; (void)name;
    h_declared_bytes += n;
    h_declarations++;
#ifdef VP_SINK_OBJECT
    h_other_symbolic++;
#endif
}
void klee_assume(uintptr_t condition) { (void)condition; }
void vp_make_symbolic(void *p, size_t n, const char *name) { klee_make_symbolic(p, n, name); }

int main(void)
{
    /* The probe answers on a stream of its own, so nothing the harness prints is read as its answer. */
    FILE *vp_out = fdopen(dup(1), "w");
    if (!vp_out || !freopen("/dev/null", "w", stdout)) return 99;
#ifdef VP_SINK_OBJECT
    vp_sink_configure(VP_S, VP_RZ);
#if VP_IN_OWN
    vp_input_configure(VP_N);          /* the input is its own object */
#elif VP_S != VP_N
    vp_input_within(VP_N);             /* the input is the object's first VP_N bytes */
#endif
#endif
    vp_harness_setup();
    /* the declared bound, the symbolic bytes, and how many declarations */
    fprintf(vp_out, "%zu %zu %d\n", vp_bound_span(), h_declared_bytes, h_declarations);
#ifdef VP_SINK_OBJECT
    {
        const void *obj, *base, *end; size_t size;
        vp_sink_info(&obj, &size, &base, &end);
        fprintf(vp_out, "%zu %ld %ld %d %d\n", size,
                obj ? (long)((const char *)base - (const char *)obj) : -1L,
                obj ? (long)((const char *)end - (const char *)obj) : -1L,
                vp_sink_decl_error(), h_other_symbolic);
    }
#endif
    return 0;
}
