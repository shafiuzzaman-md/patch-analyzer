/* The object-gated bound (vp_probes.c under VP_SINK_OBJECT), natively. */
#include <stdio.h>
#include <stddef.h>
#include <stdint.h>

void  vp_sink_configure(size_t n, size_t rz);
void *vp_sink_object(void);
void  vp_sink_request(size_t n);
void  vp_probe_running(int variant);
void  vp_probe_clear_viol(void);
int   vp_probe_viol(int variant);
void  vp_bound_check_w(int variant, const void *addr, uint64_t size);
void *vp_sink_local(void);
void *vp_sink_global(void);
int   vp__sink_dead(uintptr_t a);
int   vp__sink_resize(void *p, size_t n);

static int fails;
static void check(const char *what, int ok) {
    printf("  %s %s\n", ok ? "ok:  " : "FAIL:", what);
    fails += !ok;
}

/* One access by each version: the candidate is 1, the vulnerable version 0. */
static void run(unsigned char *o, size_t off, long req_v, long req_c) {
    vp_probe_clear_viol();
    vp_probe_running(1);
    if (req_c >= 0) vp_sink_request((size_t)req_c);
    vp_bound_check_w(7, o + off, 1);
    vp_probe_running(0);
    if (req_v >= 0) vp_sink_request((size_t)req_v);
    vp_bound_check_w(7, o + off, 1);
    vp_probe_running(-1);
}

int main(void) {
    printf("\n[the bound follows what each version allocated]\n");
    vp_sink_configure(255, 8);
    unsigned char *o = vp_sink_object();
    run(o, 255, -1, -1);
    check("without a request both versions are bounded at the report's size",
          vp_probe_viol(0) && vp_probe_viol(1));
    run(o, 255, 255, 256);
    check("a version that asked for one byte more may write it", !vp_probe_viol(1));
    check("and the one that asked for the report's size may not", vp_probe_viol(0));
    run(o, 255, -1, -1);
    check("a request lasts one run", vp_probe_viol(0) && vp_probe_viol(1));
    run(o, 262, 255, 100000);
    check("a request past the allocation reaches its end and no further",
          !vp_probe_viol(1) && vp_probe_viol(0));
    run(o, 100, 255, 64);
    check("a version that asked for less is bounded at what it asked for", vp_probe_viol(1) && !vp_probe_viol(0));

    printf("\n[a realloc of the object stays in place, bounded at the new size]\n");
    vp_probe_clear_viol();
    vp_probe_running(1);
    check("growing the object within its redzone is done in place", vp__sink_resize(o, 256) == 1);
    vp_bound_check_w(7, o + 255, 1);
    check("and the grown byte may then be written", !vp_probe_viol(1));
    check("growing past the allocation is refused", vp__sink_resize(o, 100000) == -1);
    static unsigned char other[4];
    check("a block that is not the object is left to the allocator", vp__sink_resize(other, 8) == 0);
    vp_probe_running(-1);

    printf("\n[the object as an array at file scope]\n");
    check("the global is the engine's object", vp_sink_global() == (void *)o);
    check("and its bytes stay observed", !vp__sink_dead((uintptr_t)o) && !vp__sink_dead((uintptr_t)(o + 254)));

    printf("\n[the object as a local of the function]\n");
    check("before it stands in for a local, its bytes are observed", !vp__sink_dead((uintptr_t)o));
    check("the local is the engine's object", vp_sink_local() == (void *)o);
    check("afterwards its bytes and redzones are dead to the observation",
          vp__sink_dead((uintptr_t)(o + 254)) && vp__sink_dead((uintptr_t)(o + 262)));
    check("and bytes past the allocation are not",
          !vp__sink_dead((uintptr_t)(o + 263)) && !vp__sink_dead((uintptr_t)other));

    printf("\n%s (%d failures)\n", fails ? "FAILURES" : "ALL TESTS PASSED", fails);
    return fails != 0;
}
