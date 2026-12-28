/* vp_probes.c -- engine runtime for the region, coverage, dependency and bound probes,
   the sink object and pruning. Compile WITHOUT -fsanitize-coverage. */
#include <stdint.h>
#include <stddef.h>
#define VP_MAXVAR 4
static int vp__hit[VP_MAXVAR];
/* Which blocks of the function the declared domain reaches, measured on the vulnerable run alone. */
#ifndef VP_COV_BYTES
#define VP_COV_BYTES 16                 /* native builds only; the engine sizes it per build */
#endif
static unsigned char vp__cov[VP_COV_BYTES];

void vp_cov_hit(int id) {
    if (id >= 0 && id < VP_COV_BYTES * 8)
        vp__cov[id >> 3] |= (unsigned char)(1u << (id & 7));
}
void vp_cov_get(unsigned char *out) {
    for (int i = 0; i < VP_COV_BYTES; i++) out[i] = vp__cov[i];
}
void vp_cov_clear(void) { for (int i = 0; i < VP_COV_BYTES; i++) vp__cov[i] = 0; }

/* --- whether each dependency patchdeps named was symbolic at the call.
   One slot each, bit 0 set once looked at, bit 1 once symbolic. */
#ifndef VP_MAXDEP
#define VP_MAXDEP 16
#endif
static unsigned char vp__dep[VP_MAXDEP];

void vp_dep_note(int id, int symbolic) {
    if (id >= 0 && id < VP_MAXDEP)
        vp__dep[id] |= (unsigned char)(symbolic ? 3 : 1);
}
void vp_dep_get(unsigned char *out) {
    for (int i = 0; i < VP_MAXDEP; i++) out[i] = vp__dep[i];
}
void vp_dep_clear(void) { for (int i = 0; i < VP_MAXDEP; i++) vp__dep[i] = 0; }

#ifdef VP_UNDER_KLEE
void klee_make_symbolic(void *addr, size_t nbytes, const char *name);
void klee_assume(uintptr_t condition);
#endif
void vp_region_hit(int variant, int block_id) {
    (void)block_id;
#ifdef VP_UNDER_KLEE
    /* the candidate's first changed block on this path: a named object, so even a path the
       engine kills later carries in its ktest that changed code ran (engine.attribute_error) */
    if (variant == 1 && !vp__hit[1]) {
        unsigned char m = 1, vp_reached;
        klee_make_symbolic(&vp_reached, 1, "vp_reached");
        klee_assume(vp_reached == m);
    }
#endif
    if (variant >= 0 && variant < VP_MAXVAR) vp__hit[variant] = 1;
}
/* a replayed direct callee called past its recording returned a stub's zero (materialize.
   replay_runtime): under KLEE once per path a named object, so the engine counts the paths that
   rest on such a zero (past_recording); natively a count */
static unsigned vp__past;
void vp_rr_past(void) {
#ifdef VP_UNDER_KLEE
    if (!vp__past) {
        unsigned char m = 1, vp_past;
        klee_make_symbolic(&vp_past, 1, "vp_past");
        klee_assume(vp_past == m);
    }
#endif
    vp__past++;
}
/* the same, naming the callee: c + 2, once per callee per path (loop.past_recording). The harness's replay table
   calls it from its fallback, so a table the agent rewrites keeps the name as long as it keeps the call  */
static unsigned long long vp__past_named;
void vp_rr_past_c(int c) {
#ifdef VP_UNDER_KLEE
    if (c >= 0 && c < 62 && !(vp__past_named & (1ULL << c))) {
        unsigned char m = (unsigned char)(c + 2), vp_past;
        vp__past_named |= 1ULL << c;
        klee_make_symbolic(&vp_past, 1, "vp_past");
        klee_assume(vp_past == m);
    }
#endif
    vp__past++;
}
/* a replayed call whose argument differs from the one its result was recorded with (materialize.rr_arg_check):
   under KLEE once per path a named object, so the engine counts the paths that rest on a result no run gives that
   call (replay_mismatch); natively a count */
static unsigned vp__mismatch;
void vp_rr_mismatch(void) {
#ifdef VP_UNDER_KLEE
    if (!vp__mismatch) {
        unsigned char m = 1, vp_mismatch;
        klee_make_symbolic(&vp_mismatch, 1, "vp_mismatch");
        klee_assume(vp_mismatch == m);
    }
#endif
    vp__mismatch++;
}
/* the same on a callee the admitted plan holds without influence (engine.inert_mismatch_text): the path goes
   on and the engine reports it (inert_mismatch) */
static unsigned vp__inert;
void vp_rr_inert(void) {
#ifdef VP_UNDER_KLEE
    if (!vp__inert) {
        unsigned char m = 1, vp_mismatch_inert;
        klee_make_symbolic(&vp_mismatch_inert, 1, "vp_mismatch_inert");
        klee_assume(vp_mismatch_inert == m);
    }
#endif
    vp__inert++;
}
int  vp_probe_hit(int variant) { return (variant>=0 && variant<VP_MAXVAR) ? vp__hit[variant] : 0; }
/* The candidate's own view (own_harness.py) puts its own pre-state or call results in place: that is
   part of what the candidate changes, so a path on which the two versions then differ is the
   candidate's doing even where no changed block of F runs. */
void vp_own_view_differs(void) { vp_region_hit(1, -1); }
void vp_probe_clear(void)      { for (int i=0;i<VP_MAXVAR;i++) vp__hit[i]=0; }

/* --- bound probe: a violation is a sink-derived load at or past
   the declared bound E. The driver registers [base, limit) before each call. --- */
#include <stddef.h>
static const unsigned char *vp__base, *vp__limit;
static int vp__viol[VP_MAXVAR];

/* --- every klee_make_symbolic in the harness arrives here (vp_harness.h renames it).
   Under VP_ZERO_SLACK, bytes of that object outside [base, E) are pinned to zero. */
static int vp__running = -1;     /* the version running: 0 vul, 1 candidate, -1 none */
#ifdef VP_UNDER_KLEE
#define VP_MAXSYM 8
static struct { const unsigned char *p; size_t n; } vp__sym[VP_MAXSYM];
static int vp__nsym;
void klee_make_symbolic(void *addr, size_t nbytes, const char *name);
void klee_assume(uintptr_t condition);
void klee_print_expr(const char *msg, ...);
unsigned klee_is_symbolic(uintptr_t n);
/* set by vp_havoc.c's constructor where the havoc runtime is linked (every differential build) */
void (*vp__hs_hook)(void *p, size_t n, const char *name);
void vp_make_symbolic(void *p, size_t n, const char *name) {
    /* made while a version runs (an agent stub filling a result at call time): paired between the two
       versions as a havoc stub's outputs are (vp_havoc.c, vp_hv_harness_symbolic); setup's stay as they are */
    if (vp__running >= 0 && vp__hs_hook) { vp__hs_hook(p, n, name); return; }
    if (vp__nsym < VP_MAXSYM) { vp__sym[vp__nsym].p = (const unsigned char *)p; vp__sym[vp__nsym].n = n; vp__nsym++; }
    klee_make_symbolic(p, n, name);
}
#endif  /* natively, the unit that stubs klee_make_symbolic defines vp_make_symbolic beside it */
/* A bounded size (vp_harness.h, vp_bounded): the value at the t the harness was built at. A value
   of 0, or one past its real value (a map that wrapped), is declaration error 10 natively. */
static int vp__bound_err;
size_t vp_bounded_at(const char *name, size_t real, size_t per_t, size_t value) {
    (void)name; (void)per_t;
    if (value == 0 || value > real) vp__bound_err = 1;
    return value;
}
int vp_bounded_error(void) { return vp__bound_err; }
static void vp__pin_outside(const unsigned char *base, const unsigned char *limit) {
#if defined(VP_UNDER_KLEE) && defined(VP_ZERO_SLACK)
    for (int i = 0; i < vp__nsym; i++) {
        const unsigned char *p = vp__sym[i].p, *e = p + vp__sym[i].n;
        if (base < p || base >= e) continue;
        for (const unsigned char *q = p; q < base; q++) klee_assume(*q == 0);
        for (const unsigned char *q = limit; q < e; q++) klee_assume(*q == 0);
    }
#else
    (void)base; (void)limit;
#endif
}

/* The pointer the next access is based on, named by vp_base just before its check. */
static const unsigned char *vp__pbase;
void vp_base(const void *b) { vp__pbase = (const unsigned char *)b; }

/* The variant a harness-side check is charged to, set around every call.
   engine.VARIANT_RUNNING is this number. */
#define VP_VARIANT_RUNNING 7

#ifndef VP_SYM_CAP
#define VP_SYM_CAP 65536
#endif
#ifdef VP_SINK_OBJECT
/* The backing of a block of symbolic size (vp_undolog.c), and the least backing of the target
   object; globals, so an escalation raises them in the linked module (engine.with_caps). */
unsigned long long vp__sym_cap = VP_SYM_CAP;
unsigned long long vp__sink_back = 0;
/* --- the sink object (VP_SINK_OBJECT=1): engine memory laid out as redzone, input,
   redzone, made symbolic and registered with the undo log. An access inside the
   allocation that leaves [base, E) is a violation; one outside it never is. */
#include <stdlib.h>
static unsigned char *vp__obj, *vp__obj_end;      /* the sink object's allocation */
static size_t vp__cfg_n, vp__cfg_rz;               /* the sink object's size, the redzone */
/* The input's size where it differs from the sink object; zero means they coincide. */
static size_t vp__cfg_in;
/* 1: the input is an object of its own; 0: it is the sink object's first vp__cfg_in bytes. */
static int    vp__cfg_in_own;
static unsigned char *vp__in, *vp__in_end;
static int    vp__in_malloced;
static int    vp__obj_malloced;
static int    vp__decl_err;                        /* see vp_sink_decl_error */
static unsigned long vp__in_object[VP_MAXVAR], vp__off_object[VP_MAXVAR];
static long   vp__first_off[VP_MAXVAR];
static const unsigned char *vp__first_at[VP_MAXVAR];   /* its address: an activation's block is not the object */
static void  *(*vp__place_hook)(size_t) = 0;       /* native replay: where the object lives */
static void   (*vp__fill_hook)(unsigned char *, size_t) = 0;  /* native replay: its bytes */
/* The object's extent where the harness set it (vp_sink_extent), possibly symbolic and past the
   allocation; null: the configured size. */
static const unsigned char *vp__ext;
static int vp__ext_on;      /* an extent that may lie past the allocation was set */
#ifdef VP_UNDER_KLEE
/* Blocks of a symbolic size (vp_undolog.c): extent n, a concrete backing of cap bytes. */
#define VP_SYMBLK_CAP 32
static struct { const unsigned char *p; size_t n, cap; int armed; } vp__symblk[VP_SYMBLK_CAP];
static int vp__nsymblk;
int vp__symblk_add(const void *p, size_t n, size_t cap, int armed) {
    if (vp__nsymblk >= VP_SYMBLK_CAP) return 0;
    vp__symblk[vp__nsymblk].p = (const unsigned char *)p; vp__symblk[vp__nsymblk].n = n;
    vp__symblk[vp__nsymblk].cap = cap; vp__symblk[vp__nsymblk].armed = armed;
    vp__nsymblk++;
    return 1;
}
/* The block at p, or -1. */
int vp__symblk_find(const void *p) {
    for (int i = 0; i < vp__nsymblk; i++) if (vp__symblk[i].p == (const unsigned char *)p) return i;
    return -1;
}
size_t vp__symblk_cap(int i) { return vp__symblk[i].cap; }
void vp__symblk_del(const void *p) {
    int i = vp__symblk_find(p);
    if (i >= 0) vp__symblk[i] = vp__symblk[--vp__nsymblk];
}
/* The window's blocks go with the window (vp_restore). */
void vp__symblk_drop_armed(void) {
    for (int i = 0; i < vp__nsymblk; )
        if (vp__symblk[i].armed) vp__symblk[i] = vp__symblk[--vp__nsymblk]; else i++;
}
#endif
/* The objects of the deeper activations of a function under test that calls itself (vp_sink_local_push): blocks laid out as the sink object is, kept and used again, outermost first. */
struct vp__act { struct vp__act *next; void *pad; };
static struct vp__act *vp__acts;
static int vp__nact;                               /* how many of them live activations hold */
static int vp__act0;                               /* whether a live activation holds the sink object */
/* Weak, since the default mode's native replay links this file without the undo log. */
void vp__pin(const void *p, size_t n) __attribute__((weak));
void vp_frame_local(const void *p, size_t n) __attribute__((weak));
void vp__pin_clear(void) __attribute__((weak));
/* ENGINE ONLY: the sink object's size and redzone, set before the harness's setup. */
void vp_sink_configure(size_t n, size_t rz) { vp__cfg_n = n; vp__cfg_rz = rz; }
/* The candidate's own object size (its own harness, own_harness.py), 0 where it is the same: the
   allocation holds the larger of the two, and M is checked against each version's own end. */
static size_t vp__cfg_own;
static const unsigned char *vp__limit_own;
void vp_sink_own_extent(size_t n) { vp__cfg_own = n; }
/* ENGINE ONLY: the input is `n` bytes of its own, apart from the sink object. Without
   this call or vp_input_within, the input is the sink object itself. */
void vp_input_configure(size_t n) { vp__cfg_in = n; vp__cfg_in_own = 1; }
/* ENGINE ONLY: the input is the sink object's first `n` bytes, the rest of it pinned. */
void vp_input_within(size_t n) { vp__cfg_in = n; vp__cfg_in_own = 0; }
static int vp__split(void) { return vp__cfg_in != 0 && vp__cfg_in_own; }
/* How many of the sink object's bytes vary: its first vp__cfg_in where the input is a
   prefix of it, all of them otherwise. */
static size_t vp__sym_bytes(void) {
    return (vp__cfg_in && !vp__cfg_in_own) ? vp__cfg_in : vp__cfg_n;
}
void vp__sink_set_hooks(void *(*place)(size_t), void (*fill)(unsigned char *, size_t)) {
    vp__place_hook = place; vp__fill_hook = fill;
}
void vp_sink_reset(void) {
    if (vp__obj && vp__obj_malloced) free(vp__obj);
    if (vp__in && vp__in_malloced) free(vp__in);
    vp__obj = vp__obj_end = 0; vp__obj_malloced = 0; vp__limit_own = 0;
    vp__in = vp__in_end = 0; vp__in_malloced = 0;
    vp__base = vp__limit = 0; vp__decl_err = 0;
    vp__ext = 0; vp__ext_on = 0;
    while (vp__acts) { struct vp__act *n = vp__acts->next; free(vp__acts); vp__acts = n; }
    vp__nact = vp__act0 = 0;
#ifdef VP_UNDER_KLEE
    vp__nsymblk = 0;
#endif
    if (vp__pin_clear) vp__pin_clear();
}

unsigned long vp_tracked_end(const void *p) __attribute__((weak));
/* The end of the object p points into, for a length bound beside its pointer (materialize.PAIR_BOUND): the
   engine's object without its redzones, else a registered pre-state object (vp_undolog.c), else 0. */
unsigned long vp_object_end(const void *p) {
    const unsigned char *q = (const unsigned char *)p;
    if (vp__obj && q >= vp__obj + vp__cfg_rz && q <= vp__obj + vp__cfg_rz + vp__cfg_n)
        return (unsigned long)(uintptr_t)(vp__obj + vp__cfg_rz + vp__cfg_n);
    return vp_tracked_end ? vp_tracked_end(p) : 0;
}

void *vp_sink_object(void) {
    if (!vp__cfg_n) { vp__decl_err = 4; return 0; }          /* engine not in sink mode */
    if (vp__obj)    { vp__decl_err = 1; return vp__obj + vp__cfg_rz; }    /* called twice */
    /* the backing: the candidate's own object where larger, an escalated backing for an extent past
       VP_S (KLEE only; 0 natively) where larger still */
    size_t back = vp__cfg_own > vp__cfg_n ? vp__cfg_own : vp__cfg_n;
#ifdef VP_UNDER_KLEE
    if (vp__sink_back > back) back = (size_t)vp__sink_back;
#endif
    size_t size = vp__cfg_rz + back + vp__cfg_rz;
    unsigned char *p;
    if (vp__place_hook) { p = (unsigned char *)vp__place_hook(size); vp__obj_malloced = 0; }
    else                { p = (unsigned char *)malloc(size);         vp__obj_malloced = 1; }
    if (!p) { vp__decl_err = 5; return 0; }
    vp__obj = p; vp__obj_end = p + size;
    /* Under KLEE, symbolic unless the input is its own object, then zeroed.
       Natively, the replay's fill hook supplies the bytes. */
#ifdef VP_UNDER_KLEE
    if (!vp__split()) {
        klee_make_symbolic(p, size, "vp_sink");
        /* Bytes past the input are pinned, so the count is a count of the input. */
        for (size_t i = vp__cfg_rz + vp__sym_bytes(); i < vp__cfg_rz + vp__cfg_n; i++)
            klee_assume(p[i] == 0);
#ifdef VP_ZERO_SLACK
        /* and the redzones, leaving only the declared input unknown */
        for (size_t i = 0; i < vp__cfg_rz; i++) klee_assume(p[i] == 0);
        for (size_t i = vp__cfg_rz + back; i < size; i++) klee_assume(p[i] == 0);
#endif
    } else {
        for (size_t i = 0; i < size; i++) p[i] = 0;
    }
#else
    if (vp__fill_hook) vp__fill_hook(p, size);
#endif
#ifdef VP_UNDER_KLEE
    /* the engine reads the object's address back from the log (engine.sink_span) */
    klee_print_expr("vp_sink_object", (uintptr_t)p);
    klee_print_expr("vp_sink_object_end", (uintptr_t)(p + size));
#endif
    if (vp__pin) vp__pin(p, size);
    else vp__decl_err = 6;                                  /* no undo log linked */
    /* The engine declares the bound; vp_bound_set checks that a harness restates it exactly. */
    vp__base = p + vp__cfg_rz;
    vp__limit = vp__base + vp__cfg_n;
    vp__limit_own = vp__cfg_own ? vp__base + vp__cfg_own : 0;
    return p + vp__cfg_rz;
}

/* The sink object standing in for a local of the function under test, whose declaration
   is rewritten to call this. One object per run, so recursive calls share it. */
static int vp__sink_is_local;
void *vp_sink_local(void) { vp__sink_is_local = 1; return (void *)vp__base; }
/* The same for a function under test that calls itself, whose local lives once for each activation: the
   first live activation holds the sink object, each deeper one a zeroed block laid out alike, which M
   checks as it checks the object (vp__gate) and the undo log leaves out as a frame's memory. */
#if defined(VP_ASAN) && !defined(VP_UNDER_KLEE)
void __asan_poison_memory_region(void const volatile *, size_t);
void __asan_unpoison_memory_region(void const volatile *, size_t);
#endif
void *vp_sink_local_push(void) {
    if (!vp__act0 || !vp__obj) { vp__act0 = 1; vp__nact = 0; return vp_sink_local(); }
    size_t size = (size_t)(vp__obj_end - vp__obj);
    struct vp__act **at = &vp__acts;
    for (int i = 0; i < vp__nact && *at; i++) at = &(*at)->next;
    if (!*at) {
        *at = (struct vp__act *)malloc(sizeof(struct vp__act) + size);
        if (!*at) { vp__decl_err = 5; return vp_sink_local(); }
        (*at)->next = 0;
    }
    unsigned char *o = (unsigned char *)(*at + 1), *fb = o + (vp__base - vp__obj);
#if defined(VP_ASAN) && !defined(VP_UNDER_KLEE)
    __asan_unpoison_memory_region(o, size);
#endif
    for (size_t i = 0; i < size; i++) o[i] = 0;
#if defined(VP_ASAN) && !defined(VP_UNDER_KLEE)
    /* the harness validation under ASan: the block's padding is the sanitizer's to report, as the object's */
    __asan_poison_memory_region(o, (size_t)(fb - o));
    __asan_poison_memory_region(fb + (vp__limit - vp__base), (size_t)(vp__obj_end - vp__limit));
#endif
    if (vp_frame_local) vp_frame_local(o, size);
    vp__nact++;
    return fb;
}
/* The cleanup of the pointer declared beside the one vp_sink_local_push() initialized, handed its address:
   that activation ends, and with it any a jump out of the function left above it. */
void vp_sink_local_pop(const void *q) {
    const unsigned char *p = *(const unsigned char *const *)q;
    struct vp__act *f = vp__acts;
    for (int i = 0; i < vp__nact && f; i++, f = f->next)
        if ((const unsigned char *)(f + 1) + (vp__base - vp__obj) == p) { vp__nact = i; return; }
    if (p == vp__base) vp__nact = vp__act0 = 0;
}
/* A run cut inside an activation leaves none live for the next run (vp_reset, vp_restore). */
void vp__act_reset(void) { vp__nact = vp__act0 = 0; }
/* The sink object standing in for an array at file scope of the module, whose uses are rewritten to call
   this. It outlives the call, so its bytes stay an effect the two versions' runs compare. */
void *vp_sink_global(void) { return (void *)vp__base; }
/* Whether `a` lies in the sink object while it stands in for a local, which is dead after return. */
int vp__sink_dead(uintptr_t a) {
    return vp__sink_is_local && a >= (uintptr_t)vp__obj && a < (uintptr_t)vp__obj_end;
}
/* Whether p lies in a block the native replay placed (static or guard-paged), not libc's to free:
   a harness may hand the engine's object to the module as a heap copy (a strdup of it). */
int vp__placed_block(const void *p) {
    uintptr_t a = (uintptr_t)p;
    return (!vp__obj_malloced && a >= (uintptr_t)vp__obj && a < (uintptr_t)vp__obj_end)
        || (!vp__in_malloced && a >= (uintptr_t)vp__in && a < (uintptr_t)vp__in_end);
}

/* The input, redzoned and symbolic like the sink object; the sink object itself when
   the two coincide. */
void *vp_input(void) {
    /* vp_sink_object must come first, so the native replay gives the object, not the
       input, the guarded placement. */
    if (!vp__obj) { vp__decl_err = 7; return 0; }
    if (!vp__split())
        return vp__obj + vp__cfg_rz;
    if (vp__in) { vp__decl_err = 8; return vp__in + vp__cfg_rz; }        /* called twice */
    size_t size = vp__cfg_rz + vp__cfg_in + vp__cfg_rz;
    unsigned char *p;
    if (vp__place_hook) { p = (unsigned char *)vp__place_hook(size); vp__in_malloced = 0; }
    else                { p = (unsigned char *)malloc(size);         vp__in_malloced = 1; }
    if (!p) { vp__decl_err = 5; return 0; }
    vp__in = p; vp__in_end = p + size;
#ifdef VP_UNDER_KLEE
    klee_make_symbolic(p, size, "vp_input");
#ifdef VP_ZERO_SLACK
    for (size_t i = 0; i < vp__cfg_rz; i++) klee_assume(p[i] == 0);
    for (size_t i = vp__cfg_rz + vp__cfg_in; i < size; i++) klee_assume(p[i] == 0);
#endif
#else
    if (vp__fill_hook) vp__fill_hook(p, size);
#endif
    if (vp__pin) vp__pin(p, size);
    return p + vp__cfg_rz;
}

size_t vp_input_size(void) { return vp__cfg_in ? vp__cfg_in : vp__cfg_n; }


void vp_bound_set(const void *base, const void *limit) {
    if (!vp__obj) {
        vp__base = (const unsigned char *)base; vp__limit = (const unsigned char *)limit;
        if (vp__cfg_n && base) vp__decl_err = 3;   /* sink mode, but no object was obtained */
        vp__pin_outside(vp__base, vp__limit);
        return;
    }
    /* A harness may restate the engine's bound but not move either end; nothing is assigned. */
    if ((const unsigned char *)base != vp__obj + vp__cfg_rz
        || (const unsigned char *)limit != vp__obj + vp__cfg_rz + vp__cfg_n)
        vp__decl_err = 2;
}

/* The end of the object as the running version asked for it (vp_sink_request), never
   past the allocation. */
static const unsigned char *vp__limit_v[VP_MAXVAR];
void vp_sink_request(size_t n) {
    int v = vp__running;
    if (v < 0 || v >= VP_MAXVAR || !vp__base) return;
    const unsigned char *e = vp__base + n;
#ifdef VP_UNDER_KLEE
    /* a symbolic size is the object's extent as it is, past the allocation too (vp__gate: the cap) */
    if (klee_is_symbolic((uintptr_t)n)) { vp__limit_v[v] = e; vp__ext_on = 1; return; }
#endif
    vp__limit_v[v] = e > vp__obj_end ? vp__obj_end : e;
}
/* The target object's extent is n bytes, n possibly symbolic (a function of the input): M is
   checked against base + n; the allocation backs what VP_S configured (the cap B), and an access
   inside the extent but past the backing is not explored. Natively n past the backing is
   declaration error 9. */
#if defined(VP_ASAN) && !defined(VP_UNDER_KLEE)
void __asan_poison_memory_region(void const volatile *, size_t);
void __asan_unpoison_memory_region(void const volatile *, size_t);
#endif
void vp_sink_extent(size_t n) {
    if (!vp__base || !vp__obj) { vp__decl_err = 3; return; }
#ifndef VP_UNDER_KLEE
    if (n > (size_t)(vp__obj_end - vp__base) - vp__cfg_rz) { vp__decl_err = 9; n = vp__cfg_n; }
#endif
    vp__ext_on = 1;
#if defined(VP_ASAN) && !defined(VP_UNDER_KLEE)
    /* the harness validation under ASan: the bytes past the latest extent are the sanitizer's to
       report (the driver poisons only the configured padding); a later declaration redraws it */
    __asan_unpoison_memory_region(vp__obj, (size_t)(vp__obj_end - vp__obj));
    __asan_poison_memory_region(vp__obj, (size_t)(vp__base - vp__obj));
    __asan_poison_memory_region(vp__base + n, (size_t)(vp__obj_end - (vp__base + n)));
#endif
    /* mid-run (a replayed return hands F the block): the running version's extent from here on,
       a later declaration replacing it; at setup: both versions' */
    int v = vp__running;
    if (v >= 0 && v < VP_MAXVAR) vp__limit_v[v] = vp__base + n;
    else vp__ext = vp__base + n;
}
/* The target is an allocation F's run makes (engine: probes.bind_target_alloc): the running
   version's seq-th call at that site gets the engine's object, its extent n for that version,
   unclamped (past the backing: not explored). Counted per version, reset with the violations. */
static int vp__tcalls[VP_MAXVAR];
int vp__target_call(void) {
    int v = vp__running;
    return (v >= 0 && v < VP_MAXVAR) ? vp__tcalls[v]++ : -1;
}
void *vp__sink_bind(size_t n) {
    int v = vp__running;
    if (!vp__base || v < 0 || v >= VP_MAXVAR) return 0;
#ifndef VP_UNDER_KLEE
    if (n > (size_t)(vp__obj_end - vp__base) - vp__cfg_rz) vp__decl_err = 9;
#endif
    vp__limit_v[v] = vp__base + n;
    vp__ext_on = 1;
    return (void *)vp__base;
}
/* The bytes the engine's object backs past its base. */
size_t vp__sink_backing(void) { return vp__obj ? (size_t)(vp__obj_end - vp__base) - vp__cfg_rz : 0; }
/* The bound the running version asked for, as an offset from the object, for the cut. */
uintptr_t vp__cut_limit(int v) {
    if (v < 0 || v >= VP_MAXVAR || !vp__limit_v[v] || !vp__base) return 0;
    return (uintptr_t)(vp__limit_v[v] - vp__base);
}
/* A realloc of the engine's object, kept in place and bounded at the new size. Returns 1
   done, 0 not the object, -1 the object but a size the allocation cannot hold. */
int vp__sink_resize(void *p, size_t n) {
    if (!vp__base || (const unsigned char *)p != vp__base) return 0;
#ifdef VP_UNDER_KLEE
    if (klee_is_symbolic((uintptr_t)n)) { vp_sink_request(n); return 1; }   /* the extent, capped */
#endif
    if (vp__base + n > vp__obj_end) return -1;
    vp_sink_request(n);
    return 1;
}
/* The same for engine-written replay code (materialize.py vp_rr_regrow). Natively the object ends where the
   replay's placement puts a guard page or poison (replaygen.py's modes 1 and 3), so it grows in place only within
   its configured size there, and the replay moves it past that, as the program's realloc does. */
int vp_sink_resize(void *p, size_t n) {
#ifndef VP_UNDER_KLEE
    if (vp__base && (const unsigned char *)p == vp__base && n > vp__cfg_n) return -1;
#endif
    return vp__sink_resize(p, n);
}
/* The domain bounded at the access (vp_dynamic_bound): an access that leaves the allocation
   excludes the input. Under KLEE the access itself ends the state, reading no object, and the
   engine files that path as excluded (engine.run_klee); natively the object sits alone in its
   mapping, so an access within a page of it is the object's, and the input is excluded here. */
static int vp__dyn;
void vp_dynamic_bound(void) { vp__dyn = 1; }
#ifndef VP_UNDER_KLEE
void klee_assume(uintptr_t condition) __attribute__((weak));
#endif
#define VP_DYN_BAND 4096u

#ifdef VP_UNDER_KLEE
void klee_report_error(const char *file, int line, const char *message, const char *suffix)
    __attribute__((noreturn));
#endif
/* A violation of the assertion M, recorded. An access that leaves the allocation also ends
   the path under KLEE, in the violating version's frame (engine.attribute_error reads the
   .vpm.err), since the engine cannot perform it. */
void vp__cut_violation(void) __attribute__((weak));
#ifdef VP_UNDER_KLEE
static unsigned char vp__mfailed[VP_MAXVAR];
#else
/* natively, the driver's stop at an access that leaves the allocation (replaygen.py, vp_onleave) */
static void (*vp__leave_hook)(const void *) = 0;
void vp_leave_arm(void (*hook)(const void *)) { vp__leave_hook = hook; }
#endif
static void vp__violation(int variant, const unsigned char *a, const unsigned char *base, int leaves) {
    if (!vp__viol[variant]) { vp__first_off[variant] = (long)(a - base); vp__first_at[variant] = a; }
    vp__viol[variant] = 1;
    if (variant == 1 && vp__cut_violation) vp__cut_violation();
#ifdef VP_UNDER_KLEE
    /* a violation inside the redzone lets the path go on: a named object (variant + 1), so a
       path the engine kills further on still carries that M failed (engine.attribute_error) */
    if (!leaves && !vp__mfailed[variant]) {
        unsigned char m = (unsigned char)(variant + 1), vp_mfail;
        vp__mfailed[variant] = 1;
        klee_make_symbolic(&vp_mfail, 1, "vp_mfail");
        klee_assume(vp_mfail == m);
    }
    if (leaves)
        klee_report_error(__FILE__, __LINE__, "the access fails the assertion M", "vpm.err");
#else
    /* as under KLEE, where it ends the path, the access is not performed where the driver stops it */
    if (leaves && vp__leave_hook) vp__leave_hook(a);
#endif
}

/* A violation on a deeper activation's object. Natively no guard page abuts its block, so the driver
   answers for the first byte that fails M as placed on the sink object (replaygen.py, vp_onact). */
#ifndef VP_UNDER_KLEE
static void (*vp__act_hook)(const void *) = 0;
void vp_act_arm(void (*hook)(const void *)) { vp__act_hook = hook; }
#endif
static void vp__act_violation(int variant, const unsigned char *a, const unsigned char *fb,
                              const unsigned char *fl, int leaves) {
#ifdef VP_UNDER_KLEE
    (void)fl;
    vp__violation(variant, a, fb, leaves);
#else
    const unsigned char *w = (a < fb || a > fl) ? a : fl;
    (void)leaves;
    vp__violation(variant, a, fb, 0);
    if (vp__act_hook) vp__act_hook((const void *)((uintptr_t)vp__base + ((uintptr_t)w - (uintptr_t)fb)));
#endif
}

/* The gate. Every load and store reaches it, frame slots included; nothing static exempts
   an access. A violation stays in vp__viol until the epilogue writes it, so a state
   terminated inside the call loses it. */
static void vp__gate(int variant, const unsigned char *a, uint64_t size) {
    /* the pointer the access is based on (vp_base), else the address itself */
    const unsigned char *b = vp__pbase ? vp__pbase : a;
    vp__pbase = 0;
    if (variant == VP_VARIANT_RUNNING) variant = vp__running;
    if (variant < 0 || variant >= VP_MAXVAR || !vp__limit || !size) return;
    /* the end the running version asked for, else the candidate's own object's, else the declared
       extent, else the object's */
    const unsigned char *lim = vp__limit_v[variant] ? vp__limit_v[variant]
                             : (variant == 1 && vp__limit_own) ? vp__limit_own
                             : vp__ext ? vp__ext : vp__limit;
    /* the end saturates, so a length near 2^64 cannot wrap below the object */
    uintptr_t ua = (uintptr_t)a;
    uintptr_t end = size > UINTPTR_MAX - ua ? UINTPTR_MAX : ua + size;
#ifdef VP_UNDER_KLEE
    /* a block of symbolic size n: past n is that block's out-of-bounds, past its backing (n larger)
       is not explored; never the target object's M */
    for (int i = 0; i < vp__nsymblk; i++) {
        uintptr_t pp = (uintptr_t)vp__symblk[i].p;
        if ((uintptr_t)b < pp || (uintptr_t)b - pp >= vp__symblk[i].cap) continue;
        if (ua < pp || end - pp > vp__symblk[i].n)
            klee_report_error(__FILE__, __LINE__, "memory error: out of bound pointer: past the "
                              "extent n of a block of symbolic size", "vpobj.err");
        if (end - pp > vp__symblk[i].cap)
            klee_report_error(__FILE__, __LINE__, "not explored: the access lies inside the extent n "
                              "of a block of symbolic size but past its backing capacity (n > the "
                              "cap, vp__sym_cap)", "vpcap.err");
        break;
    }
#endif
    /* the target object's extent past its allocation (vp_sink_extent, a symbolic vp_sink_request):
       an access based on it inside the extent but past the backing is not decided */
    if (vp__ext_on && ua >= (uintptr_t)vp__base) {
        uintptr_t bs = (uintptr_t)vp__base, back = (uintptr_t)(vp__obj_end - vp__cfg_rz) - bs;
        /* the concrete test first, so an access inside the backing forks nothing */
        if (end - bs > back && ((b != a && b >= vp__base && b <= lim) || a < vp__obj_end)
            && end - bs <= (uintptr_t)(lim - vp__base)) {
#ifdef VP_UNDER_KLEE
            klee_report_error(__FILE__, __LINE__, "not explored: the access lies inside the target "
                              "object's extent n but past its backing capacity (n > the cap: VP_S, "
                              "vp__sink_back)",
                              "vpcap.err");
#else
            vp__decl_err = 9;
            return;
#endif
        }
    }
#if defined(VP_UNDER_KLEE) && defined(VP_SPLIT_PTR)
    /* A symbolic address based on the object: one path per offset in the object, and one for
       everything else, so with --simplify-sym-indices each path reads the object at a concrete
       offset instead of handing the whole object to the solver on every read. The path
       conditions still range over the declared input, so the counts are unchanged. */
    if (klee_is_symbolic((uintptr_t)a) && !klee_is_symbolic((uintptr_t)b)
        && b >= vp__base && b <= lim && (uint64_t)(lim - vp__base) <= (uint64_t)VP_SPLIT_PTR) {
        uint64_t n = (uint64_t)(lim - vp__base), v = 0;
        /* the address outside the object forks off first, so the path that leaves it is one
           fork deep, not n  */
        if ((uint64_t)((uintptr_t)a - (uintptr_t)vp__base) < n)   /* one fork: in or out */
            while (v < n && a != vp__base + v) v++;
    }
#endif
    /* A deeper activation's object (vp_sink_local_push): M holds on it as on the sink object. */
    struct vp__act *f = vp__acts;
    for (int i = 0; i < vp__nact && f; i++, f = f->next) {
        const unsigned char *o = (const unsigned char *)(f + 1), *oe = o + (vp__obj_end - vp__obj);
        const unsigned char *fb = o + (vp__base - vp__obj), *fl = fb + (lim - vp__base);
        if (b != a && b >= fb && b <= fl && (a < o || end > (uintptr_t)oe)) {
            vp__act_violation(variant, a, fb, fl, 1);
            return;
        }
        if (end <= (uintptr_t)o || a >= oe) continue;
        vp__in_object[variant]++;
        if (a < fb || end > (uintptr_t)fl) vp__act_violation(variant, a, fb, fl, 0);
        return;
    }
    /* An access based on the object that leaves it fails M, however far it lands. */
    if (b != a && b >= vp__base && b <= lim
        && (end <= (uintptr_t)vp__obj || a >= vp__obj_end || a < vp__obj || end > (uintptr_t)vp__obj_end)) {
        vp__violation(variant, a, vp__base, 1);
        return;
    }
    if (end <= (uintptr_t)vp__obj || a >= vp__obj_end) {
#ifndef VP_UNDER_KLEE
        if (vp__dyn && klee_assume && end + VP_DYN_BAND > (uintptr_t)vp__obj
            && ua < (uintptr_t)vp__obj_end + VP_DYN_BAND)
            klee_assume(0);                            /* past the redzone: not in the domain */
#endif
        vp__off_object[variant]++; return;
    }
    vp__in_object[variant]++;
    if (a < vp__base || end > (uintptr_t)lim) {
        vp__violation(variant, a, vp__base, 0);
#if !defined(VP_UNDER_KLEE) && !defined(VP_ASAN)
        /* natively, past a declared extent inside the allocation (vp_sink_extent): the guard page
           the placement put after the allocation answers, as it does at VP_S */
        if (vp__ext_on && end > (uintptr_t)lim && a < vp__obj_end) {
            volatile const unsigned char *g = vp__obj_end + ((end - (uintptr_t)lim - 1) % 4096u);
            (void)*g;
        }
#endif
    }
}
/* Width-aware: a load or store of `size` bytes at addr. */
void vp_bound_check_w(int variant, const void *addr, uint64_t size) {
    vp__gate(variant, (const unsigned char *)addr, size);
}
/* A write the harness makes for a call outside the boundary, a replayed call's recorded write or a havoc
   stub's symbolic output, n bytes at q through the call's pointer argument p: checked against M as an
   access based on p, by the version running (a write based on the target object that leaves it fails M). */
void vp_write_check(const void *p, const void *q, unsigned long long n) {
    vp__pbase = (const unsigned char *)p;
    vp__gate(VP_VARIANT_RUNNING, (const unsigned char *)q, (uint64_t)n);
}
/* A replayed call's recorded write would extend past the recorded object it lands in (not the target
   object, which M checks): the write can be neither applied nor skipped soundly, so the path ends with
   this named cause (vprrdrop), which no version accounts for; natively without the engine, a count. */
#ifndef VP_UNDER_KLEE
void klee_report_error(const char *file, int line, const char *message, const char *suffix) __attribute__((weak));
#endif
static unsigned vp__rrdrop;
void vp_replay_dropped(void) {
    vp__rrdrop++;
#ifdef VP_UNDER_KLEE
    klee_report_error(__FILE__, __LINE__, "a replayed call's recorded write extends past the recorded object "
                      "it lands in", "vprrdrop.err");
#else
    if (klee_report_error)
        klee_report_error(__FILE__, __LINE__, "a replayed call's recorded write extends past the recorded "
                          "object it lands in", "vprrdrop.err");
#endif
}
unsigned vp_replay_dropped_count(void) { return vp__rrdrop; }
/* Bulk memory: the source range of a memcpy/memmove, the destination of any. */
void vp_bound_check_range(int variant, const void *addr, uint64_t len) {
    vp__gate(variant, (const unsigned char *)addr, len);
}
void vp_bound_check(int variant, const void *addr) {
    vp__gate(variant, (const unsigned char *)addr, 1);
}
/* A bulk copy through the module's stand-in (shim_memcpy, shim_memmove, shim_memset) whose range lies
   wholly outside the target object's block, through a pointer based on the object, fails M at the call, as
   an access based on the object that leaves it does in the gate. A range that meets the block is left to
   the stand-in's own byte accesses, which the gate checks. */
void vp_bound_check_far(int variant, const void *addr, uint64_t len) {
    const unsigned char *a = (const unsigned char *)addr;
    const unsigned char *b = vp__pbase ? vp__pbase : a;
    vp__pbase = 0;
    if (variant == VP_VARIANT_RUNNING) variant = vp__running;
    if (variant < 0 || variant >= VP_MAXVAR || !vp__limit || !len || b == a) return;
    const unsigned char *lim = vp__limit_v[variant] ? vp__limit_v[variant]
                             : (variant == 1 && vp__limit_own) ? vp__limit_own
                             : vp__ext ? vp__ext : vp__limit;
    uintptr_t ua = (uintptr_t)a;
    uintptr_t end = len > UINTPTR_MAX - ua ? UINTPTR_MAX : ua + len;
    if (b >= vp__base && b <= lim && (end <= (uintptr_t)vp__obj || a >= vp__obj_end))
        vp__violation(variant, a, vp__base, 1);
}
#else  /* the default mode: the load-side probe on sink-derived loads */
void vp_dynamic_bound(void) { }                    /* the default mode has no sink object */
void vp_bound_set(const void *base, const void *limit) {
    vp__base = (const unsigned char *)base; vp__limit = (const unsigned char *)limit;
    vp__pin_outside(vp__base, vp__limit);
}
void vp_bound_check(int variant, const void *addr) {
    const unsigned char *a = (const unsigned char *)addr;
    if (!vp__limit) return;
    if (a < vp__base || a >= vp__limit)          /* outside [base, E) */
        if (variant >= 0 && variant < VP_MAXVAR) vp__viol[variant] = 1;
}
void vp_bound_check_far(int variant, const void *addr, uint64_t len) { (void)variant; (void)addr; (void)len; }
#endif /* VP_SINK_OBJECT */

/* Which variant is running, for checks spliced into the harness; set around every call
   in either mode, read by vp__gate under VP_SINK_OBJECT. */
void vp_probe_running(int variant) { vp__running = variant; }

/* The declared [base, end) and the engine's object, null when the engine owns none. */
void vp_sink_info(const void **obj, size_t *size, const void **base, const void **end) {
#ifdef VP_SINK_OBJECT
    *obj = vp__obj; *size = (size_t)(vp__obj_end - vp__obj);
#else
    *obj = 0; *size = 0;
#endif
    *base = vp__base; *end = vp__limit;
}

/* The engine's input bytes, either an object of its own or the sink object's prefix;
 * null otherwise. */
void vp_input_info(const void **bytes, size_t *size) {
#ifdef VP_SINK_OBJECT
    /* the bytes themselves, not the allocation: the redzone is the runtime's business */
    if (vp__in)                                   /* an object of its own */
        { *bytes = vp__in + vp__cfg_rz; *size = vp__cfg_in; }
    else if (vp__obj && vp__cfg_in)               /* the sink object's first bytes */
        { *bytes = vp__obj + vp__cfg_rz; *size = vp__cfg_in; }
    else
        { *bytes = 0; *size = 0; }
#else
    *bytes = 0; *size = 0;
#endif
}

/* The span the harness declared, E minus base, or 0 when none is set. */
size_t vp_bound_span(void) {
    return (vp__base && vp__limit && vp__limit >= vp__base)
           ? (size_t)(vp__limit - vp__base) : 0;
}
int  vp_probe_viol(int variant) { return (variant>=0 && variant<VP_MAXVAR) ? vp__viol[variant] : 0; }
#ifdef VP_SINK_OBJECT
void vp_probe_clear_viol(void)  {
    for (int i=0;i<VP_MAXVAR;i++) { vp__viol[i]=0; vp__in_object[i]=0; vp__off_object[i]=0; vp__first_off[i]=-1; vp__first_at[i]=0; vp__limit_v[i]=0; vp__tcalls[i]=0; }
    vp__act_reset();
}
/* Read-backs for the native drivers and the declaration probe. */
unsigned long vp_probe_in_object(int v)  { return (v>=0 && v<VP_MAXVAR) ? vp__in_object[v] : 0; }
unsigned long vp_probe_off_object(int v) { return (v>=0 && v<VP_MAXVAR) ? vp__off_object[v] : 0; }
long          vp_probe_first_off(int v)  { return (v>=0 && v<VP_MAXVAR) ? vp__first_off[v] : -1; }
const void   *vp_probe_first_at(int v)   { return (v>=0 && v<VP_MAXVAR) ? vp__first_at[v] : 0; }
/* 0 fine; 1 vp_sink_object called twice; 2 the bound is not [object, E) with E
   inside the allocation; 3 vp_bound_set without an object; 4 vp_sink_object
   called with the engine not in sink mode; 5 allocation failed; 6 no undo log
   linked; 7 vp_input before vp_sink_object; 8 vp_input called twice; 9 an extent past the
   allocation natively (vp_sink_extent) or an access there; 10 a bounded size is 0 or wrapped at
   the t built at (vp_bounded). */
int vp_sink_decl_error(void) { return vp__decl_err ? vp__decl_err : (vp__bound_err ? 10 : 0); }
#else
void vp_probe_clear_viol(void)  { for (int i=0;i<VP_MAXVAR;i++) vp__viol[i]=0; }
#endif /* VP_SINK_OBJECT */

/* --- pruning: probes.py places vp_prune in blocks that reach neither the sink nor a
   changed block. It fires only in the candidate's run, only while no changed block has
   run, and only once the composed callee armed a hook. --- */
/* --- the frontier: F calls a callee the PoC run never reached (stubs.redirect_frontier).
   Where the composed callee or the replay driver armed a hook, the path ends there with
   the running variant and the callee's index; else the call is the zero stub it was. --- */
static void (*vp__frontier_hook)(int, int) = 0;
void vp_frontier_arm(void (*hook)(int, int)) { vp__frontier_hook = hook; }
void vp_frontier(int id) { if (vp__frontier_hook) vp__frontier_hook(vp__running, id); }

static void (*vp__prune_hook)(int) = 0;
void vp_prune_arm(void (*hook)(int)) { vp__prune_hook = hook; }
void vp_prune(int variant) {
    if (!vp__prune_hook) return;
    if (variant != 1) return;
    if (vp__hit[0] || vp__hit[1]) return;
    vp__prune_hook(variant);
}
/* for the havoc stubs (runtime/vp_havoc.c): which variant runs, and how many past-the-recording
   returns the replay made so far (a stub compares the count around its vp_rr_ret) */
int vp__variant_running(void) { return vp__running; }
unsigned vp_rr_past_count(void) { return vp__past; }
/* the candidate side's agent stubs (differential_analysis/own_edit.py): 1 under KLEE, where a stub's
   outputs are symbolic (vp_havoc.c); 0 in the native replay, where they are the recorded results */
int vp_g2_symbolic(void) {
#ifdef VP_UNDER_KLEE
    return 1;
#else
    return 0;
#endif
}
/* a stub's value for the native PoC replay only, where its run recorded none (vp_g2_native.c); under
   KLEE the stub's output stays symbolic, so nothing */
#ifdef VP_UNDER_KLEE
void vp_g2_native(unsigned long long v) { (void)v; }
#endif
/* a stub's narrowing, checked on every recorded result first: assumed under KLEE, nothing natively */
void vp_g2_assume(uintptr_t c) {
#ifdef VP_UNDER_KLEE
    klee_assume(c);
#else
    (void)c;
#endif
}
