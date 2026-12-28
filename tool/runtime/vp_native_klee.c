/* vp_native_klee.c -- the KLEE intrinsics, natively, for enumerate_native.py's twin of the linked program.

   The twin is the module KLEE runs (engine.build_spec / build_diff's linked.bc) with three changes in its IR:
   vp__emit_as hands the record here (vp_native_emit), main is vp_klee_main, and vp_bound_check_w,
   vp_bound_check_range and vp_probe_running reach the wrappers below before the runtime's own. Every input
   of the live domain runs in a child of a worker process; the child's outcome is one fixed-size slot of a
   shared result file, indexed by the input's number.

   Built with -DVP_RZ (the redzone the domain bytes sit behind in vp_input / vp_sink) and -DVP_NE_N (the
   declared input length). */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#if defined(__has_feature)
#if __has_feature(dataflow_sanitizer)
#include <sanitizer/dfsan_interface.h>
#define VP_NE_TAINT 1           /* built with -fsanitize=dataflow: a value is symbolic as KLEE would see it */
#endif
#endif

#ifndef VP_RZ
#define VP_RZ 8
#endif
#ifndef VP_NE_N
#define VP_NE_N 1
#endif
#define VP_NE_MAXN 64

__attribute__((weak)) const char *vp_unsound_reason(void);   /* the undo log's, in the module */
struct vp_record { uint32_t magic; uint8_t hit, viol_v, viol_p, eq, unsound, nobs, ret_eq, mem_eq; };

/* one input's outcome; enumerate_native.SLOT mirrors this layout */
enum { K_NONE = 0, K_REC = 1, K_ERR = 2, K_EXCL = 3, K_FAULT = 4, K_NOREC = 5, K_REFUSE = 6, K_TIMEOUT = 7 };
struct vp_slot {
    uint8_t kind, variant, have_rec, have_win;
    uint8_t reached, past, mfail, viol_at_kill;   /* carriers seen; M failed in the dying variant */
    struct vp_record rec, win;
    char suffix[48];                              /* the error's kind, the refused object's name, or why the
                                                     record is unsound */
    uint64_t read_mask;                           /* domain bytes the gate saw read */
    uint64_t viol_pc[2];                          /* where M first failed, per variant (call site) */
    uint64_t ext_mask;                            /* domain bytes passed outside the gate (bulk range) */
};

static struct vp_slot *vp_slots;        /* the shared result file, one slot per input number */
static struct vp_slot *vp_me;           /* this child's slot */
static unsigned char vp_in[VP_NE_MAXN];
static const unsigned char *vp_dom_lo, *vp_dom_hi;   /* where the domain bytes live in this run */
static int vp_running = -1, vp_carrier;
static uint64_t vp_gate_pc;            /* the gate call in progress, for a violation that ends the state */
/* Where the harness's setup put each domain byte (a one-byte load from the input, then the store that places it),
   so a read of the placed copy counts as a read of the byte; the setup's own copying is not a read. */
#define VP_NE_PLACES 4
static uintptr_t vp_place_at[VP_NE_MAXN][VP_NE_PLACES];
static int vp_nplace[VP_NE_MAXN], vp_in_setup;
static uint64_t vp_pending;
void __real_vp_harness_setup(void);

int vp_klee_main(void);
void __real_vp_probe_running(int);
void __real_vp_bound_check_w(int, const void *, uint64_t);
void __real_vp_bound_check_range(int, const void *, uint64_t);
int vp_probe_viol(int);

static void vp_end(int kind)
{
    vp_me->kind = (uint8_t)kind;
    vp_me->variant = (uint8_t)(vp_running < 0 ? 255 : vp_running);
    _exit(0);
}

/* the engine's own objects: their contents are written by the code that names them and read back
   from the ktest under KLEE; natively they are zero and their pins are skipped */
static const char *CARRIERS[] = {"vp_rec", "vp_win", "vp_cov", "vp_dep", "vp_cut", "vp_reached", "vp_mfail",
                                 "vp_past", "vp_retp", "vp_ret", 0};

/* The values a replayed test holds for symbolic objects beside the domain bytes: one "name hex" line each,
   read once by main before any input runs */
struct vp_obj { char name[64]; unsigned char *bytes; size_t n; int used; };
static struct vp_obj *vp_objs;
static int vp_nobjs;
static void vp_load_objs(const char *path)
{
    FILE *fh = path && *path ? fopen(path, "r") : 0;
    if (!fh) return;
    char *line = 0; size_t cap = 0;
    while (getline(&line, &cap, fh) > 0) {
        char *sp = strchr(line, ' ');
        if (!sp) continue;
        *sp = 0;
        char *hex = sp + 1;
        size_t hn = strlen(hex);
        while (hn && (hex[hn - 1] == '\n' || hex[hn - 1] == '\r')) hex[--hn] = 0;
        vp_objs = realloc(vp_objs, (size_t)(vp_nobjs + 1) * sizeof *vp_objs);
        struct vp_obj *o = &vp_objs[vp_nobjs++];
        memset(o, 0, sizeof *o);
        snprintf(o->name, sizeof o->name, "%s", line);
        o->n = hn / 2;
        o->bytes = malloc(o->n ? o->n : 1);
        for (size_t i = 0; i < o->n; i++) { unsigned x = 0; sscanf(hex + 2 * i, "%2x", &x); o->bytes[i] = (unsigned char)x; }
    }
    free(line);
    fclose(fh);
}

void klee_make_symbolic(void *p, size_t n, const char *name)
{
    vp_carrier = 0;
    if (!strcmp(name, "vp_input") || !strcmp(name, "vp_sink")) {
        memset(p, 0, n);
        size_t k = VP_NE_N;
        if (VP_RZ + k > n) k = n > VP_RZ ? n - VP_RZ : 0;
        memcpy((unsigned char *)p + VP_RZ, vp_in, k);
        vp_dom_lo = (const unsigned char *)p + VP_RZ;
        vp_dom_hi = vp_dom_lo + k;
#ifdef VP_NE_TAINT
        dfsan_set_label(1, p, n);                     /* the whole object is symbolic under KLEE */
#endif
        return;
    }
    for (int i = 0; CARRIERS[i]; i++)
        if (!strcmp(name, CARRIERS[i])) {
            memset(p, 0, n);
#ifdef VP_NE_TAINT
            dfsan_set_label(1, p, n);
#endif
            vp_carrier = (int)n;                       /* one pin per byte follows */
            if (!strcmp(name, "vp_reached")) vp_me->reached = 1;
            if (!strcmp(name, "vp_past")) vp_me->past = 1;
            if (!strcmp(name, "vp_mfail")) vp_me->mfail |= (uint8_t)(1u << (vp_running < 0 ? 7 : vp_running));
            return;
        }
    /* A replayed test's value for it (VP_NE_OBJECTS), taken in creation order by name and size */
    for (int i = 0; i < vp_nobjs; i++)
        if (!vp_objs[i].used && vp_objs[i].n == n && !strcmp(vp_objs[i].name, name)) {
            vp_objs[i].used = 1;
            memcpy(p, vp_objs[i].bytes, n);
#ifdef VP_NE_TAINT
            dfsan_set_label(1, p, n);
#endif
            return;
        }
    /* anything else symbolic (a havoc stub, a symbolic call result): not this domain's value */
    snprintf(vp_me->suffix, sizeof vp_me->suffix, "%s", name);
    vp_end(K_REFUSE);
}
void vp_make_symbolic(void *p, size_t n, const char *name) __attribute__((weak));
void vp_make_symbolic(void *p, size_t n, const char *name) { klee_make_symbolic(p, n, name); }

void klee_assume(uintptr_t c)
{
    if (vp_carrier > 0) { vp_carrier--; return; }
    if (!c) vp_end(K_EXCL);                            /* outside the domain */
}
/* Symbolic where KLEE's value would be: built with DFSan, a value the symbolic objects' bytes flow into (data,
   not control, as KLEE forks on a branch); built without, none, so a runtime branch on a symbolic size (the
   allocator's, the extent's) takes its concrete side. The wrapper's own question about the domain bytes
   (vp__check_input) is routed to vp_native_input_symbolic by the twin: those are symbolic under KLEE. */
#ifdef VP_NE_TAINT
unsigned klee_is_symbolic(uintptr_t n) { return dfsan_get_label((long)n) != 0; }
#else
unsigned klee_is_symbolic(uintptr_t n) { (void)n; return 0; }
#endif
unsigned vp_native_input_symbolic(uintptr_t n) { (void)n; return 1; }
/* A concrete run keeps a tracked object whole where its stores outgrow the undo log (vp_undolog.c). */
extern int vp__twin_snapshot __attribute__((weak));        /* absent where a test links the shim alone */
__attribute__((constructor)) static void vp_native_snapshot_on(void) { if (&vp__twin_snapshot) vp__twin_snapshot = 1; }
void klee_print_expr(const char *m, ...) { (void)m; }
void klee_report_error(const char *f, int l, const char *m, const char *s)
{
    (void)f; (void)l; (void)m;
    size_t k = strlen(s);
    if (k > 4 && !strcmp(s + k - 4, ".err")) k -= 4;
    if (k >= sizeof vp_me->suffix) k = sizeof vp_me->suffix - 1;
    memcpy(vp_me->suffix, s, k); vp_me->suffix[k] = 0;
    if (vp_running >= 0) vp_me->viol_at_kill = (uint8_t)vp_probe_viol(vp_running);
    /* M failing as the access leaves the object ends the state inside the gate: that call is the site */
    if (vp_gate_pc && (vp_running == 0 || vp_running == 1) && !vp_me->viol_pc[vp_running])
        vp_me->viol_pc[vp_running] = vp_gate_pc;
    vp_end(K_ERR);
}
__attribute__((weak)) int klee_range(int begin, int end, const char *name) { (void)end; (void)name; return begin; }
__attribute__((weak)) int klee_int(const char *name) { (void)name; return 0; }
__attribute__((weak)) void klee_silent_exit(int status) { vp_end(K_NOREC); (void)status; }
__attribute__((weak)) void klee_abort(void) { snprintf(vp_me->suffix, sizeof vp_me->suffix, "abort"); vp_end(K_ERR); }
__attribute__((weak)) size_t klee_get_obj_size(void *p) { (void)p; return 0; }
__attribute__((weak)) void klee_warning(const char *m) { (void)m; }
__attribute__((weak)) void klee_warning_once(const char *m) { (void)m; }
__attribute__((weak)) void klee_prefer_cex(void *o, uintptr_t c) { (void)o; (void)c; }
__attribute__((weak)) void klee_posix_prefer_cex(void *o, uintptr_t c) { (void)o; (void)c; }
__attribute__((weak)) void klee_mark_global(void *o) { (void)o; }
__attribute__((weak)) void klee_check_memory_access(const void *a, size_t n) { (void)a; (void)n; }
__attribute__((weak)) void klee_set_forking(unsigned e) { (void)e; }
__attribute__((weak)) void klee_stack_trace(void) { }
__attribute__((weak)) void klee_open_merge(void) { }
__attribute__((weak)) void klee_close_merge(void) { }
__attribute__((weak)) void klee_define_fixed_object(void *a, size_t n) { (void)a; (void)n; }
__attribute__((weak)) uint64_t klee_get_value_i64(uint64_t v) { return v; }
__attribute__((weak)) uint32_t klee_get_value_i32(uint32_t v) { return v; }

void vp_native_emit(const struct vp_record *r, const char *name)
{
    vp_carrier = 0;
    if (!strcmp(name, "vp_win")) { vp_me->win = *r; vp_me->have_win = 1; }
    else {
        vp_me->rec = *r; vp_me->have_rec = 1;
        if (r->unsound && !vp_me->suffix[0] && vp_unsound_reason && vp_unsound_reason())
            snprintf(vp_me->suffix, sizeof vp_me->suffix, "%s", vp_unsound_reason());
    }
}

void vp_probe_running(int v) { vp_running = v; __real_vp_probe_running(v); }
void vp_harness_setup(void) { vp_in_setup = 1; __real_vp_harness_setup(); vp_in_setup = 0; vp_pending = 0; }

/* the domain bytes [lo, lo + n) touches, as a mask */
static uint64_t vp_touch(const void *a, uint64_t n)
{
    const unsigned char *p = (const unsigned char *)a;
    if (!vp_dom_lo || !n || p >= vp_dom_hi || p + n <= vp_dom_lo) return 0;
    uint64_t m = 0;
    for (const unsigned char *q = p < vp_dom_lo ? vp_dom_lo : p; q < p + n && q < vp_dom_hi; q++)
        if (q - vp_dom_lo < 64) m |= 1ull << (q - vp_dom_lo);
    return m;
}

/* the shared set of the gate's call sites this domain reaches: coverage, read back once */
#define VP_PCS (1u << 18)
static uint64_t *vp_pcs;
static void vp_pc(uint64_t pc)
{
    uint64_t h = (pc * 0x9E3779B97F4A7C15ull) >> 46;
    for (unsigned i = 0; i < 64; i++) {
        uint64_t *s = &vp_pcs[(h + i) & (VP_PCS - 1)];
        uint64_t old = __atomic_load_n(s, __ATOMIC_RELAXED);
        if (old == pc) return;
        if (!old && __atomic_compare_exchange_n(s, &old, pc, 0, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) return;
        if (old == pc) return;
    }
}

static uint64_t vp_touch_placed(const void *a, uint64_t n)
{
    uintptr_t lo = (uintptr_t)a, hi = lo + n;
    uint64_t m = 0;
    for (int k = 0; k < VP_NE_N && k < 64; k++)
        for (int j = 0; j < vp_nplace[k]; j++)
            if (vp_place_at[k][j] >= lo && vp_place_at[k][j] < hi) m |= 1ull << k;
    return m;
}

static void vp_gate(int variant, const void *a, uint64_t n, int bulk, uint64_t pc)
{
    vp_pc(pc);
    vp_gate_pc = pc;
    uint64_t m = vp_touch(a, n), r = 0;
    if (vp_in_setup) {
        if (m && !bulk && n == 1) vp_pending = m;                 /* the load of one domain byte */
        else if (vp_pending && !bulk && n == 1 && !m) {           /* the store that places it */
            for (int k = 0; k < VP_NE_N && k < 64; k++)
                if ((vp_pending >> k & 1) && vp_nplace[k] < VP_NE_PLACES) vp_place_at[k][vp_nplace[k]++] = (uintptr_t)a;
            vp_pending = 0;
        }
    } else
        r = m | vp_touch_placed(a, n);
    int v = variant == 7 ? vp_running : variant;     /* VP_VARIANT_RUNNING */
    int before = (v == 0 || v == 1) ? vp_probe_viol(v) : 1;
    if (bulk) __real_vp_bound_check_range(variant, a, n); else __real_vp_bound_check_w(variant, a, n);
    if (!before && vp_probe_viol(v) && !vp_me->viol_pc[v]) vp_me->viol_pc[v] = pc;
    /* read only once the gate let the access through: one that leaves the object ends the state inside it */
    vp_me->read_mask |= r;
    if (bulk) vp_me->ext_mask |= r;
    vp_gate_pc = 0;
}
void vp_bound_check_w(int variant, const void *a, uint64_t n)
{ vp_gate(variant, a, n, 0, (uint64_t)__builtin_return_address(0)); }
void vp_bound_check_range(int variant, const void *a, uint64_t n)
{ vp_gate(variant, a, n, 1, (uint64_t)__builtin_return_address(0)); }

#include <execinfo.h>
static void vp_onsig(int s)
{
    if (getenv("VP_ENUM_DEBUG")) { void *bt[48]; int k = backtrace(bt, 48); backtrace_symbols_fd(bt, k, 2); }
    snprintf(vp_me->suffix, sizeof vp_me->suffix, "signal %d", s);
    if (vp_running >= 0) vp_me->viol_at_kill = (uint8_t)vp_probe_viol(vp_running);
    vp_end(K_FAULT);
}

/* enumerate [from, to) of the live domain: input number v sets live byte j to byte j of v; the
   other bytes keep `base`; `flip` is XORed into the dead bytes (the dead-byte check) */
static uint64_t *vp_list;
static void vp_run_range(uint64_t from, uint64_t to, const unsigned char *base, const int *live, int nlive,
                         const unsigned char *flip, unsigned timeout)
{
    for (uint64_t i = from; i < to; i++) {
        uint64_t v = vp_list ? vp_list[i] : i;
        pid_t pid = fork();
        if (pid == 0) {
            vp_me = &vp_slots[i];
            memset(vp_me, 0, sizeof *vp_me);
            memcpy(vp_in, base, VP_NE_N);
            for (int i = 0; i < VP_NE_N; i++) vp_in[i] ^= flip[i];
            for (int j = 0; j < nlive; j++) vp_in[live[j]] = (unsigned char)(v >> (8 * j));
            static char vp_altstack[1 << 16];
            stack_t ss = {.ss_sp = vp_altstack, .ss_size = sizeof vp_altstack, .ss_flags = 0};
            sigaltstack(&ss, 0);
            struct sigaction sa; memset(&sa, 0, sizeof sa);
            sa.sa_handler = vp_onsig; sa.sa_flags = SA_ONSTACK;
            int sigs[] = {SIGSEGV, SIGBUS, SIGFPE, SIGILL, SIGABRT};
            for (int i = 0; i < 5; i++) sigaction(sigs[i], &sa, 0);
            alarm(timeout);
            vp_klee_main();
            vp_end(vp_me->have_rec ? K_REC : K_NOREC);
        }
        int st = 0;
        if (pid > 0) waitpid(pid, &st, 0);
        if (pid < 0 || (WIFSIGNALED(st) && WTERMSIG(st) == SIGALRM)) vp_slots[i].kind = K_TIMEOUT;
    }
}

static int vp_hex(const char *h, unsigned char *out, int n)
{
    for (int i = 0; i < n; i++) {
        unsigned x;
        if (sscanf(h + 2 * i, "%2x", &x) != 1) return 0;
        out[i] = (unsigned char)x;
    }
    return 1;
}

/* vp_twin RESULTS PCS BASEHEX FLIPHEX LIVE(j,j,...|-) COUNT JOBS TIMEOUT */
int main(int argc, char **argv)
{
    if (argc < 9) { fprintf(stderr, "usage: %s results pcs base flip live count jobs timeout\n", argv[0]); return 2; }
    unsigned char base[VP_NE_MAXN] = {0}, flip[VP_NE_MAXN] = {0};
    if (!vp_hex(argv[3], base, VP_NE_N) || !vp_hex(argv[4], flip, VP_NE_N)) return 2;
    int live[8], nlive = 0;
    if (strcmp(argv[5], "-"))
        for (char *t = strtok(argv[5], ","); t && nlive < 8; t = strtok(NULL, ",")) live[nlive++] = atoi(t);
    /* COUNT, or @FILE: the input numbers to run, one per line; slot i is the i-th of them */
    uint64_t count = 0, *list = 0;
    if (argv[6][0] == '@') {
        FILE *lf = fopen(argv[6] + 1, "r");
        if (!lf) return 2;
        unsigned long long x; size_t cap = 0;
        while (fscanf(lf, "%llu", &x) == 1) {
            if (count == cap) { cap = cap ? 2 * cap : 1024; list = realloc(list, cap * sizeof *list); }
            list[count++] = x;
        }
        fclose(lf);
    } else count = strtoull(argv[6], 0, 10);
    vp_list = list;
    vp_load_objs(getenv("VP_NE_OBJECTS"));
    int jobs = atoi(argv[7]);
    unsigned timeout = (unsigned)atoi(argv[8]);
    if (jobs < 1) jobs = 1;
    int fd = open(argv[1], O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd < 0 || ftruncate(fd, (off_t)(count * sizeof(struct vp_slot)))) return 3;
    vp_slots = mmap(0, count * sizeof(struct vp_slot), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    int pfd = open(argv[2], O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (pfd < 0 || ftruncate(pfd, (off_t)(VP_PCS * sizeof(uint64_t)))) return 3;
    vp_pcs = mmap(0, VP_PCS * sizeof(uint64_t), PROT_READ | PROT_WRITE, MAP_SHARED, pfd, 0);
    if (vp_slots == MAP_FAILED || vp_pcs == MAP_FAILED) return 3;
    uint64_t per = (count + (uint64_t)jobs - 1) / (uint64_t)jobs;
    for (int w = 0; w < jobs; w++) {
        uint64_t from = (uint64_t)w * per, to = from + per > count ? count : from + per;
        if (from >= to) break;
        if (fork() == 0) { vp_run_range(from, to, base, live, nlive, flip, timeout); _exit(0); }
    }
    while (wait(0) > 0) { }
    msync(vp_slots, count * sizeof(struct vp_slot), MS_SYNC);
    msync(vp_pcs, VP_PCS * sizeof(uint64_t), MS_SYNC);
    printf("done %llu\n", (unsigned long long)count);
    return 0;
}
