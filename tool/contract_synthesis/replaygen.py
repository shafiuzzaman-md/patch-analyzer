"""replaygen.py -- the concrete two-oracle replay, generated per target.

The declared bound has to be checked against something that shares no code with
it. This generates a native program that runs the vulnerable function twice on the
same input: once with live memory past the declared end, where only the
declaration can notice an overrun, and once with the object placed against a
PROT_NONE page, where the hardware notices instead and the probe is switched off.

The guard run is done twice, with the object at the end of a page and then at the
start of one, so a read before the object is caught as well as a read past it. A
bound is two-sided and checking only one side would licence half of it.
"""
from __future__ import annotations

# The drivers' own I/O: raw system calls, so that a closure's stand-in under a C library name cannot take the driver's reading or answering. Formatted in as {vp_io}.
DRIVER_IO = r'''
/* ---- the driver's own I/O, through raw system calls ----
   A module's closure may define a C library function as a stand-in (fgets, fopen, fclose), and the
   link gives the driver that definition too: a driver reading its inputs with fgets then read nothing and
   answered nothing. The input lines, the answers and the descriptors are handled here with no C library name. */
static __attribute__((unused)) long vp_io_sys(long n, long a, long b, long c)
{ long r; __asm__ volatile ("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c) : "rcx", "r11", "memory"); return r; }
static __attribute__((unused)) long vp_io_fd = 1;                      /* the answers' descriptor */
static __attribute__((unused)) long vp_io_target = 1;                  /* where the buffer goes */
static __attribute__((unused)) char vp_io_rbuf[65536]; static long vp_io_rn, vp_io_rp;
static __attribute__((unused)) char vp_io_wbuf[65536]; static unsigned long vp_io_wn;
/* fgets: at most cap - 1 characters up to and including a newline; 0 at the end of the input */
static __attribute__((unused)) int vp_io_gets(char *buf, unsigned long cap)
{
    unsigned long n = 0;
    if (!cap) return 0;
    while (n + 1 < cap) {
        if (vp_io_rp >= vp_io_rn) {
            vp_io_rn = vp_io_sys(0, 0, (long)vp_io_rbuf, (long)sizeof vp_io_rbuf); vp_io_rp = 0;
            if (vp_io_rn <= 0) { vp_io_rn = 0; break; }
        }
        buf[n++] = vp_io_rbuf[vp_io_rp++];
        if (buf[n - 1] == '\n') break;
    }
    buf[n] = 0;
    return n > 0;
}
static __attribute__((unused)) unsigned long vp_io_len(const char *s) { unsigned long n = 0; while (s[n]) n++; return n; }
static __attribute__((unused)) char *vp_io_chr(char *s, char ch) { for (; *s; s++) if (*s == ch) return s; return 0; }
/* strtok over blanks and tabs */
static __attribute__((unused)) char *vp_io_tok_at;
static __attribute__((unused)) char *vp_io_tok(char *s)
{
    char *p = s ? s : vp_io_tok_at, *t;
    if (!p) return 0;
    while (*p == ' ' || *p == '\t') p++;
    if (!*p) { vp_io_tok_at = 0; return 0; }
    t = p;
    while (*p && *p != ' ' && *p != '\t') p++;
    if (*p) *p++ = 0;
    vp_io_tok_at = p;
    return t;
}
static __attribute__((unused)) void vp_io_flush(void)
{
    unsigned long k = 0;
    while (k < vp_io_wn) {
        long w = vp_io_sys(1, vp_io_target, (long)(vp_io_wbuf + k), (long)(vp_io_wn - k));
        if (w <= 0) break;
        k += (unsigned long)w;
    }
    vp_io_wn = 0;
}
static __attribute__((unused)) void vp_io_to(long fd) { vp_io_flush(); vp_io_target = fd; }
static __attribute__((unused)) void vp_io_c(char ch) { if (vp_io_wn == sizeof vp_io_wbuf) vp_io_flush(); vp_io_wbuf[vp_io_wn++] = ch; }
static __attribute__((unused)) void vp_io_s(const char *s) { while (*s) vp_io_c(*s++); }
static __attribute__((unused)) void vp_io_u(unsigned long long v)
{ char t[24]; int k = 0; do { t[k++] = (char)('0' + v % 10); v /= 10; } while (v); while (k) vp_io_c(t[--k]); }
static __attribute__((unused)) void vp_io_d(long long v)
{ if (v < 0) { vp_io_c('-'); vp_io_u((unsigned long long)(-(v + 1)) + 1ULL); } else vp_io_u((unsigned long long)v); }
static __attribute__((unused)) void vp_io_x(unsigned long long v)
{ char t[17]; int k = 0; do { t[k++] = "0123456789abcdef"[v & 15]; v >>= 4; } while (v); while (k) vp_io_c(t[--k]); }
static __attribute__((unused)) void vp_io_x2(unsigned v) { vp_io_c("0123456789abcdef"[(v >> 4) & 15]); vp_io_c("0123456789abcdef"[v & 15]); }
/* a file of the driver's own, created for writing; -1 where it cannot be */
static __attribute__((unused)) long vp_io_create(const char *path) { return vp_io_sys(2, (long)path, 01 | 0100 | 01000, 0644); }
static __attribute__((unused)) void vp_io_close(long fd) { vp_io_sys(3, fd, 0, 0); }
/* The answers go out on a descriptor of their own, standard output sent to /dev/null: nothing the program prints
   reads as an answer. */
static __attribute__((unused)) int vp_io_open(void)
{
    long fd = vp_io_sys(32, 1, 0, 0), nul;                           /* dup(1) */
    if (fd < 0) return 0;
    vp_io_fd = vp_io_target = fd;
    nul = vp_io_sys(2, (long)"/dev/null", 01, 0);
    if (nul < 0 || vp_io_sys(33, nul, 1, 0) < 0) return 0;          /* dup2(nul, 1) */
    vp_io_close(nul);
    return 1;
}
'''

# C library functions the drivers still call, by name; a module or closure that defines one of them as a
# stand-in would run the driver on it, so the build refuses the name (contract._build_replay_sink)
DRIVER_LIBC = frozenset({"getenv", "sysconf", "mmap", "mprotect", "sigaction", "signal", "fork",
                         "waitpid", "_exit", "sscanf", "snprintf", "strtoul", "strtoull", "atoi",
                         "backtrace"})


def driver_clash(defined):
    """The C library names in `defined` (the module's and harness's definitions) the drivers call."""
    return sorted(set(defined) & DRIVER_LIBC)


def clash_message(names):
    return (f"the module or its closure defines {', '.join(names)}, which the native replay's driver itself "
            f"calls: a stand-in under that name would run the driver as well as the program, so the replay "
            f"cannot be built; give the stand-in a name of its own and redirect the program's calls to it")


TEMPLATE = r'''/* generated by replaygen.py -- do not edit */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <signal.h>
#include <setjmp.h>
#include <sys/mman.h>
#include <unistd.h>
{includes}

{decls}
{vp_io}
void vp_bound_set(const void *, const void *);
void vp_probe_clear_viol(void);
int  vp_probe_viol(int);

static sigjmp_buf vp_jb;
/* set only while a call runs: a fault anywhere else (an exit handler) takes the default action
   instead of jumping into a frame that has returned */
static volatile int vp_jb_live;
static void vp_onsegv(int s) {{ if (!vp_jb_live) {{ signal(s, SIG_DFL); return; }} vp_jb_live = 0; siglongjmp(vp_jb, 1); }}

/* Did the call touch memory outside [buf, buf+n)? Answered by the hardware. */
static int vp_faults(unsigned char *buf, size_t n)
{{
    long long vp_obs = 0;
    (void)vp_obs;
    vp_bound_set(NULL, NULL);            /* the declared bound plays no part here */
    if (sigsetjmp(vp_jb, 1) == 0) {{
        vp_jb_live = 1;
        {guard_call}
        vp_jb_live = 0;
        return 0;
    }}
    return 1;
}}

int main(int argc, char **argv)
{{
    /* The answers go out on a descriptor of their own, so nothing the program prints reads as one. */
    if (!vp_io_open()) return 99;
    size_t span = (argc > 1) ? (size_t)strtoul(argv[1], 0, 10) : 0;
    size_t pg = (size_t)sysconf(_SC_PAGESIZE);

    /* [guard][data][guard]: the object sits against one guard or the other, so a
       read off either end of it faults. */
    unsigned char *region = mmap(NULL, 3 * pg, PROT_READ | PROT_WRITE,
                                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (region == MAP_FAILED) return 99;
    if (mprotect(region, pg, PROT_NONE)) return 99;
    if (mprotect(region + 2 * pg, pg, PROT_NONE)) return 99;
    unsigned char *data = region + pg;

    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = vp_onsegv;
    sa.sa_flags = SA_NODEFER;
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGBUS, &sa, NULL);
    /* a division by zero on an input is that input's fault (off the object), not the driver's end */
    sigaction(SIGFPE, &sa, NULL);

    char line[4096];
    while (vp_io_gets(line, sizeof line)) {{
        size_t l = vp_io_len(line);
        while (l && (line[l-1] == '\n' || line[l-1] == '\r')) line[--l] = 0;
        size_t n = l / 2;
        if (!l || l % 2 || n > pg / 2) {{ vp_io_s("skip\n"); vp_io_flush(); continue; }}
        unsigned char in[2048];
        for (size_t i = 0; i < n && i < sizeof in; i++) {{
            unsigned v;
            sscanf(line + 2 * i, "%2x", &v);
            in[i] = (unsigned char)v;
        }}

        /* oracle 1: the declared bound, with live memory past it */
        static unsigned char slack[4096];
        memcpy(slack, in, n);
        memset(slack + n, 0xAA, 64);
        vp_bound_set(slack, slack + (span ? span : n));
        vp_probe_clear_viol();
        {{
            /* Guarded as well. A function whose scan has no bound runs off the end
               of any buffer it is given, and this oracle deliberately gives it one
               with no guard page. The probe has already recorded the violation by
               then, so surviving the runaway is all that is needed. */
            unsigned char *buf = slack;
            long long vp_obs = 0;
            (void)buf; (void)vp_obs;
            if (sigsetjmp(vp_jb, 1) == 0) {{
                vp_jb_live = 1;
                {declared_call}
                vp_jb_live = 0;
            }}
        }}
        int declared = vp_probe_viol(0);

        /* oracle 2: the hardware, from both sides */
        unsigned char *over = data + pg - n;      /* abuts the trailing guard */
        memcpy(over, in, n);
        int f1 = vp_faults(over, n);
        unsigned char *under = data;              /* abuts the leading guard */
        memcpy(under, in, n);
        int f2 = vp_faults(under, n);

        vp_io_d(declared); vp_io_c(' '); vp_io_d(f1 || f2); vp_io_c('\n');
        vp_io_flush();
    }}
    /* every input answered and flushed: nothing more is touched (exit handlers and stdio run on
       state the inputs may have broken) */
    _exit(0);
}}
'''


def generate(target) -> str:
    inc = "\n".join(f'#include "{h}"' for h in target.headers)
    decls = f"{target.ret} {target.function}_vul({target.decl_params});"
    return TEMPLATE.format(
        includes=inc, decls=decls, vp_io=DRIVER_IO,
        declared_call=target.replay_call.replace("VPBUF", "buf").replace("VPLEN", "n"),
        guard_call=target.replay_call.replace("VPBUF", "buf").replace("VPLEN", "n"))


# ---------------------------------------------------------------- VP_SINK_OBJECT=1
# The harness-shaped replay: the harness's own setup and call run natively from the
# same instrumented IR as the symbolic run, every symbolic object filled from the
# witness. The hardware oracle places the engine's object against a guard page on
# each side; the declared oracle keeps it in ordinary memory and reads the gate.
SINK_TEMPLATE = r'''/* generated by replaygen.py (VP_SINK_OBJECT=1) -- do not edit */
/* _GNU_SOURCE before the first include: glibc latches feature-test macros there (MAP_ANONYMOUS). */
#define _GNU_SOURCE
#include <execinfo.h>
#include <ucontext.h>
#include <errno.h>
#include <sys/wait.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stddef.h>
#include <stdarg.h>
#include <signal.h>
#include <setjmp.h>
#include <sys/mman.h>
#include <unistd.h>
/* an engine-generated unit that links the harness: a callback the module calls
   is the harness's definition (cb/cb.h guards on this) */
#define VP_ENGINE_TU 1
{includes}

{decls}
{vp_io}
#ifndef VP_S
#define VP_S VP_N          /* the sink object is the input unless the engine says otherwise */
#endif
#ifndef VP_IN_OWN
#define VP_IN_OWN 0        /* and the input is part of it unless the engine says otherwise */
#endif
void vp_harness_setup(void);
void vp_module_globals_vul(void);
void vp_module_globals_patched(void);
int  vp_harness_call(void);
void vp_sink_configure(size_t, size_t);
void vp_input_configure(size_t);
void vp_input_within(size_t);
void vp_sink_reset(void);
void vp__sink_set_hooks(void *(*)(size_t), void (*)(unsigned char *, size_t));
void vp_probe_clear_viol(void);
void vp_probe_running(int);
int  vp_probe_viol(int);
long vp_probe_first_off(int);
const void *vp_probe_first_at(int);
unsigned long vp_probe_in_object(int);
unsigned long vp_probe_off_object(int);
int  vp_sink_decl_error(void);
void vp_sink_info(const void **, size_t *, const void **, const void **);
void vp_frontier_arm(void (*)(int, int));
void vp_leave_arm(void (*)(const void *));
void vp_act_arm(void (*)(const void *));

/* the name the harness calls, forwarding to the vulnerable version */
{forwarder}

/* ---- the witness: named objects, filled per input line ---- */
#define VP_MAXOBJ 32
static struct {{ char name[80]; unsigned char *bytes; size_t n; }} vp_objs[VP_MAXOBJ];
static int vp_nobjs;
static const unsigned char *vp_find(const char *name, size_t *n)
{{
    for (int i = 0; i < vp_nobjs; i++)
        if (!strcmp(vp_objs[i].name, name)) {{ *n = vp_objs[i].n; return vp_objs[i].bytes; }}
    *n = 0;
    return 0;
}}

/* A bare input line is the domain laid end to end: the engine's object first, then
   whatever the harness declared symbolic, in the order it declared them. The cursor
   hands each its own bytes, so one line covers the whole domain and a search can vary
   everything the bug needs, not only the engine's object. A witness line names its
   objects instead, and then nothing is taken from here. */
static const unsigned char *vp_bare;
static size_t vp_bare_n, vp_bare_at;
static void vp_bare_set(const unsigned char *b, size_t n)
{{
    vp_bare = b; vp_bare_n = n; vp_bare_at = 0;
}}
/* `n` bytes for the object called `name`: its own, if the line named it; else the next
   of the bare line; else one constant value, so a short line is still deterministic. A
   candidate contract's impact objects (vp_impact, vp_intro_*) past a short line are zero,
   the captured state (extend.py), so the PoC line still reproduces. */
/* an object that took no byte of the line and is not the captured state (vp_impact, vp_intro_*): a symbolic
   value of the harness's own, such as a stub's fresh output, which a concrete run has no value for. An assume
   that is false after one is about that value, not about the input (a stand-in's vp_stub_found). */
static int vp__unvalued;
static void vp_take(unsigned char *p, size_t n, const char *name)
{{
    size_t have = 0;
    const unsigned char *b = name ? vp_find(name, &have) : 0;
    unsigned char fill = (name && (!strcmp(name, "vp_impact") || !strncmp(name, "vp_intro_", 9))) ? 0 : 0xAA;
    if (b) {{
        for (size_t i = 0; i < n; i++) p[i] = i < have ? b[i] : fill;
        return;
    }}
    if (fill && !(vp_bare && vp_bare_at < vp_bare_n)) vp__unvalued = 1;
    for (size_t i = 0; i < n; i++)
        p[i] = (vp_bare && vp_bare_at < vp_bare_n) ? vp_bare[vp_bare_at++] : fill;
}}
static void vp_objs_clear(void)
{{
    for (int i = 0; i < vp_nobjs; i++) (free)(vp_objs[i].bytes);
    vp_nobjs = 0;
}}
static int vp_objs_add(const char *name, const char *hex)
{{
    if (vp_nobjs >= VP_MAXOBJ) return 0;
    size_t l = strlen(hex);
    if (l % 2) return 0;
    unsigned char *b = (malloc)(l / 2 + 1);
    for (size_t i = 0; i < l / 2; i++) {{
        unsigned v;
        if (sscanf(hex + 2 * i, "%2x", &v) != 1) {{ (free)(b); return 0; }}
        b[i] = (unsigned char)v;
    }}
    snprintf(vp_objs[vp_nobjs].name, sizeof vp_objs[vp_nobjs].name, "%s", name);
    vp_objs[vp_nobjs].bytes = b;
    vp_objs[vp_nobjs].n = l / 2;
    vp_nobjs++;
    return 1;
}}

/* ---- the symbolic intrinsics, inert or witness-fed ---- */
void klee_make_symbolic(void *p, size_t n, const char *name)
{{
    vp_take((unsigned char *)p, n, name);
}}
void vp_make_symbolic(void *p, size_t n, const char *name) {{ klee_make_symbolic(p, n, name); }}
/* An assume that is false on this input excludes it from the domain: the
   symbolic run never explores it, so nothing measured on it is a claim the
   contract makes. Reported per input, never treated as a normal run. */
static int vp__excluded, vp__assumes;
static int vp__past_assume;            /* VP_RUN_PAST_ASSUME: an excluded input is run all the same */
/* 2 where the first false assume came after an unvalued object (vp_take) */
void klee_assume(uintptr_t c) {{ vp__assumes++; if (!c && !vp__excluded) vp__excluded = vp__unvalued ? 2 : 1; }}
int klee_range(int begin, int end, const char *name)
{{
    size_t have; const unsigned char *b = vp_find(name, &have);
    (void)end;
    if (b && have >= sizeof(int)) {{ int v; memcpy(&v, b, sizeof v); return v; }}
    return begin;
}}
int klee_int(const char *name) {{ return klee_range(0, 0, name); }}
void klee_silent_exit(int status) {{ exit(status); }}
void klee_abort(void) {{ abort(); }}
/* the runtime's reason goes to stderr before the abort, so the replay's failure names it (an abort with
   nothing on stderr was read as a heap check) */
void klee_report_error(const char *f, int l, const char *m, const char *s)
{{ (void)s; fprintf(stderr, "klee_report_error %s:%d: %s\n", f ? f : "?", l, m ? m : ""); fflush(stderr); abort(); }}
size_t klee_get_obj_size(void *p) {{ (void)p; return 0; }}
void klee_print_expr(const char *m, ...) {{ (void)m; }}
/* Natively every byte is concrete, so the answer here is meaningless and the
   engine's pin check (wrapper.py) never runs in this program: it is only linked
   under KLEE. Returning 1 keeps a harness that asks from misreading the replay. */
unsigned klee_is_symbolic(uintptr_t n) {{ (void)n; return 1; }}
void klee_warning(const char *m) {{ (void)m; }}
void klee_warning_once(const char *m) {{ (void)m; }}
void klee_prefer_cex(void *o, uintptr_t c) {{ (void)o; (void)c; }}
void klee_posix_prefer_cex(void *o, uintptr_t c) {{ (void)o; (void)c; }}
void klee_mark_global(void *o) {{ (void)o; }}
void klee_check_memory_access(const void *a, size_t n) {{ (void)a; (void)n; }}
void klee_set_forking(unsigned e) {{ (void)e; }}
void klee_stack_trace(void) {{ }}
void klee_open_merge(void) {{ }}
void klee_close_merge(void) {{ }}
void klee_define_fixed_object(void *a, size_t n) {{ (void)a; (void)n; }}

/* ---- where the engine's object lives, and what it holds ---- */
static unsigned char *vp_data;          /* the readable region between two guards */
static size_t vp_pg, vp_span;           /* the page size, and the region's whole pages */
#ifndef VP_GUARD_SPAN
#define VP_GUARD_SPAN (64UL << 20)      /* each guard's reach, before and after the object */
#endif
static size_t vp_gd;                    /* each guard span, in whole pages */
static unsigned char vp_plain[(size_t)VP_S + 2 * VP_RZ + 16]; /* oracle 1: ordinary memory */
static int vp_mode;                     /* 0 plain, 1 trailing guard, 2 leading guard */
/* The allocation is [redzone][object][redzone]. The sink object is the one the
   report says the access went past, so it is the one placed against a guard page:
   its end abuts the trailing guard in mode 1, its start the leading guard in mode 2,
   and the redzone on that side lies in the guard page and is never written. The
   input, where it is an object of its own, is ordinary memory: a read that runs off
   it is not the reported bug and must not be caught by the hardware here.
   vp_engine_object counts the engine's calls, so the first is the sink object's and
   the second the input's, which is the order vp_probes.c makes them in. */
static int vp_engine_object;
static unsigned char vp_in_plain[(size_t)VP_N + 2 * VP_RZ + 16];  /* the input, where it is its own object */
static void *vp_place(size_t size)
{{
    if (vp_engine_object++ > 0) return vp_in_plain;           /* the input */
    if (vp_mode == 1) return vp_data + vp_span - (VP_RZ + VP_S);
    if (vp_mode == 2) return vp_data - VP_RZ;
    /* libc's, never a macro the program's closure makes of malloc (a recorded callee then) */
    if (vp_mode == 3) return (malloc)(size);                  /* the sanitizer's heap object */
    return vp_plain;
}}
static void vp_fill(unsigned char *p, size_t size)
{{
    size_t have, off = 0;
    const unsigned char *b = vp_find("vp_input", &have);      /* the input, named */
    /* A bare line carries the domain bytes alone, so they land after the redzone. A
       witness names the object the symbolic run made, redzones and all, and is copied
       as it stands: reading it at an offset would shift the input by a redzone. */
    if (b) off = (vp_bare && b == vp_bare) ? VP_RZ : 0;
    else b = vp_find("vp_sink", &have);                       /* a witness: the whole object */
    /* a bare line: the object takes the first of it, the harness's own the rest */
    if (b && vp_bare && b == vp_bare)
        vp_bare_at = VP_N < vp_bare_n ? VP_N : vp_bare_n;
    /* Where the input is memory of its own the sink object holds no input, so it is
       left as the caller would leave it. The input is filled wherever it lives. */
#if VP_IN_OWN
    if (p != vp_in_plain) {{
        /* only where the placement leaves memory: in mode 1 the object ends at the
           guard page, so the trailing redzone is not there to be written */
        size_t z0 = (vp_mode == 2) ? VP_RZ : 0, z1 = (vp_mode == 1) ? VP_RZ + VP_S : size;
        for (size_t i = z0; i < z1; i++) p[i] = 0;
        return;
    }}
#endif
    size_t lo = (vp_mode == 2) ? VP_RZ : 0, lim = (vp_mode == 1) ? VP_RZ + VP_N : size;
    for (size_t i = lo; i < lim; i++)
        p[i] = (b && i >= off && i - off < have) ? b[i - off] : 0xAA;
#if VP_S != VP_N && !VP_IN_OWN
    /* the input is the object's first VP_N bytes and the rest of it is zero, as the
       symbolic run pins it; in mode 1 the object ends at the guard page, so the
       trailing redzone is not there to be written */
    {{
        for (size_t i = (size_t)VP_RZ + VP_N; i < (size_t)VP_RZ + VP_S; i++) p[i] = 0;
    }}
#endif
}}

static sigjmp_buf vp_jb;
/* Where the hardware faulted: the frames at the fault, for the engine to read the
   line of the read against the report's, and the fault address, for whether the fault is
   at the target object (on one of its guard pages) or in off-criteria code elsewhere. */
static void *vp_fault_bt[32]; static int vp_fault_n, vp_bt_n; static void *vp_bt[32];
static volatile void *vp_seg_addr;      /* si->si_addr of the most recent fault */
static unsigned long vp_seg_pc;          /* the faulting instruction, where the signal context gave one */
static int vp_seg_pc_known;
static unsigned long vp_fault_pc; static int vp_fault_pc_known;
static unsigned long vp_fault_addr;     /* the fault address of the run that faulted */
static volatile int vp_jb_live;          /* set only while the call runs */
static sigjmp_buf vp_bt_jb;
static volatile int vp_bt_live;          /* set only while the frames are read */
/* The frames at a fault; none where F overwrote its stack and the unwinder faults on it. */
static void vp_frames(void)
{{
    vp_bt_n = 0; vp_seg_pc_known = 0;
    if (sigsetjmp(vp_bt_jb, 1) == 0) {{ vp_bt_live = 1; vp_bt_n = backtrace(vp_bt, 32); }}
    vp_bt_live = 0;
}}
/* The frames at a hardware fault, from its signal context. backtrace() stops at the signal frame when the
   faulting instruction lies where the unwinder has no record, a call through a null function pointer above all
   (br->read_callback, a word the carve left null); the frames are then the return address that call
   pushed and the frame-pointer chain above it (-O0 keeps frame pointers), read under backtrace()'s own guard. */
static void vp_frames_at(void *ctx)
{{
    vp_frames();
#if defined(__x86_64__)
    ucontext_t *uc = (ucontext_t *)ctx;
    unsigned long pc, sp, bp; int n = 0;
    if (!uc) return;
    pc = (unsigned long)uc->uc_mcontext.gregs[REG_RIP];
    sp = (unsigned long)uc->uc_mcontext.gregs[REG_RSP];
    bp = (unsigned long)uc->uc_mcontext.gregs[REG_RBP];
    vp_seg_pc = pc; vp_seg_pc_known = 1;
    if (pc >= 4096) return;
    if (sigsetjmp(vp_bt_jb, 1) == 0) {{
        vp_bt_live = 1;
        vp_bt[n++] = (void *)pc;
        vp_bt[n++] = *(void **)sp;
        while (n < 32 && bp && !(bp & 7)) {{
            void *ret = *(void **)(bp + 8), *up = *(void **)bp;
            if (!ret) break;
            vp_bt[n++] = ret;
            if ((unsigned long)up <= bp) break;
            bp = (unsigned long)up;
        }}
    }}
    vp_bt_live = 0;
    vp_bt_n = n;
#else
    (void)ctx;
#endif
}}
static void vp_onsegv(int s, siginfo_t *si, void *ctx)
{{
    if (vp_bt_live) {{ vp_bt_live = 0; siglongjmp(vp_bt_jb, 1); }}
    /* a fault outside the call (an exit handler) takes the default action instead of jumping
       into a frame that has returned */
    if (!vp_jb_live) {{ signal(s, SIG_DFL); return; }}
    vp_jb_live = 0;
    vp_seg_addr = si ? si->si_addr : (void *)0;
    vp_frames_at(ctx);
    siglongjmp(vp_jb, 1);
}}
/* F called a callee the PoC run never reached (stubs.redirect_frontier): the run ends there,
   cleanly, as it ends in the symbolic run */
static void vp_onfrontier(int variant, int id)
{{
    (void)variant; (void)id;
    if (!vp_jb_live) return;
    vp_jb_live = 0;
    siglongjmp(vp_jb, 2);
}}
#ifndef VP_ASAN
/* An access based on the engine's object that leaves its allocation ends the path under KLEE, never
   performed (vp_probes.c: vp__violation). Here it ends the run where nothing answers for it: always in
   the plain run, whose object lies in the driver's own memory, and in a guard run off the object's
   mapping and guard spans, as a fault off the object (a memmove of 2^64-32 bytes ran
   down from the plain object through vp_jb and the GOT, and the replay died with every later answer),
   or in the span's own memory off the allocation, with no fault: the other placement's guard answers
   (blcount[523]++ landed there, the run went on and wrote into the driver's frames). */
static void vp_onleave(const void *a)
{{
    if (!vp_jb_live) return;
    if (vp_mode == 1 || vp_mode == 2) {{
        unsigned long x = (unsigned long)a, d = (unsigned long)vp_data;
        if (x >= d - vp_gd && x < d + vp_span + vp_gd) {{
            const void *o, *b, *e; size_t n;
            unsigned long lo, hi;
            vp_sink_info(&o, &n, &b, &e);
            lo = (unsigned long)o; hi = lo + n;
            /* in a guard span, or from inside the allocation into the guard at its end: the guard answers */
            if (!o || x < d || x >= d + vp_span || (x >= lo && x < hi && hi >= d + vp_span)) return;
            vp_jb_live = 0;
            siglongjmp(vp_jb, 3);
        }}
        vp_jb_live = 0;
        vp_seg_addr = (void *)a;
        vp_frames();
        siglongjmp(vp_jb, 1);
    }}
    vp_jb_live = 0;
    siglongjmp(vp_jb, 3);
}}
/* A deeper activation's object (vp_sink_local_push) lies in no placement, so no guard answers for it. An
   access that fails M there is answered as the same access on the engine's object, at `t`, would be: a
   fault in a guard span or off the mapping, performed in a redzone that is memory, ended elsewhere. */
static void vp_onact(const void *t)
{{
    unsigned long x = (unsigned long)t, d = (unsigned long)vp_data, lo;
    const void *o, *b, *e; size_t n;
    if (!vp_jb_live) return;
    if ((vp_mode == 1 || vp_mode == 2) && (x < d || x >= d + vp_span)) {{
        vp_jb_live = 0;
        vp_seg_addr = (void *)t;
        vp_frames();
        siglongjmp(vp_jb, 1);
    }}
    vp_sink_info(&o, &n, &b, &e);
    lo = (unsigned long)o;
    if (o && x >= lo && x < lo + n) return;
    vp_jb_live = 0;
    siglongjmp(vp_jb, 3);
}}
#endif

#ifdef VP_ASAN
void __asan_poison_memory_region(void const volatile *, size_t);
#endif
/* One setup and one call with the object placed per `mode`. Returns 1 on a fault. */
static int vp_run(int mode)
{{
    vp_mode = mode;
    vp_bt_n = 0;
    vp_engine_object = 0;
    vp_sink_reset();
    /* Reconfigured every run: the previous run's overflow may have overwritten the engine's state. */
    vp_sink_configure(VP_S, VP_RZ);
#if VP_IN_OWN
    vp_input_configure(VP_N);
#elif VP_S != VP_N
    vp_input_within(VP_N);
#endif
    vp_module_globals_vul();           /* back to the program's initial globals */
    vp_module_globals_patched();
    vp_harness_setup();
    if (vp_sink_decl_error()) {{
        fprintf(stderr, "declaration error %d in setup\n", vp_sink_decl_error());
        exit(3);
    }}
    /* an input a klee_assume in the setup excludes is outside the domain: KLEE drops it before
       the call, so it is not run (its far access would corrupt the replay's own heap) */
    if (vp__excluded && !vp__past_assume) return 0;
#ifdef VP_ASAN
    /* The object's padding, writable while the harness fills the object, is poisoned before
       the call, so an access past the object is the sanitizer's report and the padding never hides it. */
    if (vp_mode == 3) {{
        const void *o, *b, *e; size_t n;
        vp_sink_info(&o, &n, &b, &e);
        if (o && b && e) {{
            __asan_poison_memory_region(o, (size_t)((const char *)b - (const char *)o));
            __asan_poison_memory_region(e, (size_t)((const char *)o + n - (const char *)e));
        }}
    }}
#endif
    vp_probe_clear_viol();
    int jumped = sigsetjmp(vp_jb, 1);
    if (jumped == 0) {{
        vp_jb_live = 1;
        vp_probe_running(0);           /* the harness's callbacks check as the vulnerable version */
        vp_harness_call();
        vp_jb_live = 0;
        vp_probe_running(-1);
        return 0;
    }}
    vp_probe_running(-1);
    return jumped == 2 || jumped == 3 ? 0 : 1;   /* 2: the frontier ended the run, 3: the plain run's stop */
}}

#ifdef VP_ASAN
/* The harness validation: the reported input once, the target object a heap object of its
   exact size, under the sanitizer that produced the report. The sanitizer's report goes to
   stderr; whether M failed goes out before the process dies, and after a clean run. */
void __sanitizer_set_death_callback(void (*)(void));
static void vp_on_death(void)
{{
    const void *o, *b, *e; size_t n;
    vp_sink_info(&o, &n, &b, &e);
    vp_io_s("M "); vp_io_d(vp_probe_viol(0)); vp_io_c('\n');
    if (vp_probe_viol(0) && b)       /* the access M first failed on, for a fault the sanitizer names by address */
        {{ vp_io_s("M_AT 0x"); vp_io_x((unsigned long)vp_probe_first_at(0)); vp_io_c('\n'); }}
    vp_io_flush();
}}
int main(void)
{{
    if (!vp_io_open()) return 99;
    __sanitizer_set_death_callback(vp_on_death);
    vp__sink_set_hooks(vp_place, vp_fill);
    vp_frontier_arm(vp_onfrontier);
    static char line[4 * ((size_t)VP_S + 2 * VP_RZ) + 4 * (size_t)VP_N + 65536];
    if (!vp_io_gets(line, sizeof line)) return 99;
    size_t l = vp_io_len(line);
    while (l && (line[l-1] == '\n' || line[l-1] == '\r')) line[--l] = 0;
    int bare = 0;
    for (char *tok = vp_io_tok(line); tok; tok = vp_io_tok(0)) {{
        char *eq = vp_io_chr(tok, '=');
        if (eq) {{ *eq = 0; if (!vp_objs_add(tok, eq + 1)) return 99; }}
        else     {{ if (!vp_objs_add("vp_input", tok)) return 99; bare = 1; }}
    }}
    if (bare) {{
        size_t bn = 0;
        const unsigned char *bb = vp_find("vp_input", &bn);
        vp_bare_set(bb, bn);
    }}
    vp_run(3);
    vp_io_s("M "); vp_io_d(vp_probe_viol(0)); vp_io_s("\nclean\n");
    vp_io_flush();
    return 0;
}}
#else
/* the harness's record of replayed calls answered with another call's result (materialize.rr_arg_check), where it
   has one */
extern unsigned vp_rr_mm_n __attribute__((weak));
extern unsigned long long vp_rr_mm[8][5] __attribute__((weak));
/* One run's outcome, on a page shared with the child the run is made in. */
struct vp_res {{
    int done, fault, viol, excluded, assumes, unvalued, bt_n, pc_known;
    long first;
    unsigned long in_obj, off_obj, addr, pc;
    void *bt[32];
    unsigned mm_n;
    unsigned long long mm[8][5];
}};
static struct vp_res *vp_res;
static int vp_apart;                   /* VP_RUN_APART: each run in a child */
/* vp_run, in a child under VP_RUN_APART: an access M's check does not see runs on over the driver's own
   memory, and what it breaks there ends with the child (a copy in a callee wrote past a 6-byte
   block and the driver died in malloc with every later answer). A child that dies answers nothing. */
static int vp_run_apart(int mode)
{{
    memset(vp_res, 0, sizeof *vp_res);
    vp_res->first = -1;
    pid_t kid = vp_apart ? fork() : -1;
    if (kid > 0) {{
        int st;
        while (waitpid(kid, &st, 0) < 0 && errno == EINTR) ;
        if (vp_res->done) {{
            vp__excluded = vp_res->excluded; vp__assumes = vp_res->assumes; vp__unvalued = vp_res->unvalued;
        }}
        return vp_res->fault;
    }}
    int f = vp_run(mode);
    vp_res->fault = f;
    vp_res->viol = vp_probe_viol(0);
    vp_res->first = vp_probe_first_off(0);
    vp_res->in_obj = vp_probe_in_object(0); vp_res->off_obj = vp_probe_off_object(0);
    vp_res->addr = (unsigned long)vp_seg_addr;
    vp_res->pc = vp_seg_pc; vp_res->pc_known = vp_seg_pc_known;
    vp_res->bt_n = vp_bt_n; memcpy(vp_res->bt, vp_bt, sizeof vp_bt);
    vp_res->excluded = vp__excluded; vp_res->assumes = vp__assumes; vp_res->unvalued = vp__unvalued;
    if (&vp_rr_mm_n) {{
        vp_res->mm_n = vp_rr_mm_n;
        memcpy(vp_res->mm, vp_rr_mm, sizeof vp_res->mm);
    }}
    vp_res->done = 1;
    if (kid == 0) _exit(0);
    return f;                          /* no child: the run was made here */
}}
int main(void)
{{
    /* The answers go out on a descriptor of their own, so nothing the program prints reads as one. */
    if (!vp_io_open()) return 99;
    vp_pg = (size_t)sysconf(_SC_PAGESIZE);
    /* each input's replayed calls with an argument their recording does not have (materialize.rr_arg_check) */
    const char *vp_mm_path = getenv("VP_RR_MM_OUT");
    long vp_mm_fd = vp_mm_path ? vp_io_create(vp_mm_path) : -1;
    unsigned long vp_line_no = 0;
    /* The readable region is as many whole pages as the allocation needs; the input has its own buffer. */
    vp_span = (((size_t)VP_S + 2 * VP_RZ + vp_pg - 1) / vp_pg) * vp_pg;
    if (!vp_span) vp_span = vp_pg;
    /* The guards are spans, not single pages: a loop that advances its pointer from the object, stores it
       and loads it again, lands its first access past the object well beyond one page (rows of pixel data,
       an internal pointer), where the probe no longer knows the access was based on the object. Nothing else
       is mapped in a guard span, so a fault there is the object's. Reserved, never touched: it costs no memory. */
    vp_gd = (((size_t)VP_GUARD_SPAN + vp_pg - 1) / vp_pg) * vp_pg;
    if (vp_gd < vp_pg) vp_gd = vp_pg;
    unsigned char *region = mmap(NULL, vp_span + 2 * vp_gd, PROT_NONE,
                                 MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (region == MAP_FAILED) return 99;
    if (mprotect(region + vp_gd, vp_span, PROT_READ | PROT_WRITE)) return 99;
    vp_data = region + vp_gd;
    vp_res = mmap(NULL, sizeof *vp_res, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (vp_res == MAP_FAILED) return 99;
    vp_apart = getenv("VP_RUN_APART") != NULL;
    vp__past_assume = getenv("VP_RUN_PAST_ASSUME") != NULL;

    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = vp_onsegv;
    sa.sa_flags = SA_NODEFER | SA_SIGINFO;
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGBUS, &sa, NULL);
    /* a division by zero on an input is that input's fault (off the object), not the driver's end */
    sigaction(SIGFPE, &sa, NULL);

    vp_sink_configure(VP_S, VP_RZ);
#if VP_IN_OWN
    vp_input_configure(VP_N);          /* the input is its own object */
#elif VP_S != VP_N
    vp_input_within(VP_N);             /* the input is the object's first VP_N bytes */
#endif
    vp__sink_set_hooks(vp_place, vp_fill);
    vp_frontier_arm(vp_onfrontier);
    vp_leave_arm(vp_onleave);
    vp_act_arm(vp_onact);

    /* One input per line: `hex` for the declared input bytes of the engine's object
       (the redzones are then 0xAA), or `name=hex` tokens for every object a witness
       names, `vp_sink` among them. */
    /* A witness line holds every object in hex, twice its size; the buffer is sized from the object. */
    static char line[4 * ((size_t)VP_S + 2 * VP_RZ) + 4 * (size_t)VP_N + 65536];
    while (vp_io_gets(line, sizeof line)) {{
        size_t l = vp_io_len(line);
        vp_line_no++;
        while (l && (line[l-1] == '\n' || line[l-1] == '\r')) line[--l] = 0;
        if (!l) {{ vp_io_s("skip\n"); vp_io_flush(); continue; }}
        vp_objs_clear();
        vp_bare_set(0, 0);
        int ok = 1, bare = 0;
        for (char *tok = vp_io_tok(line); tok; tok = vp_io_tok(0)) {{
            char *eq = vp_io_chr(tok, '=');
            if (eq) {{ *eq = 0; ok &= vp_objs_add(tok, eq + 1); }}
            else     {{ ok &= vp_objs_add("vp_input", tok); bare = 1; }}
        }}
        if (!ok) {{ vp_io_s("skip\n"); vp_io_flush(); continue; }}
        /* one unnamed field is the domain end to end; each object takes its own bytes */
        if (bare) {{
            size_t bn = 0;
            const unsigned char *bb = vp_find("vp_input", &bn);
            vp_bare_set(bb, bn);
        }}
        vp__excluded = vp__assumes = vp__unvalued = 0;
        if (&vp_rr_mm_n) vp_rr_mm_n = 0;

        /* oracle 1: the declared bound, with live memory past it */
        vp_run_apart(0);
        if (vp_mm_fd >= 0 && vp_res->mm_n) {{
            vp_io_to(vp_mm_fd);
            for (unsigned i = 0; i < vp_res->mm_n && i < 8; i++) {{
                vp_io_u(vp_line_no);
                for (int j = 0; j < 5; j++) {{ vp_io_c(' '); vp_io_u(vp_res->mm[i][j]); }}
                vp_io_c('\n');
            }}
            vp_io_to(vp_io_fd);
        }}
        int declared = vp_res->viol;
        long first = vp_res->first;
        unsigned long in_obj = vp_res->in_obj, off_obj = vp_res->off_obj;

        /* oracle 2: the hardware, the engine's object against each guard in turn */
        vp_fault_addr = 0; vp_fault_pc_known = 0;
        int f1 = vp_run_apart(1);
        if (f1) {{ vp_fault_n = vp_res->bt_n; memcpy(vp_fault_bt, vp_res->bt, sizeof vp_fault_bt);
                   vp_fault_addr = vp_res->addr; vp_fault_pc = vp_res->pc; vp_fault_pc_known = vp_res->pc_known; }}
        int f2 = vp_run_apart(2);
        if (f2 && !f1) {{ vp_fault_n = vp_res->bt_n; memcpy(vp_fault_bt, vp_res->bt, sizeof vp_fault_bt);
                          vp_fault_addr = vp_res->addr; vp_fault_pc = vp_res->pc; vp_fault_pc_known = vp_res->pc_known; }}

        /* Whether the fault is at the target object: its address lands on one of the two
           guard spans the object is placed against ([vp_data-vp_gd, vp_data) in mode 2,
           [vp_data+vp_span, vp_data+vp_span+vp_gd) in mode 1). A fault elsewhere is in
           off-criteria code reached through a null-frontier word, an environment boundary
           the checker M does not score, not a missed violation at the object. */
        unsigned long vp_d = (unsigned long)vp_data, fa = vp_fault_addr;
        int at_obj = (f1 || f2) && (
            (fa >= vp_d - vp_gd && fa < vp_d) ||
            (fa >= vp_d + vp_span && fa < vp_d + vp_span + vp_gd));

        /* then: whether a klee_assume in the harness was false on this input (it is then
           outside the domain), how many were evaluated, whether the fault is at the target
           object, and the frames at the fault */
        vp_io_d(declared); vp_io_c(' '); vp_io_d(f1 || f2); vp_io_c(' '); vp_io_d(first); vp_io_c(' ');
        vp_io_u(in_obj); vp_io_c(' '); vp_io_u(off_obj); vp_io_c(' '); vp_io_d(vp__excluded); vp_io_c(' ');
        vp_io_d(vp__assumes); vp_io_c(' '); vp_io_d(at_obj);
        if (f1 || f2) {{
            vp_io_s(" bt=");
            for (int i = 0; i < vp_fault_n; i++) {{ if (i) vp_io_c(','); vp_io_x((unsigned long)vp_fault_bt[i]); }}
            /* the faulting instruction and the fault address: a call through a null function pointer has pc 0 */
            if (vp_fault_pc_known) {{ vp_io_s(" pc="); vp_io_x(vp_fault_pc); }}
            vp_io_s(" fa="); vp_io_x(fa);
        }}
        vp_io_c('\n');
        vp_io_flush();
    }}
    /* every input answered and flushed: nothing more is touched (exit handlers and stdio run on
       state the inputs may have broken) */
    _exit(0);
}}
#endif
'''


def generate_sink(target, untyped=False) -> str:
    """`untyped`: no project headers and no signature, for a build that failed in replay.c itself
    (a type only the harness's headers declare, or a definition the headers' closure.h repeats)."""
    fn = target.function
    if untyped:
        return SINK_TEMPLATE.format(includes="", decls="", forwarder=untyped_forwarder(fn), vp_io=DRIVER_IO)
    inc = "\n".join(f'#include "{h}"' for h in target.headers)
    forward = "" if " ".join(target.ret.split()) == "void" else "return"
    return SINK_TEMPLATE.format(
        includes=inc, decls=f"{target.ret} {fn}_vul({target.decl_params});", vp_io=DRIVER_IO,
        forwarder=f"{target.ret} {fn}({target.decl_params}) {{ {forward} {fn}_vul({target.call_args}); }}")


def untyped_forwarder(fn) -> str:
    """F as a jump to F_vul: the arguments and the result stay where the caller put them."""
    return (f'__asm__(".text\\n.globl {fn}\\n.type {fn},@function\\n{fn}:\\n'
            f'\\tjmp {fn}_vul\\n.size {fn},.-{fn}\\n");')


# ---------------------------------------------------------------- admission
# Runs the harness's setup and call natively for every input of the domain with the
# function under test stubbed, and reports the inputs on which a klee_assume was
# false; those are excluded from the domain. The input object is found by address
# (the symbolic object holding the declared base); other symbolic objects are
# zero-filled, and a harness that constrains one is refused (DOMAIN_NOT_COUNTED).
ADMIT_TEMPLATE = r"""/* generated by replaygen.py (admission) -- do not edit */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stddef.h>
#include <stdarg.h>
#include <unistd.h>
{includes}
{vp_io}
void vp_harness_setup(void);
void vp_module_globals_vul(void);
void vp_module_globals_patched(void);
int  vp_harness_call(void);
void vp_sink_info(const void **, size_t *, const void **, const void **);

/* the function under test, never run: the call is made so that an assume placed
   in vp_harness_call before it is seen, and it returns at once */
{stub}

static const unsigned char *vp__in;
static size_t vp__n;
static long   vp__off = -1;               /* base's offset inside the input object */
static char   vp__inname[80];
static int    vp__probe;                  /* the learning pass: record objects */
#define VP_MAXOBJ 32
static struct {{ const void *p; size_t n; char name[80]; }} vp__objs[VP_MAXOBJ];
static int vp__nobjs, vp__excluded, vp__assumes;
static uintptr_t vp__ex_at;              /* the first false assume's return address */

void klee_make_symbolic(void *p, size_t n, const char *name)
{{
    memset(p, 0, n);
    if (vp__probe) {{
        if (vp__nobjs < VP_MAXOBJ) {{
            vp__objs[vp__nobjs].p = p; vp__objs[vp__nobjs].n = n;
            snprintf(vp__objs[vp__nobjs].name, sizeof vp__objs[0].name, "%s", name ? name : "");
            vp__nobjs++;
        }}
        return;
    }}
    if (name && vp__off >= 0 && !strcmp(name, vp__inname) && (size_t)vp__off < n) {{
        size_t k = vp__n;
        if ((size_t)vp__off + k > n) k = n - (size_t)vp__off;
        memcpy((unsigned char *)p + vp__off, vp__in, k);
    }}
}}
void vp_make_symbolic(void *p, size_t n, const char *name) {{ klee_make_symbolic(p, n, name); }}
void klee_assume(uintptr_t c) {{ vp__assumes++; if (!c && !vp__excluded) {{ vp__excluded = 1; vp__ex_at = (uintptr_t)__builtin_return_address(0); }} }}
int klee_range(int begin, int end, const char *name) {{ (void)end; (void)name; return begin; }}
int klee_int(const char *name) {{ (void)name; return 0; }}
void klee_silent_exit(int status) {{ exit(status); }}
void klee_abort(void) {{ abort(); }}
/* the runtime's reason goes to stderr before the abort, so the replay's failure names it (an abort with
   nothing on stderr was read as a heap check) */
void klee_report_error(const char *f, int l, const char *m, const char *s)
{{ (void)s; fprintf(stderr, "klee_report_error %s:%d: %s\n", f ? f : "?", l, m ? m : ""); fflush(stderr); abort(); }}
size_t klee_get_obj_size(void *p) {{ (void)p; return 0; }}
void klee_print_expr(const char *m, ...) {{ (void)m; }}
unsigned klee_is_symbolic(uintptr_t n) {{ (void)n; return 1; }}
void klee_warning(const char *m) {{ (void)m; }}
void klee_warning_once(const char *m) {{ (void)m; }}
void klee_prefer_cex(void *o, uintptr_t c) {{ (void)o; (void)c; }}
void klee_posix_prefer_cex(void *o, uintptr_t c) {{ (void)o; (void)c; }}
void klee_mark_global(void *o) {{ (void)o; }}
void klee_check_memory_access(const void *a, size_t n) {{ (void)a; (void)n; }}
void klee_set_forking(unsigned e) {{ (void)e; }}
void klee_stack_trace(void) {{ }}
void klee_open_merge(void) {{ }}
void klee_close_merge(void) {{ }}
void klee_define_fixed_object(void *a, size_t n) {{ (void)a; (void)n; }}

/* One input through setup and call. Returns 1 if an assume excluded it. */
static int vp_admit(const unsigned char *in, size_t n)
{{
    vp__in = in; vp__n = n;
    vp__excluded = 0; vp__ex_at = 0;
    vp_module_globals_vul();           /* back to the program's initial globals */
    vp_module_globals_patched();
    vp_harness_setup();
    vp_harness_call();
    return vp__excluded;
}}

int main(int argc, char **argv)
{{
    /* The answers go out on a descriptor of their own, so nothing the harness prints reads as one. */
    if (!vp_io_open()) return 99;
    /* the learning pass: which symbolic object holds the declared base */
    vp__probe = 1;
    vp_module_globals_vul();           /* back to the program's initial globals */
    vp_module_globals_patched();
    vp_harness_setup();
    vp__probe = 0;
    {{
        const void *obj, *base, *end; size_t size;
        vp_sink_info(&obj, &size, &base, &end);
        for (int i = 0; i < vp__nobjs; i++) {{
            const unsigned char *p = (const unsigned char *)vp__objs[i].p;
            const unsigned char *b = (const unsigned char *)base;
            if (b && b >= p && b < p + vp__objs[i].n) {{
                vp__off = (long)(b - p);
                snprintf(vp__inname, sizeof vp__inname, "%s", vp__objs[i].name);
            }}
        }}
    }}
    int others = vp__nobjs - (vp__off >= 0 ? 1 : 0);

    /* "-": one hex input per line, answered with `excluded assumes` */
    if (argc > 1 && argv[1][0] == '-') {{
        char line[4096];
        while (vp_io_gets(line, sizeof line)) {{
            size_t l = vp_io_len(line);
            while (l && (line[l-1] == '\n' || line[l-1] == '\r')) line[--l] = 0;
            if (!l || l % 2) {{ vp_io_s("skip\n"); vp_io_flush(); continue; }}
            unsigned char in[2048];
            size_t n = l / 2;
            for (size_t i = 0; i < n && i < sizeof in; i++) {{
                unsigned v; sscanf(line + 2 * i, "%2x", &v); in[i] = (unsigned char)v;
            }}
            vp__assumes = 0;
            int ex = vp_admit(in, n);
            vp_io_d(ex); vp_io_c(' '); vp_io_d(vp__assumes); vp_io_c(' '); vp_io_d(others); vp_io_c(' ');
            vp_io_d(vp__off); vp_io_c('\n');
            /* VP_ADMIT_WHY: which assume excluded it, as a line the answer parser skips */
            if (ex && getenv("VP_ADMIT_WHY")) {{ vp_io_s("at "); vp_io_x((unsigned long)vp__ex_at); vp_io_c('\n'); }}
            vp_io_flush();
        }}
        return 0;
    }}

    /* `N outfile [cap]`: every N-byte input; the excluded ones are listed */
    if (argc < 3) return 2;
    int N = atoi(argv[1]);
    unsigned long long cap = (argc > 3) ? strtoull(argv[3], 0, 10) : (1ULL << 20);
    long out = vp_io_create(argv[2]);
    if (out < 0 || N < 1 || N > 4) return 2;
    vp_io_to(out);
    unsigned long long domain = 1, excluded = 0, listed = 0;
    for (int i = 0; i < N; i++) domain *= 256ULL;
    vp__assumes = 0;
    for (unsigned long long v = 0; v < domain; v++) {{
        unsigned char in[8];
        unsigned long long t = v;
        for (int i = 0; i < N; i++) {{ in[i] = (unsigned char)(t & 0xFF); t >>= 8; }}
        if (vp_admit(in, (size_t)N)) {{
            excluded++;
            if (listed < cap) {{
                for (int i = 0; i < N; i++) vp_io_x2(in[i]);
                vp_io_c('\n');
                listed++;
            }}
        }}
    }}
    vp_io_to(vp_io_fd); vp_io_close(out);
    vp_io_s("excluded="); vp_io_u(excluded); vp_io_s(" listed="); vp_io_u(listed); vp_io_s(" assumes=");
    vp_io_d(vp__assumes); vp_io_s(" objects="); vp_io_d(vp__nobjs); vp_io_s(" others="); vp_io_d(others);
    vp_io_s(" offset="); vp_io_d(vp__off); vp_io_c('\n');
    vp_io_flush();
    return 0;
}}
"""


def generate_admit(target) -> str:
    inc = "\n".join(f'#include "{h}"' for h in target.headers)
    return ADMIT_TEMPLATE.format(includes=inc, stub=stub_definition(target), vp_io=DRIVER_IO)


def stub_definition(target) -> str:
    """A definition of the function under test that does nothing and returns a zero
    value, or nothing, as its type has it; and, since no module is linked, a null
    vp_program_function for a harness that wires a function pointer."""
    void = " ".join(target.ret.split()) == "void"
    return (f"{target.ret} {target.function}({target.decl_params}) {{ "
            + " ".join(f"(void){n};" for _, n in target.params)
            + (" }" if void else f" {target.ret} vp_r = {{0}}; return vp_r; }}")
            + "\n__attribute__((weak)) void *vp_program_function(unsigned vp_k, const char *vp_n)"
              " { (void)vp_k; (void)vp_n; return 0; }")
