#!/usr/bin/env python3
"""capture.py -- the real pre-state at F's entry, carved from the PoC run.

The entry state is carved from the project's own PoC run (test carving, Elbaum et al.,
FSE 2006), with a two-run scheme that dumps at the crashing call, transitive carving of
reachable memory, globals in F's file, and exact allocation bounds from the ASan
allocator API.

A probe at the top of F carves the pre-state. The probe keeps F's line numbers: a forward
declaration and a one-line call are spliced in place, and the carver's definition is
appended after the end of the file, below the report's line. The same build is run twice,
its behaviour chosen by an environment variable the probe reads: once to count how many
times the PoC enters F before the fault (K), once to carve the K-th entry.

Output per target under <out>/<t>/: carve.json (format carve/v1, the meeting point with
the generator), one region_<id>.bin per region, and a back-compat witness.json so the
tool's PoC-seed readers still find a seed.

    python3 capture.py --target <target> --out .../carves \
        --remote <ssh host> --remote-root <directory on that host>

Addresses vary run to run under ASan, so determinism is checked structurally: --repeat
carves a second time in the same build and compares sizes, roles, pointer offsets and the
non-pointer bytes, reporting whether the carve is deterministic up to addresses.
"""
from __future__ import annotations
import argparse, collections, json, os, re, shlex, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))

# The tool's own signature reader (from_task.function_by_name / parse_signature), so the
# probe splices at the signature the tool reads. capture.py sits in contract_synthesis/,
# so from_task is a sibling; vp_layout puts the rest of the tree on the path. VP_SRC
# overrides for a standalone run against another tool tree.
VP_SRC = os.environ.get("VP_SRC")
if VP_SRC:
    for sub in ("common", "contract_synthesis"):
        p = os.path.join(VP_SRC, sub)
        if p not in sys.path:
            sys.path.insert(0, p)
else:
    _common = os.path.join(os.path.dirname(HERE), "common")
    if os.path.isdir(_common) and _common not in sys.path:
        sys.path.insert(0, _common)
    try:
        import vp_layout as _L            # noqa: F401  adds contract_synthesis and common
    except ImportError:
        if HERE not in sys.path:
            sys.path.insert(0, HERE)


# ---- budget and limits, recorded in the output and applied uniformly ----
MAX_REGION_BYTES = 65584          # the largest region carved whole
MAX_TOTAL_BYTES = 1 << 20         # the whole carve
MAX_DEPTH = 6                     # chains here are at most 3
# Region count cap. The budget is sized for a few small separate allocations; a
# suballocator chunk makes the transitive scan sprawl into hundreds of off-path regions and turns
# the per-word region lookup quadratic. Capping the region count keeps the deciding state
# (always the first regions: the args' objects and their chain) and records the rest as
# unresolved(budget), like the byte budget.
MAX_REGIONS = 256
NULL_GUARD = 0x10000              # a word below this is a plain integer, not a pointer
BYTES_INLINE_CAP = 4096           # carve.json carries hex inline only for small regions
HEX_CHUNK = 8192                  # hex chars per VPC BYTES line


# ---- the probe: forward declarations go on F's header line, the carver after the end ----
# One physical line, no newlines, so no line at or above the report's line moves. Only the
# helpers the splice calls are declared here; every libc extern lives in the appended block,
# so nothing on the header line can collide with a project macro (ghostpdl's own `dprintf`).
# The roots are seeded from inside F, where the parameters are in scope.
HELPERS_DECL = (
    # the splice is a statement before F's declarations (-Werror=declaration-after-statement)
    '_Pragma("GCC diagnostic ignored \\"-Wdeclaration-after-statement\\"") '
    'struct vpc_hop { long off; unsigned long size; long each; long lo; }; '
    'static int vpc_follow; '
    'static int vp_carve_begin(void); '
    'static int vpc_cur; static void vpc_leave(int *); '
    'static void vp_carve_finish(void); '
    'static void vpc_arg_ptr(int, const char *, unsigned long); '
    'static void vpc_arg_int(int, const char *, long long); '
    'static void vpc_arg_opaque(int, const char *); '
    'static void vpc_arg_float(int, const char *, double); '
    'static void vpc_arg_scalar(int, const char *, const void *, unsigned long, int); '
    'static void vpc_arg_global(const char *, unsigned long); '
    'static void vpc_rule(int, const char *, unsigned long, const struct vpc_hop *, int, '
    'unsigned long, unsigned long, int, const char *); '
    'static void vpc_rule_lo(int, const char *, unsigned long, const struct vpc_hop *, int, '
    'unsigned long, unsigned long, int, const char *, long);'
)
# The call recorder's helpers, declared on the header line when F's calls are wrapped.
RR_DECL = ('static void vpc_rr_pre(int, const void *, unsigned long); '
           'static void vpc_rr_snap(void); static void vpc_rr_diff(int, unsigned); '
           'static void vpc_rr(int, int, const void *, unsigned long); '
           'static void vpc_rr_i(int, int, const void *, unsigned long, const void *); '
           'static void vpc_rr_arg(int, int, const void *, unsigned long); '
           'static void vpc_rr_post(int, int, const void *, unsigned long); '
           'static void vpc_rr_post_own(int, int, const void *, unsigned long); '
           'static void vpc_rr_sret(int, const void *, unsigned long); '
           # a wrapped call standing as a statement leaves its value unused (-Werror builds)
           '_Pragma("GCC diagnostic ignored \\"-Wunused-value\\"") '
           # a format string passed through the wrap is not a literal (-Werror=format-security)
           '_Pragma("GCC diagnostic ignored \\"-Wformat-security\\"") '
           '_Pragma("GCC diagnostic ignored \\"-Wformat-nonliteral\\"") ')

# The carver. Appended after the last line of the file (never shifts the report's line).
# It walks the roots the generated call-site records, measures each region by the ASan
# allocator API with a shadow-walk fallback, scans aligned words for pointers into carved
# or addressable memory, and prints every region, pointer, unresolved word and argument.
CARVER = r"""
/* ---- carve_state.py probe (appended; keeps the file's line numbers) ---- */
/* A splice uses only some helpers; projects built with -Werror must not fail on the rest. */
#pragma GCC diagnostic ignored "-Wunused-function"
#pragma clang diagnostic ignored "-Wunused-function"
/* All libc externs live here, never on F's header line, so no project macro collides.
   Output goes through vpc_emit (vsnprintf + write), not dprintf, which ghostpdl defines
   as a debug macro. */
extern int __asan_address_is_poisoned(void const volatile *);
extern int __sanitizer_get_ownership(const void *);
extern unsigned long __sanitizer_get_allocated_size(const void *);
extern const char *__asan_locate_address(void *, char *, unsigned long, void **, unsigned long *)
    __attribute__((weak));
/* under names of the probe's own, bound to libc by asm label, so a project that declares
   write, vsnprintf or getenv its own way (c-blosc2's frame.c) does not conflict */
extern long vpc_write(int, const void *, unsigned long) __asm__("write");
extern int vpc_vsnprintf(char *, unsigned long, const char *, __builtin_va_list) __asm__("vsnprintf");
extern char *vpc_getenv(const char *) __asm__("getenv");
extern long vpc_readlink(const char *, char *, unsigned long) __asm__("readlink");
extern int vpc_open(const char *, int, ...) __asm__("open");
extern long vpc_read(int, void *, unsigned long) __asm__("read");
extern int vpc_close(int) __asm__("close");
/* the executable's code, so a word pointing into it is a function the state names */
/* under names of the probe's own (mruby names a variable etext) */
extern char vpc_text_start[] __asm__("__executable_start") __attribute__((weak));
extern char vpc_text_end[] __asm__("etext") __attribute__((weak));
static int vpc_code(unsigned long w) {
    return vpc_text_start && vpc_text_end && w >= (unsigned long)vpc_text_start
           && w < (unsigned long)vpc_text_end;
}

/* The scan reads arbitrary aligned words out of a carved region and must decide whether
   each is a live pointer. __asan_address_is_poisoned faults when handed a wild value (an
   uninitialized word, a float, a small-array fill like 0xbebebebe...), because its shadow
   lookup reads unmapped memory. capture_witness.py never hit this: it probes only the
   known argument pointers. The transitive scan protects every poison probe with a signal
   guard, so a wild word is treated as "not a pointer" instead of crashing the run. */
/* The guard's libc pieces are declared here under names of the probe's own, bound by asm label, like
   vpc_write: no system header is read after the program's text, where a project macro would rewrite it
   (binutils' i386-dis.c defines cs, fs and gs, the field names of signal.h's struct sigcontext), and none
   is read before it, where it would latch glibc's feature-test macros ahead of the project's config.h.
   The symbols are those glibc's sigsetjmp, siglongjmp and signal resolve to (ASan intercepts them). */
typedef struct { long vpc_w[64]; } vpc_sigjmp_buf[1];      /* glibc's sigjmp_buf is 200 bytes on x86-64 */
typedef void (*vpc_sighandler)(int);
extern int vpc_sigsetjmp(vpc_sigjmp_buf, int) __asm__("__sigsetjmp") __attribute__((returns_twice));
extern void vpc_siglongjmp(vpc_sigjmp_buf, int) __asm__("siglongjmp") __attribute__((noreturn));
extern vpc_sighandler vpc_signal(int, vpc_sighandler) __asm__("signal");
#define VPC_SIGSEGV 11
#define VPC_SIGBUS 7
static vpc_sigjmp_buf vpc_jb;
static volatile int vpc_armed;
static void vpc_segv(int s) { (void)s; if (vpc_armed) vpc_siglongjmp(vpc_jb, 1); }
static vpc_sighandler vpc_old_segv;
static vpc_sighandler vpc_old_bus;

static void vpc_emit(const char *fmt, ...) {
    /* each record starts on its own line, so carriage-return progress output cannot hide it from the host's line reader */
    char buf[600];
    buf[0] = '\n';
    __builtin_va_list ap; __builtin_va_start(ap, fmt);
    int n = vpc_vsnprintf(buf + 1, sizeof buf - 1, fmt, ap);
    __builtin_va_end(ap);
    if (n > 0) (void)vpc_write(2, buf, (unsigned long)(1 + (n < (int)sizeof buf - 1 ? n : (int)sizeof buf - 1)));
}

static int vpc_atoi(const char *s) {
    int v = 0; if (!s) return 0;
    while (*s >= '0' && *s <= '9') v = v * 10 + (*s++ - '0');
    return v;
}

static const char vpc_hexd[] = "0123456789abcdef";

/* Whether address a lies in a mapping the program cannot write (a string literal, const data): the
   program never changes such bytes, so the domain keeps them. /proc/self/maps is read once. */
static int vpc_read_only(unsigned long a) {
    static char mb[1 << 18];
    static long mn = -1;
    if (mn < 0) {
        int fd = vpc_open("/proc/self/maps", 0);
        long r;
        mn = 0;
        if (fd >= 0) {
            while (mn < (long)sizeof mb - 1 && (r = vpc_read(fd, mb + mn, (unsigned long)((long)sizeof mb - 1 - mn))) > 0) mn += r;
            vpc_close(fd);
        }
        mb[mn] = 0;
    }
    const char *p = mb;
    while (*p) {
        unsigned long lo = 0, hi = 0;
        int d;
        while ((d = (*p >= '0' && *p <= '9') ? *p - '0' : (*p >= 'a' && *p <= 'f') ? *p - 'a' + 10 : -1) >= 0) {
            lo = lo * 16 + (unsigned long)d; p++;
        }
        if (*p++ != '-') return 0;
        while ((d = (*p >= '0' && *p <= '9') ? *p - '0' : (*p >= 'a' && *p <= 'f') ? *p - 'a' + 10 : -1) >= 0) {
            hi = hi * 16 + (unsigned long)d; p++;
        }
        while (*p == ' ') p++;
        if (a >= lo && a < hi) return p[0] == 'r' && p[1] == '-';
        while (*p && *p != '\n') p++;
        if (*p) p++;
    }
    return 0;
}

#define VPC_MAXREG 2048
static unsigned long vpc_base[VPC_MAXREG];
static unsigned long vpc_size[VPC_MAXREG];
static int vpc_depth[VPC_MAXREG];
static int vpc_nreg;
static unsigned long vpc_total;
static unsigned long vpc_max_region = %(MAX_REGION_BYTES)d;
static unsigned long vpc_max_total = %(MAX_TOTAL_BYTES)d;
static int vpc_max_depth = %(MAX_DEPTH)d;
static int vpc_max_regions = %(MAX_REGIONS)d;
static unsigned long vpc_null_guard = %(NULL_GUARD)d;

/* Only the x86-64 ASan application ranges have mapped shadow; a word landing in the
   shadow or the shadow gap faults the poison probe. Gating to LowMem/HighMem avoids the
   fault instead of catching it, which turns a per-word fault storm (seconds per region)
   into a cheap range test. The layout is stable across the clang 12 and 14 images.
     LowMem  [0, 0x00007fff7fff],  HighMem [0x10007fff8000, 0x7fffffffffff]. */
static int vpc_app_mem(unsigned long p) {
    if (p >= vpc_null_guard && p <= 0x00007fff7fffUL) return 1;
    if (p >= 0x10007fff8000UL && p <= 0x7fffffffffffUL) return 1;
    return 0;
}

static volatile unsigned char vpc_sink;

/* Addressable and really mapped. is_poisoned reads only the shadow, which is mapped for
   the whole app range and reads zero for a never-allocated address, so a garbage word in
   the HighMem range passes it while its page is unmapped; dumping that region then faults
   on real memory. The guarded one-byte read settles it: an unmapped page faults here and
   the word is rejected, instead of faulting later in the byte dump with the guard disarmed
   (which spun on the re-run faulting instruction). */
static int vpc_addressable(unsigned long p) {
    if (!vpc_app_mem(p)) return 0;
    int ok = 0;
    vpc_armed = 1;
    if (vpc_sigsetjmp(vpc_jb, 1) == 0) {
        if (!__asan_address_is_poisoned((void const volatile *)p)) {
            vpc_sink = *(volatile unsigned char *)p;      /* faults if the page is unmapped */
            ok = 1;
        }
    }
    vpc_armed = 0;
    return ok;
}

/* [lo,hi) of addressable memory around q, each side walked at most `cap` bytes. q is
   always a confirmed region root, so the walk stays in mapped shadow; it is guarded
   anyway so a surprise at an edge cannot crash the run. The cap is the known allocation
   size for an owned base (a cheap confirmation), else the region cap. */
static void vpc_shadow_span(unsigned long q, unsigned long *plo, unsigned long *phi,
                            unsigned long cap) {
    unsigned long lim = vpc_max_region + 64;
    if (cap > lim) cap = lim;
    unsigned long i;
    vpc_armed = 1;
    if (vpc_sigsetjmp(vpc_jb, 1) == 0) {
        for (i = 0; i < cap; i++)
            if (__asan_address_is_poisoned((void const volatile *)(q - i - 1))) break;
    } else i = 0;
    *plo = q - i;
    if (vpc_sigsetjmp(vpc_jb, 1) == 0) {
        for (i = 0; i < cap; i++)
            if (__asan_address_is_poisoned((void const volatile *)(q + i))) break;
    } else i = 0;
    *phi = q + i;
    vpc_armed = 0;
}

/* The region id containing W (half-open), or -1. */
static int vpc_find(unsigned long w) {
    int r;
    for (r = 0; r < vpc_nreg; r++)
        if (w >= vpc_base[r] && w < vpc_base[r] + vpc_size[r]) return r;
    return -1;
}

/* The region W is one past the end of (W == base + size), or -1. A one-past pointer is
   a legal C pointer that the gate still ties to its object (an end pointer). */
static int vpc_find_onepast(unsigned long w) {
    int r;
    for (r = 0; r < vpc_nreg; r++)
        if (w == vpc_base[r] + vpc_size[r]) return r;
    return -1;
}

/* Measure, add and dump a region around q. Returns its id, or -1 if not addressable, -2
   on a budget cut. `want`>0 carves exactly `want` bytes from q (a criteria-sized interior
   object): no ownership or enclosing-chunk walk, so a sub-allocated object does not drag in
   its 64 KiB allocator chunk. The forward span is still capped at the first poisoned byte,
   since an ASan abort on a poison read is not catchable by the signal guard. `want`==0 keeps
   the allocator/shadow measurement, so the sink object and array terminal are whole. */
static int vpc_add_sized(unsigned long q, const char *role, const char *gname, int depth,
                         unsigned long want) {
    if (!vpc_addressable(q)) return -1;
    int ex = vpc_find(q);
    if (ex >= 0) return ex;
    if (vpc_nreg >= vpc_max_regions || vpc_nreg >= VPC_MAXREG) return -2;  /* budget: region cap */

    /* Exact bounds from the allocator when a base is known. For an owned base the API size
       is authoritative, so no shadow walk is done (a per-byte walk of every region is what
       made the suballocator carve take minutes). Only a genuine interior pointer walks to
       find its enclosing object, and the walk's lo is de-duplicated against carved regions,
       so each chunk is walked at most once however many interior pointers reach it. */
    long shadow; int own = 0; long alloc = -1; unsigned long base, size;
    if (want > 0) {
        /* exactly want bytes from q, capped at the first poisoned byte (q itself is not
           poisoned: vpc_addressable passed), so no enclosing chunk is pulled in */
        unsigned long n = want; if (n > vpc_max_region) n = vpc_max_region;
        unsigned long j;
        vpc_armed = 1;
        if (vpc_sigsetjmp(vpc_jb, 1) == 0) {
            for (j = 0; j < n; j++)
                if (__asan_address_is_poisoned((void const volatile *)(q + j))) break;
        } else j = 0;
        vpc_armed = 0;
        base = q; size = j ? j : 1; shadow = (long)size;
        if (__sanitizer_get_ownership((const void *)q)) {
            own = 1; alloc = (long)__sanitizer_get_allocated_size((const void *)q);
        }
    } else if (__sanitizer_get_ownership((const void *)q)) {
        own = 1; alloc = (long)__sanitizer_get_allocated_size((const void *)q);
        base = q; size = (unsigned long)alloc; shadow = alloc;
    } else {
        unsigned long lo, hi;
        vpc_shadow_span(q, &lo, &hi, vpc_max_region + 64);
        int ex2 = vpc_find(lo);
        if (ex2 >= 0) return ex2;                          /* enclosing chunk already carved */
        shadow = (long)(hi - lo);
        if (__sanitizer_get_ownership((const void *)lo)) {
            own = 1; alloc = (long)__sanitizer_get_allocated_size((const void *)lo);
            base = lo; size = (unsigned long)alloc;
        } else {
            base = lo; size = hi - lo;
            /* a span past the region cap keeps the bytes from q on: a dump cut at lo's end
               would leave q itself outside its region (a name 64 bytes past it) */
            if (size > vpc_max_region) {
                unsigned long fwd = hi - q;
                base = fwd >= vpc_max_region ? q : hi - vpc_max_region;
                size = hi - base;
            }
        }
    }

    unsigned long dump = size;             /* truncation is derived by the reader (size<alloc) */
    if (dump > vpc_max_region) dump = vpc_max_region;
    if (vpc_total + dump > vpc_max_total) return -2;   /* caller records budget */

    int id = vpc_nreg++;
    vpc_base[id] = base; vpc_size[id] = dump; vpc_depth[id] = depth;
    vpc_total += dump;

    /* hex a whole chunk into one buffer and write it once, not a syscall per byte. The
       read is guarded: if a non-owned region's addressable-by-shadow span crosses an
       unmapped page, the region is truncated at the last good chunk rather than faulting. */
    unsigned long i;
    char hb[%(HEX_CHUNK)d + 2];
    for (i = 0; i < dump; i += %(HEX_CHUNK)d / 2) {
        unsigned long end = i + %(HEX_CHUNK)d / 2; if (end > dump) end = dump;
        unsigned long j, k = 0; int faulted = 0;
        vpc_armed = 1;
        if (vpc_sigsetjmp(vpc_jb, 1) == 0) {
            for (j = i; j < end; j++) {
                unsigned char c = ((const unsigned char *)base)[j];
                hb[k++] = vpc_hexd[c >> 4]; hb[k++] = vpc_hexd[c & 15];
            }
        } else faulted = 1;
        vpc_armed = 0;
        if (faulted) { dump = i; break; }
        hb[k++] = '\n';
        vpc_emit("VPC BYTES %%d %%lu ", id, i);
        (void)vpc_write(2, hb, k);
    }
    vpc_size[id] = dump;     /* record the actual dumped size if truncated by a fault */
    const char *kind = own ? "heap" : "unknown";
    vpc_emit("VPC REGION %%d %%s %%lu %%lu %%ld %%d %%ld %%s %%s %%d\n",
            id, role, base, dump, alloc, own, shadow, kind, gname ? gname : "-", vpc_read_only(base));
    return id;
}

/* A sized add that also keeps up to -lo bytes below q (lo <= 0): an object F reads before
   the pointer it holds (cur[-1] of a stack cursor). The lower edge stops at the first poisoned
   byte, so it never leaves the allocation; every rule reaching the object passes the same lo,
   so whichever carves it first carves it the same way. */
static int vpc_add_below(unsigned long q, long lo, const char *role, const char *gname, int depth,
                         unsigned long want) {
    unsigned long j = 0;
    if (lo < 0 && want > 0 && vpc_addressable(q) && vpc_find(q) < 0) {
        unsigned long n = (unsigned long)(-lo);
        vpc_armed = 1;
        if (vpc_sigsetjmp(vpc_jb, 1) == 0) {
            for (j = 0; j < n; j++)       /* nor into a region already carved below it */
                if (__asan_address_is_poisoned((void const volatile *)(q - j - 1))
                    || vpc_find(q - j - 1) >= 0) break;
        } else j = 0;
        vpc_armed = 0;
    }
    return vpc_add_sized(q - j, role, gname, depth, want ? want + j : 0);
}

/* The whole-allocation add (the old vpc_add): no size cap beyond the region budget. */
static int vpc_add(unsigned long q, const char *role, const char *gname, int depth) {
    return vpc_add_sized(q, role, gname, depth, 0);
}

/* Scan region r for aligned pointer words and record the pointer graph among the carved
   (criteria) regions; it never follows a word to a new region (link-only). A word landing
   in a carved region is a PTR, a one-past word is a PTR to that region's end, and an
   addressable word in no carved region is UNRES off-criteria (the null frontier the
   criteria leave for materialize to zero). This is the one change that kills the
   suballocator explosion: the old recursion (vpc_add on every reached word) is gone.
   The fallback probe (rules==NULL) sets vpc_follow=1 to re-enable following. */
static void vpc_scan(int r) {
    unsigned long base = vpc_base[r], size = vpc_size[r];
    unsigned long off;
    for (off = 0; off + sizeof(void *) <= size; off += sizeof(void *)) {
        unsigned long w = *(const unsigned long *)(base + off);
        if (w < vpc_null_guard) continue;
        if (vpc_code(w)) {                         /* a function pointer: named on the host */
            vpc_emit("VPC CODE %%d %%lu %%lu\n", r, off, w);
            continue;
        }
        int t = vpc_find(w);
        if (t >= 0) {
            vpc_emit("VPC PTR %%d %%lu %%d %%lu\n", r, off, t, w - vpc_base[t]);
            continue;
        }
        if (!vpc_addressable(w)) {                /* a one-past pointer into a carved region */
            t = vpc_find_onepast(w);
            if (t >= 0) vpc_emit("VPC PTR %%d %%lu %%d %%lu\n", r, off, t, w - vpc_base[t]);
            continue;
        }
        if (!vpc_follow) {            /* criteria carving: an off-criteria word is a null frontier */
            vpc_emit("VPC UNRES %%d %%lu %%lu off-criteria\n", r, off, w);
            continue;
        }
        if (vpc_depth[r] >= vpc_max_depth) {
            vpc_emit("VPC UNRES %%d %%lu %%lu depth\n", r, off, w);
            continue;
        }
        int id = vpc_add(w, "reached", 0, vpc_depth[r] + 1);
        if (id == -2) { vpc_emit("VPC UNRES %%d %%lu %%lu budget\n", r, off, w); continue; }
        if (id < 0)   { vpc_emit("VPC UNRES %%d %%lu %%lu unmapped-cut\n", r, off, w); continue; }
        vpc_emit("VPC PTR %%d %%lu %%d %%lu\n", r, off, id, w - vpc_base[id]);
    }
}

/* A follow-rule: seed `root` as argument `idx` (idx<0 for a path rule, no ARG record), walk
   `nhops` guarded pointer-word derefs, each object sized to hold its word, then carve the
   terminal (enclosing -> the whole ASan allocation, else max(term_size, arr_bytes)). A word
   that is not addressable stops the chain (a null frontier). The pointer-word reads are
   guarded by the sigsetjmp machinery so a wild word stops the chain, not the run. A hop
   with `each` (a dynamic index into an array of pointers, A[i]->T[j]) carves the array
   whole and walks the rest of the chain from each of its elements. */
#define VPC_EACH_MAX 64
static void vpc_walk(unsigned long base, int from, const char *nm,
                     const struct vpc_hop *hops, int nhops,
                     unsigned long term_size, unsigned long arr_bytes,
                     int enclosing, const char *role, int *obj0, long term_lo) {
    int i;
    for (i = from; i < nhops; i++) {
        int rid = vpc_add_below(base, hops[i].each ? 0 : hops[i].lo, i ? "path" : role,
                                i ? 0 : nm, i, hops[i].each ? 0 : hops[i].size);
        if (rid < 0 && i == 0) rid = vpc_find_onepast(base);   /* a one-past root ties to its object */
        if (i == 0) *obj0 = rid;
        if (hops[i].each > 0) {
            unsigned long k, end;
            if (rid < 0) return;
            end = vpc_base[rid] + vpc_size[rid];
            for (k = 0; k < VPC_EACH_MAX; k++) {
                unsigned long wa = base + (unsigned long)hops[i].off + k * (unsigned long)hops[i].each;
                if (wa + sizeof(void *) > end || !vpc_addressable(wa)) break;
                unsigned long w = *(const unsigned long *)wa;
                if (vpc_addressable(w))
                    vpc_walk(w, i + 1, nm, hops, nhops, term_size, arr_bytes, enclosing, role, obj0,
                             term_lo);
            }
            return;
        }
        unsigned long wa = base + (unsigned long)hops[i].off;
        if (!vpc_addressable(wa)) return;
        unsigned long w = *(const unsigned long *)wa;
        if (!vpc_addressable(w)) return;           /* null frontier: the chain stops here */
        base = w;
    }
    /* the terminal object */
    unsigned long want = enclosing ? 0 : (term_size > arr_bytes ? term_size : arr_bytes);
    int rid = vpc_add_below(base, term_lo, role, nm, nhops, want);
    /* a one-past argument (the parse(buf,end) idiom: `end` points one past the object)
       is poisoned, so the sized add fails; tie it to the object it ends, as vpc_arg_ptr
       does, rather than cutting it to a ptrcut that emit_harness cannot wire. */
    if (rid < 0) rid = vpc_find_onepast(base);
    if (rid < 0 && __asan_locate_address) {
        /* the argument already points past its object, into the right redzone (the
           report's fault address itself, or an empty string table's base and
           limit both one byte past it): the allocation ASan places it next to is the
           object, whole */
        void *ra = 0; unsigned long rs = 0;
        __asan_locate_address((void *)base, 0, 0, &ra, &rs);
        if (ra && rs && base >= (unsigned long)ra && base < (unsigned long)ra + rs + 256)
            rid = vpc_add_sized((unsigned long)ra, role, nm, nhops, 0);
    }
    if (nhops == 0) *obj0 = rid;
}
/* term_lo (<= 0): the terminal object is read that many bytes below where the chain lands */
static void vpc_rule_lo(int idx, const char *nm, unsigned long root,
                        const struct vpc_hop *hops, int nhops,
                        unsigned long term_size, unsigned long arr_bytes,
                        int enclosing, const char *role, long term_lo) {
    if (!root) { if (idx >= 0) vpc_emit("VPC ARG %%d %%s null\n", idx, nm); return; }
    int obj0 = -1;
    vpc_walk(root, 0, nm, hops, nhops, term_size, arr_bytes, enclosing, role, &obj0, term_lo);
    if (idx >= 0) {
        if (obj0 >= 0) vpc_emit("VPC ARG %%d %%s ptr %%d %%lu\n", idx, nm, obj0, root - vpc_base[obj0]);
        else vpc_emit("VPC ARG %%d %%s ptrcut %%lu\n", idx, nm, root);
    }
}
static void vpc_rule(int idx, const char *nm, unsigned long root,
                     const struct vpc_hop *hops, int nhops,
                     unsigned long term_size, unsigned long arr_bytes,
                     int enclosing, const char *role) {
    vpc_rule_lo(idx, nm, root, hops, nhops, term_size, arr_bytes, enclosing, role, 0);
}

/* ---- roots seeded from inside F (parameters in scope) ---- */
static void vpc_arg_ptr(int idx, const char *nm, unsigned long a) {
    if (!a) { vpc_emit("VPC ARG %%d %%s null\n", idx, nm); return; }
    int r = vpc_find(a);
    if (r < 0) r = vpc_find_onepast(a);
    if (r < 0 && vpc_addressable(a)) r = vpc_add(a, "arg", 0, 0);
    if (r >= 0) vpc_emit("VPC ARG %%d %%s ptr %%d %%lu\n", idx, nm, r, a - vpc_base[r]);
    else vpc_emit("VPC ARG %%d %%s ptrcut %%lu\n", idx, nm, a);
}
static void vpc_arg_int(int idx, const char *nm, long long v) {
    vpc_emit("VPC ARG %%d %%s int %%lld\n", idx, nm, v);
}
static void vpc_arg_opaque(int idx, const char *nm) {
    vpc_emit("VPC ARG %%d %%s opaque\n", idx, nm);
}
/* an argument whose type the probe cannot read off its spelling (a typedef): its bytes and
   the compiler's class of its type, an integer or enumeration (1-4) or a real (8) */
static void vpc_arg_scalar(int idx, const char *nm, const void *p, unsigned long n, int cls) {
    unsigned long long u = 0;
    if (cls >= 1 && cls <= 4 && n <= sizeof u) {
        __builtin_memcpy(&u, p, n);
        vpc_emit("VPC ARG %%d %%s int %%llu\n", idx, nm, u);
    } else if (cls == 8 && (n == sizeof(double) || n == sizeof(float))) {
        double d;
        if (n == sizeof(float)) { float f; __builtin_memcpy(&f, p, n); d = f; }
        else __builtin_memcpy(&d, p, n);
        __builtin_memcpy(&u, &d, sizeof u);
        vpc_emit("VPC ARG %%d %%s float %%llu\n", idx, nm, u);
    } else if ((cls == 12 || cls == 13) && n <= 1024) {
        /* a by-value struct or union: its bytes, then each aligned word that points into a region */
        char hb[2 * 1024 + 1]; unsigned long i, k = 0, w; int r;
        for (i = 0; i < n; i++) {
            unsigned char c = ((const unsigned char *)p)[i];
            hb[k++] = vpc_hexd[c >> 4]; hb[k++] = vpc_hexd[c & 15];
        }
        hb[k++] = '\n';
        vpc_emit("VPC ARG %%d %%s bytes ", idx, nm);
        (void)vpc_write(2, hb, k);
        for (i = 0; i + sizeof(unsigned long) <= n; i += sizeof(unsigned long)) {
            __builtin_memcpy(&w, (const char *)p + i, sizeof w);
            if (!vpc_app_mem(w)) continue;
            r = vpc_find(w);
            if (r < 0) r = vpc_find_onepast(w);
            if (r < 0 && vpc_follow && vpc_addressable(w)) r = vpc_add(w, "arg", 0, 0);
            if (r >= 0) vpc_emit("VPC ARGPTR %%d %%lu %%d %%lu\n", idx, i, r, w - vpc_base[r]);
            else if (vpc_addressable(w)) vpc_emit("VPC ARGPTR %%d %%lu -1 0\n", idx, i);   /* cut */
        }
    } else if (cls == 5 && n == sizeof(unsigned long)) {   /* a pointer typedef (PSTREAM_HEADER) */
        __builtin_memcpy(&u, p, n);
        vpc_arg_ptr(idx, nm, (unsigned long)u);
    } else vpc_emit("VPC ARG %%d %%s opaque\n", idx, nm);
}
static void vpc_arg_float(int idx, const char *nm, double v) {
    unsigned long long u; __builtin_memcpy(&u, &v, sizeof u);
    vpc_emit("VPC ARG %%d %%s float %%llu\n", idx, nm, u);
}
static void vpc_arg_global(const char *nm, unsigned long a) {
    if (vpc_addressable(a)) (void)vpc_add(a, "global", nm, 0);
}

/* F's live entries, innermost last: an entry is popped when its frame returns (vpc_leave,
   the cleanup of a variable the splice declares), so the host can tell which entry was live at
   the fault where F recurses and the last entry returned before it (VPCX n p: p is live after) */
#define VPC_LIVE 1024
static int vpc_live[VPC_LIVE], vpc_nlive;
static int vpc_cur;                /* the entry just begun (also on F's header line) */
static void vpc_leave(int *pn) {
    int k = vpc_nlive;
    while (k > 0 && vpc_live[k - 1] != *pn) k--;
    if (k > 0) vpc_nlive = k - 1;              /* frames a longjmp skipped go with it */
    vpc_emit("VPCX %%d %%d\n", *pn, vpc_nlive > 0 ? vpc_live[vpc_nlive - 1] : 0);
}
static int vp_carve_begin(void) {
    static int n = 0;
    n++;
    vpc_cur = n;
    if (vpc_nlive < VPC_LIVE) vpc_live[vpc_nlive++] = n;
    vpc_emit("VPCK %%d\n", n);
    char *mode = vpc_getenv("VPC_MODE");
    char *ks = vpc_getenv("VPC_K");
    if (!mode || mode[0] != 'c' || !ks || vpc_atoi(ks) != n) return 0;
    char *e;
    if ((e = vpc_getenv("VPC_MAX_TOTAL")))   vpc_max_total   = (unsigned long)vpc_atoi(e);
    if ((e = vpc_getenv("VPC_MAX_REGIONS")))  vpc_max_regions = vpc_atoi(e);
    if ((e = vpc_getenv("VPC_MAX_DEPTH")))    vpc_max_depth   = vpc_atoi(e);
    vpc_nreg = 0; vpc_total = 0;
    vpc_old_segv = vpc_signal(VPC_SIGSEGV, vpc_segv);     /* guard the poison probes */
    vpc_old_bus = vpc_signal(VPC_SIGBUS, vpc_segv);
    vpc_emit("VPC BEGIN %%d\n", n);
    {
        char exe[400]; long k = vpc_readlink("/proc/self/exe", exe, sizeof exe - 1);
        exe[k > 0 ? k : 0] = 0;
        vpc_emit("VPC EXE %%lu %%s\n", (unsigned long)vpc_text_start, k > 0 ? exe : "-");
    }
    return 1;
}
/* ---- call recorder: the results of F's calls after the carved entry, and the bytes each
   callee wrote through its pointer arguments, so the harness can replay them ---- */
#define VPC_RR_CALLEES 256
#define VPC_RR_ARGS 8
#define VPC_RR_BUF 512
#define VPC_RR_CAP 4096
#define VPC_RR_BLOCK 65536
/* the bytes kept from an interior pointer on (one block), and for all such pointers together */
#define VPC_RR_WIN 262144
/* the bytes kept before an interior pointer, from its chunk's start */
#define VPC_RR_PRE 4096
static unsigned long vpc_rr_win_left = 1048576;
static int vpc_rr_on;
static unsigned long vpc_rr_seq[VPC_RR_CALLEES];
static unsigned char vpc_rr_buf[VPC_RR_ARGS][VPC_RR_BUF];
static unsigned long vpc_rr_n[VPC_RR_ARGS];
static unsigned long vpc_rr_p[VPC_RR_ARGS];
static void vpc_rr_hex(char *o, const unsigned char *b, unsigned long n) {
    static const char d[] = "0123456789abcdef";
    unsigned long i;
    for (i = 0; i < n; i++) { o[2 * i] = d[b[i] >> 4]; o[2 * i + 1] = d[b[i] & 15]; }
    o[2 * n] = 0;
}
static void vpc_rr_pre(int k, const void *p, unsigned long n) {
    unsigned long i;
    if (!vpc_rr_on || k < 0 || k >= VPC_RR_ARGS) return;
    vpc_rr_n[k] = 0;
    if (!p || n == 0 || !vpc_addressable((unsigned long)p)) return;
    if (n > VPC_RR_BUF) n = VPC_RR_BUF;
    for (i = 0; i < n; i++)
        if (!vpc_addressable((unsigned long)p + i)) { n = i; break; }
    for (i = 0; i < n; i++) vpc_rr_buf[k][i] = ((const unsigned char *)p)[i];
    vpc_rr_n[k] = n;
    vpc_rr_p[k] = (unsigned long)p;
}
/* the heap blocks a recorded block points to, depth first (a list node, then its data; a boxed
   string's buffer): each "VPR NB id seq idx parent off size inner" (the copy's size; its bytes kept
   up to VPC_RR_BLOCK, from a total budget; inner: where the word points in the copy) then its
   bytes, so the replay can rebuild the chain. A word into a copy already recorded under the same
   root (a cycle, a prev link) is "VPR NL id seq parent off to to_off"; an address word not recorded
   (past a cap, a stack or unmapped address) is "VPR NC id seq parent off why", which the replay
   points at a boundary address; a code word is "VPR NF id seq parent off addr" */
#define VPC_RR_NEST_DEPTH 8
#define VPC_RR_NEST_MAX 64
#define VPC_RR_NEST_ALL 256
#define VPC_RR_NEST_BYTES 4096
#define VPC_RR_NEST_INNER 256
static unsigned long vpc_rr_nest_lo[VPC_RR_NEST_ALL + 1], vpc_rr_nest_hi[VPC_RR_NEST_ALL + 1];
static int vpc_rr_nest_n, vpc_rr_nest_first;
static unsigned long vpc_rr_nest_left = 4194304;
static long vpc_rr_pre_hops[VPC_RR_NEST_DEPTH + 2];        /* the hops above the block being walked */
/* a new root (idx) holding the copy [lo, hi): links reach only copies under this root */
static void vpc_rr_nest_root(int idx, unsigned long lo, unsigned long hi) {
    vpc_rr_nest_first = idx; vpc_rr_nest_lo[idx] = lo; vpc_rr_nest_hi[idx] = hi;
}
/* what an address word is: 1 a heap chunk's start, 2 inside a heap chunk or a global
   ([*ra, *ra + *rs)), 3 a stack address, 4 another HighMem address (freed, unmapped, a
   mapping), 0 not known to be an address (a small integer in LowMem) */
static int vpc_rr_what(unsigned long w, unsigned long *ra, unsigned long *rs) {
    if (__sanitizer_get_ownership((const void *)w)) {
        *ra = w; *rs = __sanitizer_get_allocated_size((const void *)w);
        return 1;
    }
    if (__asan_locate_address) {
        void *a = 0; unsigned long n = 0;
        char kind[16] = {0};
        const char *kd = __asan_locate_address((void *)w, kind, sizeof kind, &a, &n);
        if (kd && (!__builtin_strcmp(kd, "heap") || !__builtin_strcmp(kd, "global")) && a
            && w >= (unsigned long)a && w < (unsigned long)a + n) {
            *ra = (unsigned long)a; *rs = n;
            return 2;
        }
        if (kd && !__builtin_strcmp(kd, "stack")) return 3;
    }
    return w >= 0x10007fff8000UL ? 4 : 0;
}
/* F's read paths through its calls' results (carvecrit.result_reads, by instrument): a root
   (-1 a result, arg * 65536 + off a block written through an argument) of a callee in vpc_rr_rd
   and not in vpc_rr_loose (off 0xffff: every offset) follows a word only where it lies on a path
   (VPC_RR_ANY: any word at that hop) or below one marked tree; any other root, every word */
#define VPC_RR_ANY (-0x7fffffffL)
struct vpc_rr_path { int id, root, n, tree; long hop[VPC_RR_NEST_DEPTH + 1]; };
%(RR_PATHS)s
static int vpc_rr_on_path(int id, int root, const long *pre, int n, long rel) {
    int k, j;
    for (k = 0; vpc_rr_rd[k] >= 0 && vpc_rr_rd[k] != id; k++) ;
    if (vpc_rr_rd[k] < 0) return 1;
    for (k = 0; vpc_rr_loose[k][0] >= 0; k++)
        if (vpc_rr_loose[k][0] == id && (vpc_rr_loose[k][1] == root
            || (root >= 0 && vpc_rr_loose[k][1] == (root / 65536) * 65536 + 0xffff))) return 1;
    for (k = 0; vpc_rr_paths[k].id >= 0; k++) {
        const struct vpc_rr_path *p = &vpc_rr_paths[k];
        if (p->id != id || p->root != root) continue;
        for (j = 0; j < n && j < p->n; j++)
            if (p->hop[j] != VPC_RR_ANY && p->hop[j] != pre[j]) break;
        if (j < n && j < p->n) continue;                  /* off this path above */
        if (p->n <= n) { if (p->tree) return 1; continue; }
        if (p->hop[n] == VPC_RR_ANY || p->hop[n] == rel) return 1;
    }
    return 0;
}
static void vpc_rr_nest(int id, unsigned long s, int parent, unsigned long v, unsigned long sz, int depth,
                        int root, long *pre, long base) {
    char h[2 * 64 + 1];
    unsigned long off, w, wsz, kept, i, ra, rs, lo, hi;
    int k, idx, what;
    if (sz > VPC_RR_NEST_BYTES) sz = VPC_RR_NEST_BYTES;      /* the words followed in a block */
    for (off = 0; off + sizeof(void *) <= sz; off += sizeof(void *)) {
        w = *(const unsigned long *)(v + off);
        if (!w || !vpc_app_mem(w)) continue;
        if (vpc_code(w)) { vpc_emit("VPR NF %%d %%lu %%d %%lu %%lu\n", id, s, parent, off, w); continue; }
        for (k = vpc_rr_nest_first; k <= vpc_rr_nest_n; k++)
            if (w >= vpc_rr_nest_lo[k] && w < vpc_rr_nest_hi[k]) break;
        /* one past a copy's end (an end cursor), unless it is the start of another object */
        if (k > vpc_rr_nest_n)
            for (k = vpc_rr_nest_first; k <= vpc_rr_nest_n; k++)
                if (w == vpc_rr_nest_hi[k] && vpc_rr_nest_hi[k] > vpc_rr_nest_lo[k]
                    && !(vpc_rr_what(w, &ra, &rs) & 3)) break;
        if (k <= vpc_rr_nest_n) {                        /* a cycle or a block already recorded */
            vpc_emit("VPR NL %%d %%lu %%d %%lu %%d %%lu\n", id, s, parent, off, k, w - vpc_rr_nest_lo[k]);
            continue;
        }
        if (vpc_find(w) >= 0 || vpc_find_onepast(w) >= 0) continue;   /* carved: the replay relocates it */
        what = vpc_rr_what(w, &ra, &rs);
        if (!what) continue;
        if (what == 3 || what == 4) {
            vpc_emit("VPR NC %%d %%lu %%d %%lu %%s\n", id, s, parent, off, what == 3 ? "stack" : "other");
            continue;
        }
        if (!vpc_rr_on_path(id, root, pre, depth - 1, (long)off - base)) continue;   /* F never reads through it */
        if (depth > VPC_RR_NEST_DEPTH || vpc_rr_nest_n - vpc_rr_nest_first >= VPC_RR_NEST_MAX
            || vpc_rr_nest_n >= VPC_RR_NEST_ALL || !vpc_rr_nest_left) {
            vpc_emit("VPR NC %%d %%lu %%d %%lu %%s\n", id, s, parent, off,
                     depth > VPC_RR_NEST_DEPTH ? "depth" : vpc_rr_nest_left ? "count" : "budget");
            continue;
        }
        if (what == 1) {
            lo = w; wsz = rs; hi = w + rs;
        } else {
            /* a pointer into a chunk (a list head inside its entry, a slab item, a string after
               its header): the chunk around it, at most VPC_RR_NEST_INNER bytes each side */
            if (!vpc_addressable(w)) {
                vpc_emit("VPR NC %%d %%lu %%d %%lu unmapped\n", id, s, parent, off);
                continue;
            }
            lo = rs <= 2 * VPC_RR_NEST_INNER || w - ra <= VPC_RR_NEST_INNER ? ra : w - VPC_RR_NEST_INNER;
            hi = rs <= 2 * VPC_RR_NEST_INNER || ra + rs - w <= VPC_RR_NEST_INNER ? ra + rs : w + VPC_RR_NEST_INNER;
            for (i = w; i > lo; i--)
                if (!vpc_addressable(i - 1)) break;
            lo = i;
            for (i = w; i < hi; i++)
                if (!vpc_addressable(i)) break;
            hi = i;
            wsz = hi - lo;
        }
        kept = wsz < VPC_RR_BLOCK ? wsz : VPC_RR_BLOCK;
        if (kept > vpc_rr_nest_left) kept = vpc_rr_nest_left;
        vpc_rr_nest_left -= kept;
        idx = ++vpc_rr_nest_n;
        vpc_rr_nest_lo[idx] = lo; vpc_rr_nest_hi[idx] = lo + kept;
        if (what == 2) vpc_emit("VPR NB %%d %%lu %%d %%d %%lu %%lu %%lu\n", id, s, idx, parent, off, wsz, w - lo);
        else vpc_emit("VPR NB %%d %%lu %%d %%d %%lu %%lu\n", id, s, idx, parent, off, wsz);
        for (i = 0; i < kept; i += 64) {
            unsigned long m = kept - i < 64 ? kept - i : 64;
            vpc_rr_hex(h, (const unsigned char *)lo + i, m);
            vpc_emit("VPR NBH %%d %%lu %%d %%lu %%s\n", id, s, idx, i, h);
        }
        pre[depth - 1] = (long)off - base;
        vpc_rr_nest(id, s, idx, lo, kept, depth + 1, root, pre, (long)(w - lo));
    }
}
/* a C identifier, as the sanitizer names a global (a string literal is named otherwise) */
static int vpc_ident(const char *s) {
    if (!*s) return 0;
    for (; *s; s++)
        if (!((*s >= 'a' && *s <= 'z') || (*s >= 'A' && *s <= 'Z') || (*s >= '0' && *s <= '9') || *s == '_')) return 0;
    return 1;
}
/* set by vpc_rr_i for one call: a call through a function pointer, whose target ends the RET line */
static int vpc_rr_ind;
static unsigned long vpc_rr_fnv;
static void vpc_rr(int id, int line, const void *r, unsigned long n) {
    char h[2 * 64 + 1];
    unsigned long s;
    if (!vpc_rr_on || id < 0 || id >= VPC_RR_CALLEES) return;
    s = vpc_rr_seq[id]++;
    if (s >= VPC_RR_CAP) return;
    vpc_rr_nest_n = 0; vpc_rr_nest_root(0, 0, 0);    /* one seen table per record, all its roots */
    if (n > 64) n = 64;
    vpc_rr_hex(h, (const unsigned char *)r, r ? n : 0);
    if (vpc_rr_ind) vpc_emit("VPR RET %%d %%lu %%d %%s %%lu\n", id, s, line, n ? h : "-", vpc_rr_fnv);
    else vpc_emit("VPR RET %%d %%lu %%d %%s\n", id, s, line, n ? h : "-");
    /* a heap block the callee hands back: its bytes, so the replay can hand back a copy */
    if (r && n == sizeof(void *)) {
        unsigned long v = *(const unsigned long *)r, sz, i;
        if (v && __sanitizer_get_ownership((const void *)v)) {
            sz = __sanitizer_get_allocated_size((const void *)v);
            vpc_emit("VPR B %%d %%lu %%lu\n", id, s, sz);
            if (sz > VPC_RR_BLOCK) sz = VPC_RR_BLOCK;
            for (i = 0; i < sz; i += 64) {
                unsigned long m = sz - i < 64 ? sz - i : 64;
                vpc_rr_hex(h, (const unsigned char *)v + i, m);
                vpc_emit("VPR BH %%d %%lu %%lu %%s\n", id, s, i, h);
            }
            vpc_rr_nest_root(0, v, v + sz);
            vpc_rr_nest(id, s, 0, v, sz, 1, -1, vpc_rr_pre_hops, 0);
        } else if (v && __asan_locate_address) {
            /* a pointer into a heap block (a read-ahead buffer): the block's size, the pointer's
               offset in it, and the bytes from the pointer on, so the replay can hand back the same view */
            void *ra = 0; unsigned long rs = 0;
            char kind[128] = {0};     /* the sanitizer's name of the object the pointer lands in */
            const char *k = __asan_locate_address((void *)v, kind, sizeof kind, &ra, &rs);
            if (k && !__builtin_strcmp(k, "global") && ra && v >= (unsigned long)ra
                && v < (unsigned long)ra + rs && vpc_ident(kind)) {
                /* a pointer into one of the program's globals (an entry of a table): its name and offset, so the
                   replay hands back the module's own */
                vpc_emit("VPR RG %%d %%lu %%s %%lu %%lu\n", id, s, kind, v - (unsigned long)ra, rs);
            } else if (k && !__builtin_strcmp(k, "heap") && ra && v > (unsigned long)ra
                && v < (unsigned long)ra + rs && vpc_rr_win_left > 0) {
                unsigned long o = v - (unsigned long)ra;
                sz = rs - o;
                if (sz > VPC_RR_WIN) sz = VPC_RR_WIN;
                if (sz > vpc_rr_win_left) sz = vpc_rr_win_left;
                vpc_rr_win_left -= sz;
                vpc_emit("VPR BI %%d %%lu %%lu %%lu\n", id, s, rs, o);
                for (i = 0; i < sz; i += 64) {
                    unsigned long m = sz - i < 64 ? sz - i : 64;
                    vpc_rr_hex(h, (const unsigned char *)v + i, m);
                    vpc_emit("VPR BH %%d %%lu %%lu %%s\n", id, s, i, h);
                }
                /* and the bytes before the pointer, from the chunk's start, where they are few
                   (a tag and length header ahead of the value a parser hands back) */
                if (o <= VPC_RR_PRE && o <= vpc_rr_win_left) {
                    vpc_rr_win_left -= o;
                    for (i = 0; i < o; i += 64) {
                        unsigned long m = o - i < 64 ? o - i : 64;
                        vpc_rr_hex(h, (const unsigned char *)ra + i, m);
                        vpc_emit("VPR BPH %%d %%lu %%lu %%s\n", id, s, i, h);
                    }
                }
                /* an object inside a larger block (an interpreter's heap page): its first words */
                vpc_rr_nest_root(0, v, v + sz);
                vpc_rr_nest(id, s, 0, v, sz < 64 ? sz : 64, 1, -1, vpc_rr_pre_hops, 0);
            }
        }
    }
}
/* an argument of the call just recorded (its IR index k), up to 8 bytes: the replay compares the call it answers
   with it, so a result recorded for one argument is not handed to a call with another (an
   800-byte block for a ~137 GB request) */
static void vpc_rr_arg(int id, int k, const void *p, unsigned long n) {
    char h[2 * 8 + 1];
    unsigned long s;
    if (!vpc_rr_on || id < 0 || id >= VPC_RR_CALLEES || !vpc_rr_seq[id] || n > 8) return;
    s = vpc_rr_seq[id] - 1;
    if (s >= VPC_RR_CAP) return;
    vpc_rr_hex(h, (const unsigned char *)p, n);
    vpc_emit("VPR A %%d %%lu %%d %%s\n", id, s, k, h);
}
static void vpc_rr_i(int id, int line, const void *r, unsigned long n, const void *fn) {
    vpc_rr_ind = 1; vpc_rr_fnv = (unsigned long)fn;
    vpc_rr(id, line, r, n);
    vpc_rr_ind = 0;
}
static void vpc_rr_sret(int id, const void *p, unsigned long n) {
    char h[2 * 64 + 1];
    unsigned long i, s;
    if (!vpc_rr_on || id < 0 || id >= VPC_RR_CALLEES) return;
    s = vpc_rr_seq[id] ? vpc_rr_seq[id] - 1 : 0;
    if (s >= VPC_RR_CAP) return;
    if (n > VPC_RR_BLOCK) n = VPC_RR_BLOCK;
    for (i = 0; i < n; i += 64) {
        unsigned long m = n - i < 64 ? n - i : 64;
        vpc_rr_hex(h, (const unsigned char *)p + i, m);
        vpc_emit("VPR W %%d %%lu 0 %%lu %%s\n", id, s, i, h);
    }
}
static void vpc_rr_post(int id, int k, const void *p, unsigned long n) {
    char h[2 * VPC_RR_BUF + 1];
    unsigned long i, j, s;
    int on_stack;
    if (!vpc_rr_on || id < 0 || id >= VPC_RR_CALLEES || k < 0 || k >= VPC_RR_ARGS) return;
    if (!p || vpc_rr_n[k] == 0) return;
    s = vpc_rr_seq[id] ? vpc_rr_seq[id] - 1 : 0;
    if (s >= VPC_RR_CAP) return;
    if (n > vpc_rr_n[k]) n = vpc_rr_n[k];
    /* what the call freed (free's own argument) is no longer readable */
    for (i = 0; i < n; i++)
        if (!vpc_addressable((unsigned long)p + i)) { n = i; break; }
    /* a scalar or word the callee changed, whole (a pointer it advanced, so the replay can
       relocate it; an int whose other bytes the harness's slot need not share) */
    /* a word in a caller's stack frame (F's own local, &start_pos) is recorded whole even where
       the call left it as it was: the harness's local does not hold the PoC run's prior value */
    on_stack = 0;
    if (n <= sizeof(void *) && __asan_locate_address) {
        /* the sanitizer says where it is: a stack variable, real or fake stack alike */
        char kind[16] = {0};
        void *ra = 0; unsigned long rs = 0;
        const char *kd = __asan_locate_address((void *)p, kind, sizeof kind, &ra, &rs);
        /* the whole variable only: a pointer into a stack buffer (acls into rbuf) is
           an input the callee reads, and its replay would overwrite the harness's bytes */
        on_stack = kd && !__builtin_strcmp(kd, "stack") && ra == (void *)p && rs <= sizeof(void *);
    }
    if (n <= sizeof(void *) && (on_stack || __builtin_memcmp(p, vpc_rr_buf[k], n))) {
        vpc_rr_hex(h, (const unsigned char *)p, n);
        vpc_emit("VPR W %%d %%lu %%d 0 %%s\n", id, s, k, h);
    } else {
        for (i = 0; i < n; ) {
            if (((const unsigned char *)p)[i] == vpc_rr_buf[k][i]) { i++; continue; }
            /* at most 64 bytes a line, so vpc_emit's buffer never cuts one */
            for (j = i; j < n && j - i < 64 && ((const unsigned char *)p)[j] != vpc_rr_buf[k][j]; j++) ;
            /* a terminator the callee wrote onto a byte the snapshot already held as zero stays with its
               string, so the replay restores it whatever the fresh memory holds (fgets) */
            if (j < n && ((const unsigned char *)p)[j] == 0 && ((const unsigned char *)p)[j - 1] != 0) j++;
            vpc_rr_hex(h, (const unsigned char *)p + i, j - i);
            vpc_emit("VPR W %%d %%lu %%d %%lu %%s\n", id, s, k, i, h);
            i = j;
        }
    }
    /* a heap block the callee hands back through the argument: its bytes, as for a result */
    for (i = 0; i + sizeof(void *) <= n; i += sizeof(void *)) {
        unsigned long v, sz, o;
        __builtin_memcpy(&v, (const unsigned char *)p + i, sizeof v);
        if (!v || !__builtin_memcmp((const unsigned char *)p + i, vpc_rr_buf[k] + i, sizeof v)
            || !__sanitizer_get_ownership((const void *)v))
            continue;
        sz = __sanitizer_get_allocated_size((const void *)v);
        vpc_emit("VPR WB %%d %%lu %%d %%lu %%lu %%lu\n", id, s, k, i, sz, v);
        if (sz > VPC_RR_BLOCK) sz = VPC_RR_BLOCK;
        for (o = 0; o < sz; o += 64) {
            unsigned long m = sz - o < 64 ? sz - o : 64;
            vpc_rr_hex(h, (const unsigned char *)v + o, m);
            vpc_emit("VPR WBH %%d %%lu %%d %%lu %%lu %%s\n", id, s, k, i, o, h);
        }
        /* its pointer words too: a root of the record's tree, under the same seen table */
        if (vpc_rr_nest_n < VPC_RR_NEST_ALL) {
            int idx = ++vpc_rr_nest_n;
            vpc_rr_nest_lo[idx] = v; vpc_rr_nest_hi[idx] = v + sz;
            vpc_emit("VPR NW %%d %%lu %%d %%d %%lu\n", id, s, idx, k, i);
            vpc_rr_nest(id, s, idx, v, sz, 1, k * 65536 + (int)i, vpc_rr_pre_hops, 0);
        }
    }
}
/* an argument that is the address of a local of F which F's own code never writes and hands to recorded
   calls only (own_outputs). Before the first such call every byte of it is uninitialized in every run, so what the
   PoC run holds there after the call is the callee's doing or a value no run defines. The bytes the call left as
   they were are recorded too (VPR WK), at the first call that receives the object: the callee wrote them with the
   value the fresh stack happened to hold (ecoff_swap_ext_in's zeros over a zero slot), and a replay
   that leaves them to the harness's stack differs from build to build. A later call records its changes only. */
static unsigned long vpc_rr_own[32];
static int vpc_rr_own_n;
static void vpc_rr_post_own(int id, int k, const void *p, unsigned long n) {
    char h[2 * 64 + 1];
    unsigned long i, j, s;
    int q;
    vpc_rr_post(id, k, p, n);
    if (!vpc_rr_on || id < 0 || id >= VPC_RR_CALLEES || k < 0 || k >= VPC_RR_ARGS) return;
    if (!p || vpc_rr_n[k] == 0 || vpc_rr_p[k] != (unsigned long)p) return;
    s = vpc_rr_seq[id] ? vpc_rr_seq[id] - 1 : 0;
    if (s >= VPC_RR_CAP) return;
    for (q = 0; q < vpc_rr_own_n; q++)
        if (vpc_rr_own[q] == (unsigned long)p) return;
    if (vpc_rr_own_n >= 32 || !__asan_locate_address) return;
    {
        /* the sanitizer says it is a stack variable and p its start: the local itself, whole */
        char kind[16] = {0};
        void *ra = 0; unsigned long rs = 0;
        const char *kd = __asan_locate_address((void *)p, kind, sizeof kind, &ra, &rs);
        if (!(kd && !__builtin_strcmp(kd, "stack") && ra == (void *)p)) return;
        if (n > rs) n = rs;
    }
    vpc_rr_own[vpc_rr_own_n++] = (unsigned long)p;
    if (n > vpc_rr_n[k]) n = vpc_rr_n[k];
    if (n <= sizeof(void *)) return;                  /* a word on the stack is recorded whole already */
    for (i = 0; i < n; ) {
        if (((const unsigned char *)p)[i] != vpc_rr_buf[k][i]) { i++; continue; }
        for (j = i; j < n && j - i < 64 && ((const unsigned char *)p)[j] == vpc_rr_buf[k][j]; j++) ;
        vpc_rr_hex(h, (const unsigned char *)p + i, j - i);
        vpc_emit("VPR WK %%d %%lu %%d %%lu %%s\n", id, s, k, i, h);
        i = j;
    }
}
/* ---- writes a recorded call makes into the carved regions that no other line restores (a
   global F reads, a field two pointers deep): the regions are snapshot before the call and every
   changed byte outside the call's own argument spans (VPR W) is "VPR RW id seq base off hex"; a
   region the call freed, or a call past the work budget, is "VPR RWX id seq" (unchecked) ---- */
extern void *__asan_region_is_poisoned(void *, unsigned long) __attribute__((weak));
static unsigned char vpc_rr_snapb[%(MAX_TOTAL_BYTES)d];
static unsigned long vpc_rr_snapn[VPC_MAXREG];
static int vpc_rr_snapr;
static unsigned long vpc_rr_work = 268435456;
static int vpc_rr_readable(unsigned long b, unsigned long n) {
    return !__asan_region_is_poisoned || !__asan_region_is_poisoned((void *)b, n);
}
static void vpc_rr_snap(void) {
    unsigned long at = 0;
    int r;
    vpc_rr_snapr = 0;
    if (!vpc_rr_on) return;
    for (r = 0; r < vpc_nreg; r++) {
        unsigned long n = vpc_size[r];
        if (at + n > sizeof vpc_rr_snapb || n > vpc_rr_work || !vpc_rr_readable(vpc_base[r], n)) n = 0;
        else __builtin_memcpy(vpc_rr_snapb + at, (const void *)vpc_base[r], n);
        vpc_rr_snapn[r] = n; at += n; vpc_rr_work -= n;
    }
    vpc_rr_snapr = vpc_nreg;
}
/* whether the aligned word at o (before the call) and q (after) are both addresses into one object, or both stack
   addresses, with no byte of it in the call's own argument spans: the call moved a pointer the region holds
   (codep++, obufp += n), which the replay repeats as a move, not as the PoC run's bytes */
static int vpc_rr_word_moved(unsigned long b, unsigned long w0, const unsigned char *o, const unsigned char *q,
                             unsigned mask) {
    unsigned long ov, nv, ra1 = 0, rs1 = 0, ra2 = 0, rs2 = 0, a; int k1, k2, k, t;
    __builtin_memcpy(&ov, o, 8); __builtin_memcpy(&nv, q, 8);
    if (ov == nv || !ov || !nv) return 0;
    for (t = 0; t < 8; t++)
        for (a = b + w0 + t, k = 0; k < VPC_RR_ARGS; k++)
            if ((mask >> k & 1) && vpc_rr_n[k] && a >= vpc_rr_p[k] && a < vpc_rr_p[k] + vpc_rr_n[k]) return 0;
    k1 = vpc_rr_what(ov, &ra1, &rs1); k2 = vpc_rr_what(nv, &ra2, &rs2);
    if (k1 == 3 && k2 == 3) return 1;
    return (k1 == 1 || k1 == 2) && (k2 == 1 || k2 == 2) && ra1 == ra2;
}
static void vpc_rr_diff(int id, unsigned mask) {
    char h[2 * 64 + 1];
    unsigned long at = 0, s, i, j, a;
    int r, k, unchecked = 0;
    if (!vpc_rr_on || id < 0 || id >= VPC_RR_CALLEES) return;
    s = vpc_rr_seq[id] ? vpc_rr_seq[id] - 1 : 0;
    if (s >= VPC_RR_CAP) return;
    for (r = 0; r < vpc_rr_snapr; r++) {
        unsigned long n = vpc_rr_snapn[r], b = vpc_base[r];
        const unsigned char *o = vpc_rr_snapb + at, *q = (const unsigned char *)b;
        at += n;
        if (n != vpc_size[r]) { unchecked = 1; continue; }
        if (n > vpc_rr_work || !vpc_rr_readable(b, n)) { unchecked = 1; continue; }
        vpc_rr_work -= n;
        for (i = 0; i < n; ) {
            /* a byte inside one of the call's own argument spans is a VPR W line already */
            for (a = b + i, k = 0; k < VPC_RR_ARGS; k++)
                if ((mask >> k & 1) && vpc_rr_n[k] && a >= vpc_rr_p[k] && a < vpc_rr_p[k] + vpc_rr_n[k]) break;
            if (q[i] == o[i] || k < VPC_RR_ARGS) { i++; continue; }
            {   /* an aligned word that pointed into an object and still does: the move, with the bytes */
                unsigned long w0 = i & ~7UL, ov, nv;
                if (w0 + 8 <= n && vpc_rr_word_moved(b, w0, o + w0, q + w0, mask)) {
                    __builtin_memcpy(&ov, o + w0, 8); __builtin_memcpy(&nv, q + w0, 8);
                    vpc_rr_hex(h, q + w0, 8);
                    vpc_emit("VPR RWP %%d %%lu %%lu %%lu %%ld %%s\n", id, s, b, w0, (long)(nv - ov), h);
                    i = w0 + 8; continue;
                }
            }
            for (j = i; j < n && j - i < 64 && q[j] != o[j]; j++) ;
            vpc_rr_hex(h, q + i, j - i);
            vpc_emit("VPR RW %%d %%lu %%lu %%lu %%s\n", id, s, b, i, h);
            i = j;
        }
    }
    if (unchecked) vpc_emit("VPR RWX %%d %%lu\n", id, s);
}
static void vp_carve_finish(void) {
    int r;
    for (r = 0; r < vpc_nreg; r++) vpc_scan(r);   /* roots already seeded by the splice */
    vpc_armed = 0;
    vpc_signal(VPC_SIGSEGV, vpc_old_segv);                /* restore so the real fault reports */
    vpc_signal(VPC_SIGBUS, vpc_old_bus);
    vpc_emit("VPC END\n");
    vpc_rr_on = 1;                                /* from here on, F's calls are recorded */
}
"""


def carver_c(paths=None):
    return CARVER % dict(MAX_REGION_BYTES=MAX_REGION_BYTES, MAX_TOTAL_BYTES=MAX_TOTAL_BYTES,
                         MAX_DEPTH=MAX_DEPTH, MAX_REGIONS=MAX_REGIONS,
                         NULL_GUARD=NULL_GUARD, HEX_CHUNK=HEX_CHUNK, RR_PATHS=rr_paths_c(paths))


RR_ANY_ARG = 0xffff           # a root's offset in vpc_rr_loose: every block written through that argument


def _rr_root(key):
    """The recorder's code for a root of result_reads: -1 the result, arg * 65536 + off a block
    written through an argument (off "*": RR_ANY_ARG)."""
    if key == "ret":
        return -1
    _o, a, off = key.split(":")
    return int(a) * 65536 + (RR_ANY_ARG if off == "*" else int(off))


def rr_paths(calls, ids):
    """(ids bounded, [(id, root)] loose, [(id, root, hops, tree)]): the recorder's tables of F's
    read paths through its calls' results, from call_sites' reads, for the callees in `ids`."""
    rd, loose, paths = [], [], set()
    for nm, cid in sorted((ids or {}).items(), key=lambda kv: kv[1]):
        reads = ((calls or {}).get(nm) or {}).get("reads")
        if reads is None:
            continue
        rd.append(cid)
        loose += [(cid, _rr_root(k)) for k in reads.get("loose") or []]
        for k, accs in reads.items():
            if k == "loose":
                continue
            for kind, hops, _off, _size, _tag in accs:
                if len(hops) <= 8:
                    paths.add((cid, _rr_root(k), tuple(hops), kind == "tree"))
    return rd, loose, sorted(paths, key=repr)


def rr_paths_c(paths):
    """C for rr_paths' tables (none given: every root records every word)."""
    rd, loose, ps = paths or ([], [], [])
    hop = lambda h: "VPC_RR_ANY" if h is None else "%dL" % h
    return "\n".join([
        "static const int vpc_rr_rd[] = {%s};" % ", ".join(["%d" % i for i in rd] + ["-1"]),
        "static const int vpc_rr_loose[][2] = {%s};" % ", ".join(
            ["{%d, %d}" % (i, r) for i, r in loose] + ["{-1, 0}"]),
        "static const struct vpc_rr_path vpc_rr_paths[] = {%s};" % ", ".join(
            ["{%d, %d, %d, %d, {%s}}" % (i, r, len(h), int(t), ", ".join(map(hop, h)) or "0")
             for i, r, h, t in ps] + ["{-1, 0, 0, 0, {0}}"])])


# allocator.json's expressions, evaluated on the carved call with F's parameters as its own
# (prototyped on F's header line, defined after the carver). A fault is caught by the
# carver's guard and recorded, so the carve still completes.
EXTENT_DECL = "static void vpc_extent_at(%s); "
EXTENT_C = r"""
/* ---- object extent: allocator.json's expressions at F's entry ---- */
static void vpc_extent_at(%(params)s) {
    volatile int vpc_stage = 0;
    volatile unsigned long vpc_p = 0, vpc_s = 0;
    vpc_armed = 1;
    if (vpc_sigsetjmp(vpc_jb, 1) == 0) {
        vpc_p = (unsigned long)(const void *)(%(pointer)s);
        vpc_stage = 1;
        vpc_s = (unsigned long)(%(size)s);
        vpc_stage = 2;
    }
    vpc_armed = 0;
    if (vpc_stage == 2) vpc_emit("VPC EXTENT %%lu %%lu\n", vpc_p, vpc_s);
    else vpc_emit("VPC EXTENT fault %%s\n", vpc_stage ? "size" : "pointer");
}
"""


def _param_decls(params):
    return ", ".join(f"{t} {n}" for t, n in params) or "void"


def extent_c(params, extent):
    return EXTENT_C % dict(params=_param_decls(params), pointer=extent["pointer"],
                           size=extent["size"])


# ---- the generated root seeding: one root per pointer arg, plus file-scope globals ----
def args_splice(params, globals_):
    """The statements spliced inside F (parameters in scope) that record every argument
    and seed the work list with the roots.

    A pointer argument becomes a root region (role "arg"); an integer or opaque argument
    is recorded by value. A file-scope global F or a same-file callee names is a root
    region (role "global") with its C name, so a break in that chain is visible."""
    body = ["vpc_follow = 1;"]       # the fallback probe follows reached words
    late = []
    for i, (t, n) in enumerate(params):
        if "*" in t:
            body.append(f'vpc_arg_ptr({i}, "{n}", (unsigned long)(void*)({n}));')
        elif re.match(r"^(const\s+)?(unsigned\s+|signed\s+)?(char|short|int|long|long long|"
                      r"[us]?int\d+_t|size_t|ssize_t|off_t|time_t|_Bool)\b", t.strip()):
            body.append(f'vpc_arg_int({i}, "{n}", (long long)({n}));')
        elif _FLOAT_ARG.match(t.strip()):
            body.append(f'vpc_arg_float({i}, "{n}", (double)({n}));')
        else:
            late.append(f'vpc_arg_scalar({i}, "{n}", &({n}), sizeof({n}), __builtin_classify_type({n}));')
    for g in globals_:
        # &g is valid only for a true file-scope object; the trial build drops any that
        # does not compile.
        body.append(f'vpc_arg_global("{g}", (unsigned long)(void*)&({g}));')
    # last, so a by-value aggregate's pointer words find the regions the roots carved
    return " ".join(body + late)


_FLOAT_ARG = re.compile(r"^(const\s+)?(float|double|long double)$")
# a parameter whose written type may hide a pointer, as a pointer that builds for any type
_AS_PTR = "__builtin_choose_expr(__builtin_classify_type(%s) == 5, %s, (void *)0)"
_INT_ARG = re.compile(r"^(const\s+)?(unsigned\s+|signed\s+)?(char|short|int|long|long long|"
                      r"[us]?int\d+_t|size_t|ssize_t|off_t|time_t|_Bool)\b")


def _obj_key(root, hops, k):
    """One carved object: the root and the offsets of the first k hops that reach it."""
    rk = ("param", root["param"]) if "param" in root else ("global", root.get("global"))
    return rk, tuple(int(h["off"]) for h in hops[:k])


def left_margins(rules):
    """{object key: lo <= 0}: the lowest offset any rule reads from an object below where its
    pointer lands (a hop's word at cur[-1], a terminal read at a negative offset). Taken over
    every rule, so each rule that reaches the object carves it with the same lower edge."""
    lo = {}
    for r in rules or []:
        hops = r.get("hops") or []
        for k, h in enumerate(hops):
            if int(h["off"]) < 0 and not h.get("each"):
                key = _obj_key(r["root"], hops, k)
                lo[key] = min(lo.get(key, 0), int(h["off"]))
        t = int((r.get("object") or {}).get("lo") or 0)
        if t < 0:
            key = _obj_key(r["root"], hops, len(hops))
            lo[key] = min(lo.get(key, 0), t)
    return lo


def sized_extents(rules):
    """{object key: bytes}: the largest size any rule asks of an object from where its pointer lands (a hop's
    object sized to hold its word, a terminal's size or array). Taken over every rule, so the first rule that
    reaches the object carves what every rule reads of it. A rule asking the whole allocation (an
    enclosing terminal, an `each` hop) is not counted: it asks no size."""
    hi = {}
    for r in rules or []:
        hops = r.get("hops") or []
        for k, h in enumerate(hops):
            if not h.get("each"):
                key = _obj_key(r["root"], hops, k)
                hi[key] = max(hi.get(key, 0), int(h["size"]))
        obj = r.get("object") or {}
        if not obj.get("enclosing"):
            arr = obj.get("array") or {}
            key = _obj_key(r["root"], hops, len(hops))
            hi[key] = max(hi.get(key, 0), int(obj.get("size") or 0),
                          int(arr.get("stride") or 0) * int(arr.get("count") or 0))
    return hi


def rules_splice(params, rules):
    """The statements spliced inside F for a criteria-directed carve.

    One vpc_rule per follow-rule: a static hop array and a call whose root address is the
    parameter (or &global) in scope. Pointer arguments keep an ARG record (idx >= 0);
    integer/opaque arguments keep vpc_arg_int/opaque, so ARG records and witness.json are
    the seed-all probe's. Enclosing (target) rules are emitted first, so an interior sized object
    de-duplicates into the allocation it lives in rather than splitting it. The hop arrays
    are declared before the calls so the block is valid C89 (declarations before statements).
    """
    decls, calls = [], ["vpc_follow = 0;"]   # criteria carving never follows off-criteria words
    late = []
    by_param, path = {}, []
    for r in rules or []:
        root = r["root"]
        # an argument rule carves the whole argument object: a zero-hop, non-array rule on a
        # parameter. Everything else (a deref chain, the array terminal, the index) is a path.
        if ("param" in root and not r["hops"] and not (r["object"].get("array"))
                and r["role"] in ("target", "arg")):
            by_param.setdefault(root["param"], r)
        else:
            path.append(r)

    h = [0]
    margin = left_margins(rules)
    most = sized_extents(rules)

    def hop_array(root, hops):
        if not hops:
            return "0", 0
        nm = f"vph{h[0]}"; h[0] += 1
        init = ", ".join("{%d, %dUL, %d, %d}" % (int(x["off"]), max(int(x["size"]), most.get(_obj_key(root, hops, k), 0)),
                                                 int(x.get("each") or 0), margin.get(_obj_key(root, hops, k), 0))
                         for k, x in enumerate(hops))
        decls.append(f"const struct vpc_hop {nm}[] = {{{init}}};")
        return nm, len(hops)

    def emit_rule(idx, name, root_expr, r):
        hp, nh = hop_array(r["root"], r["hops"])
        obj = r["object"]
        arr = obj.get("array") or None
        arr_bytes = int(arr["stride"]) * int(arr["count"]) if (arr and arr.get("count")) else 0
        tlo = margin.get(_obj_key(r["root"], r["hops"], len(r["hops"])), 0)
        size = max(int(obj["size"]), most.get(_obj_key(r["root"], r["hops"], len(r["hops"])), 0))
        if tlo:
            calls.append('vpc_rule_lo(%d, "%s", (unsigned long)(void*)(%s), %s, %d, %dUL, %dUL, %d, "%s", %dL);'
                         % (idx, name, root_expr, hp, nh, size, arr_bytes,
                            1 if obj["enclosing"] else 0, r["role"], tlo))
            return
        calls.append('vpc_rule(%d, "%s", (unsigned long)(void*)(%s), %s, %d, %dUL, %dUL, %d, "%s");'
                     % (idx, name, root_expr, hp, nh, size, arr_bytes,
                        1 if obj["enclosing"] else 0, r["role"]))

    # pointer arguments, enclosing (target) first so interiors de-duplicate into it
    ptr_idx = [i for i, (t, _n) in enumerate(params) if "*" in t]
    ordered = sorted(ptr_idx, key=lambda i: (
        not (i in by_param and by_param[i]["object"]["enclosing"]), i))
    for i in ordered:
        _t, n = params[i]
        r = by_param.get(i)
        if r is not None:
            emit_rule(i, n, n, r)
        else:                                   # a pointer arg with no rule: seed it plainly
            calls.append(f'vpc_arg_ptr({i}, "{n}", (unsigned long)(void*)({n}));')
    # integer/opaque arguments, recorded by value
    for i, (t, n) in enumerate(params):
        if "*" in t:
            continue
        scalar = f'vpc_arg_scalar({i}, "{n}", &({n}), sizeof({n}), __builtin_classify_type({n}));'
        if _INT_ARG.match(t.strip()):
            calls.append(f'vpc_arg_int({i}, "{n}", (long long)({n}));')
        elif _FLOAT_ARG.match(t.strip()):
            calls.append(f'vpc_arg_float({i}, "{n}", (double)({n}));')
        elif i in by_param:
            # a typedef'd type the IR's rule calls a pointer: the rule where it is one
            calls.append(f'if (__builtin_classify_type({n}) == 5) {{')
            emit_rule(i, n, _AS_PTR % (n, n), by_param[i])
            calls.append(f'}} else {scalar}')
        else:
            late.append(scalar)
    # path rules (the array terminal, the index, loads_through); no ARG record. Enclosing
    # first here too, so a sized read through the same pointer de-duplicates into the whole
    # allocation rather than carving it short. The callees' reads (carvecrit Step 9), then F's
    # own reads on every path (Step 10) come last, so the earlier rules keep their budget priority
    late_why = {"callee.reads": 1, "own.reads": 2}
    for r in sorted(path, key=lambda r: (late_why.get(r.get("why"), 0), not r["object"]["enclosing"])):
        root = r["root"]
        if "global" in root:
            calls_name = root["global"]
            emit_rule(-1, calls_name, f'&({calls_name})', r)
        elif "param" in root and 0 <= root["param"] < len(params):
            t, n = params[root["param"]]
            emit_rule(-1, n, n if "*" in t else _AS_PTR % (n, n), r)
    # last, so a by-value aggregate's pointer words find the regions the rules carved
    return " ".join(decls + calls + late)


# ---- file-scope globals referenced by F or a same-file callee ----
DEFN = re.compile(r"^[A-Za-z_][\w\s\*]*?\b([A-Za-z_]\w*)\s*(\[[^\];]*\])?\s*(=|;)")


def file_globals(lines):
    """Names of file-scope object definitions, a conservative scan at column 0 outside
    functions. Returns a set; the trial build validates each."""
    names, depth = set(), 0
    for ln in lines:
        s = ln.rstrip("\n")
        if s[:1] in ("#", "/", "*", " ", "\t", "}", "{", ")"):
            depth += s.count("{") - s.count("}")
            continue
        depth += s.count("{") - s.count("}")
        if depth != 0:
            continue
        if "(" in s.split("=")[0]:            # a prototype or function header, not an object
            continue
        m = DEFN.match(s)
        if m and not s.lstrip().startswith(("typedef", "struct", "union", "enum", "return")):
            names.add(m.group(1))
    return names


# an assignment to NAME, an element of it or its increment, not a member of that name nor a comparison
_ASSIGNED = (r"(?<![\w.>])%s\b\s*(?:\[[^\]]*\]\s*)*(?:(?<![=!<>])=(?!=)|\+\+|--|[-+*/%%|&^]=|<<=|>>=)"
             r"|(?:\+\+|--)\s*%s\b")


def callee_written_globals(lines, callees, names):
    """The file-scope objects of `names` that a recorded callee defined in this file assigns, by a scan of its text
    (NAME = v, NAME[i] = v, NAME++, NAME += n): the module's own state a replayed call moves. The capture carves each
    as a region and diffs it around the recorded calls (VPR RW, RWP), and the harness binds the region to the
    module's storage, so the replay moves the module's own."""
    import from_task
    out = set()
    for fn in sorted(callees or {}):
        if not re.fullmatch(r"[A-Za-z_]\w*", fn) or not from_task.defines_function(lines, fn):
            continue
        a, b, _ = from_task.function_by_name(lines, fn)
        text = "\n".join(lines[a - 1:b])
        for n in names:
            if n not in out and re.search(_ASSIGNED % (re.escape(n), re.escape(n)), text):
                out.add(n)
    return sorted(out)


def referenced_globals(lines, fn, names):
    """The globals from `names` that F or a same-file callee references by identifier."""
    import from_task
    if not names:
        return []
    a, b, _ = from_task.function_by_name(lines, fn)
    text = "\n".join(lines[a - 1:b])
    # one level of same-file callees: identifiers in F that are themselves defined here
    defined = {n for n in names}
    idents = set(re.findall(r"\b[A-Za-z_]\w*\b", text))
    hits = {n for n in names if n in idents}
    return sorted(hits & defined)


# ---- docker helpers ----
def dk(remote, args, **kw):
    cmd = (["ssh", "-o", "BatchMode=yes", remote] + [shlex.join(args)]) if remote else args
    return subprocess.run(cmd, capture_output=True, text=True, errors="replace", **kw)


# The image's compiler aborts now and then (AFL++'s passes): a crash is retried as it was,
# never read as the configuration not building.
CRASH_BUILDS = 8
_CRASH = re.compile(r"frontend command failed|PLEASE submit a bug report|Stack dump:")


def compiler_crashed(shown):
    """Whether a failed build's error lines show the compiler crashing, not an error in the code."""
    return bool(_CRASH.search(shown or ""))


def unbuilt_sites(shown, path, wrapped):
    """{site: the error} for the wrapped call sites the build's errors name: an error in F's file (PATH) on a
    line of a wrapped call (WRAPPED, wrap_calls.lines: per site the first and last line of each), the innermost
    where calls nest. Such a site is left unwrapped (its "unbuilt" reason, wrap_calls) and the others keep
    their recording."""
    out = {}
    err = re.compile(r"^(?:[^\s:]*/)?%s:(\d+):\d+: (?:fatal )?error: ([^\n]*)" % re.escape(os.path.basename(path)),
                     re.M)
    for m in err.finditer(shown or ""):
        ln = int(m.group(1))
        at = [(b - a, nm) for nm, spans in sorted((wrapped or {}).items()) for a, b in spans if a <= ln <= b]
        for _w, nm in [x for x in at if x[0] == min(at)[0]]:
            out.setdefault(nm, m.group(2).strip()[:160])
    return out


def build_through_crashes(build, *a, **k):
    """build(*a, **k), built again while the compiler crashes, up to CRASH_BUILDS builds in all."""
    for i in range(CRASH_BUILDS):
        built, shown = build(*a, **k)
        if built != "failed" or not compiler_crashed(shown) or i == CRASH_BUILDS - 1:
            return built, shown
        print("  capture: the compiler crashed building the probe; building again")
    return built, shown


def sh_in(remote, container, script, timeout=7200, stdin=None):
    inner = ["docker", "exec"] + (["-i"] if stdin is not None else []) + \
            [container, "bash", "-lc", script]
    if remote:
        cmd = ["ssh", "-o", "BatchMode=yes", remote, shlex.join(inner)]
    else:
        cmd = inner
    try:
        # the program's bytes round-trip unchanged (a source file need not be UTF-8)
        return subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                              errors="surrogateescape", timeout=timeout, input=stdin)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess([], 124, "", "timed out")


# ---- report parsing ----
SUMMARY = re.compile(r"SUMMARY: AddressSanitizer: (\S+) (/\S+?):(\d+)(?::\d+)?")
ADDR = re.compile(r"on address 0x([0-9a-f]+)")
# older ASan says "to the right of" / "to the left of", clang 15 on "after" / "before"
LOCATED = re.compile(r"located (\d+) bytes (?:to the )?(right|left|after|before) (?:of )?(\d+)-byte region "
                     r"\[0x([0-9a-f]+),0x([0-9a-f]+)\)")
SIDE = {"after": "right", "before": "left"}
# a global the sanitizer describes beside the address (it may describe both neighbours; the nearer is the object, as
# from_task.reported_object reads it), and a stack object of the faulting frame, located from the frame's offset
GLOBAL_LOCATED = re.compile(r"located (\d+) bytes (?:to the )?(right|left|after|before|inside) (?:of )?global variable "
                            r"'([^']+)' defined in '[^']*' \(0x([0-9a-f]+)\) of size (\d+)")
STACK_AT = re.compile(r"is located in stack of thread T\d+ at offset (\d+) in frame")
STACK_OBJ = re.compile(r"^\s*\[(\d+), (\d+)\) '([^']+)'", re.M)


def _stack_object(objs, off):
    """The frame object the access at `off` went past (from_task.stack_object's rule): the one holding it, else the
    one ending at it, else the nearer neighbour."""
    inside = [o for o in objs if o[0] <= off < o[1]] or [o for o in objs if o[1] == off]
    if inside:
        return inside[0]
    before = max((o for o in objs if o[1] < off), key=lambda o: o[1], default=None)
    after = min((o for o in objs if o[0] > off), key=lambda o: o[0], default=None)
    if before and after:
        return before if off - before[1] <= after[0] - off else after
    return before or after


def parse_report(text):
    out = {}
    m = SUMMARY.search(text)
    if m:
        out["kind"] = m.group(1)
        out["file"] = m.group(2)
        out["line"] = int(m.group(3))
    m = ADDR.search(text)
    if m:
        out["fault_addr"] = int(m.group(1), 16)
    m = LOCATED.search(text)
    if m:
        out["past_bytes"] = int(m.group(1))
        out["side"] = SIDE.get(m.group(2), m.group(2))
        out["object_size"] = int(m.group(3))
        out["region_lo"] = int(m.group(4), 16)
        out["region_hi"] = int(m.group(5), 16)
        out["object_kind"] = "heap"
    near = sorted(GLOBAL_LOCATED.finditer(text), key=lambda g: (g.group(2) != "inside", int(g.group(1))))
    if "region_lo" not in out and near:
        g = near[0]
        lo, size = int(g.group(4), 16), int(g.group(5))
        out.update(past_bytes=int(g.group(1)), side=SIDE.get(g.group(2), g.group(2)), object_size=size,
                   region_lo=lo, region_hi=lo + size, object_kind="global", object_name=g.group(3))
    st = STACK_AT.search(text)
    if "region_lo" not in out and st and out.get("fault_addr") is not None:
        off = int(st.group(1))
        objs = [(int(b), int(e), n) for b, e, n in STACK_OBJ.findall(text[st.end():])]
        o = _stack_object(objs, off) if objs else None
        if o:
            base = out["fault_addr"] - off
            side = "left" if off < o[0] else "right" if off >= o[1] else "inside"
            out.update(past_bytes=(o[0] - off if side == "left" else off - o[1] if side == "right" else off - o[0]),
                       side=side, object_size=o[1] - o[0], region_lo=base + o[0], region_hi=base + o[1],
                       object_kind="stack", object_name=re.sub(r"\.i$", "", o[2]))
    m = re.search(r"(READ|WRITE) of size (\d+)", text)
    if m:
        out["write"] = m.group(1) == "WRITE"
        out["access_bytes"] = int(m.group(2))
    return out


def name_addresses(remote, container, exe, addrs):
    """{address: function name} for code addresses of the PoC run, named in the image with
    llvm-symbolizer or addr2line on the PoC's executable; an address it cannot name is left out."""
    start, path = exe
    if not addrs or not path:
        return {}
    # a position-dependent executable runs at its link address; a PIE is named by offset
    q = lambda a: hex(int(a) if start < 0x10000000 else int(a) - start)
    qs = sorted({q(a) for a in addrs})
    obj, at = shlex.quote(path), " ".join(qs)
    run = ("S=$(command -v llvm-symbolizer || ls /usr/local/bin/llvm-symbolizer* 2>/dev/null | head -1); "
           f'if [ -n "$S" ]; then "$S" --functions=linkage --inlining=false --obj={obj} {at}; '
           f"else addr2line -f -e {obj} {at}; fi")
    out = (sh_in(remote, container, run).stdout or "").split("\n")
    # each answer is a name line and a file:line line; a name has no colon
    fn = [ln.strip() for ln in out if ln.strip() and ":" not in ln]
    names = ({a: n for a, n in zip(qs, fn) if n != "??"} if len(fn) == len(qs) else {})
    return {int(a): names[q(a)] for a in addrs if q(a) in names}


def entry_addresses(remote, container, exe, addrs):
    """The addresses among `addrs` that are exactly a function symbol's start in the PoC's executable
    (nm's defined text symbols), as a set; None where nm gives no answer. A word inside a function, or a
    data word that happens to fall in the text (image data, for example), is not an entry."""
    start, path = exe
    if not addrs or not path:
        return set()
    q = lambda a: "%016x" % (int(a) if start < 0x10000000 else int(a) - start)
    qs = sorted({q(a) for a in addrs})
    run = ("nm --defined-only %s 2>/dev/null | awk '$2 ~ /^[TtWw]$/ {print $1}' | tr 'A-F' 'a-f' | grep -x -F %s; "
           "echo VPC_NM_DONE ${PIPESTATUS[0]}" % (shlex.quote(path), " ".join("-e " + x for x in qs)))
    r = sh_in(remote, container, run)
    out = (r.stdout or "").split()
    if "VPC_NM_DONE" not in out or out[out.index("VPC_NM_DONE") + 1:out.index("VPC_NM_DONE") + 2] != ["0"]:
        return None
    hit = set(out[:out.index("VPC_NM_DONE")])
    return {int(a) for a in addrs if q(a) in hit}


def name_functions(remote, container, exe, regions):
    """Name, in the image, the function each code word of the carve points to (VPC CODE),
    with llvm-symbolizer or addr2line on the PoC's executable, and record whether the word is exactly
    that function's entry (`exact`: True, False, or None where nm gave no answer). Returns how many
    were named."""
    words = [f for r in regions for f in r.get("functions") or []]
    if not words or not exe[1]:
        return 0
    names = name_addresses(remote, container, exe, [int(f["addr"]) for f in words])
    entries = entry_addresses(remote, container, exe, [int(f["addr"]) for f in words])
    for f in words:
        f["function"] = names.get(int(f["addr"]))
        f["exact"] = None if entries is None else int(f["addr"]) in entries
    return sum(1 for f in words if f["function"])


def split_indirect(records, sites, names):
    """F's calls through function pointers, recorded per call site (`vpic:L:C`), keyed by site and
    resolved target: the records of each site go to `vpic:L:C:<target>` (`names`: {address: name}),
    numbered again from 0 per key, each keeping its seq at the site (site_seq) and its target
    address (fn). A call whose target has no name is no record (the boundary). Returns (records,
    calls.sites: per site its line, col, slot, ftype, calls and targets, and "skipped" where the
    capture did not wrap it)."""
    out, info = {}, {}
    for nm, s in sorted((sites or {}).items()):
        if not s.get("indirect"):
            continue
        info[nm] = {"line": s.get("line"), "col": s.get("col"), "slot": s.get("slot"),
                    "ftype": s.get("ftype"), "calls": 0, "targets": {}, "unnamed": 0}
        if s.get("skipped"):
            info[nm]["skipped"] = s["skipped"]
    for nm, recs in (records or {}).items():
        if nm not in info:
            out[nm] = recs
            continue
        for r in recs:
            info[nm]["calls"] += 1
            t = names.get(int(r.get("fn") or 0))
            if not t:
                info[nm]["unnamed"] += 1
                continue
            key = "%s:%s" % (nm, t)
            info[nm]["targets"][t] = info[nm]["targets"].get(t, 0) + 1
            out.setdefault(key, []).append(dict(r, seq=len(out.get(key, [])), site_seq=int(r["seq"])))
    return out, info


def live_entry(text):
    """The entry of F live at the fault, from the probe's VPCK (entry n) and VPCX (n returned,
    p live after) lines up to the sanitizer's summary: the last event names it. A recursive F
    whose last entry returned before the fault is carved at the frame that faults, not at that
    last entry; with no live entry, the last entry. 0: F never entered."""
    last, live = 0, None
    for line in text.split("\n"):
        w = line.split()
        if line.startswith("VPCK ") and len(w) > 1:
            last = live = int(w[1])
        elif line.startswith("VPCX ") and len(w) > 2:
            live = int(w[2])
        elif "SUMMARY: AddressSanitizer" in line:
            break
    return live or last


def live_unbuilt(shown):
    """Whether a failed probe build failed on the live-entry variable (LIVE_DECL): the probe is then
    built without it and the last entry carved, and the log says so."""
    return any(("vpc_live_" in ln or "vpc_leave" in ln) and ("error" in ln or "cleanup" in ln)
               for ln in (shown or "").splitlines())


def parse_carve(text, extent=False):
    """The VPC block into regions/args/pointers. Bytes reassembled from the chunk lines.
    With `extent`, also its VPC EXTENT record: {addr, size}, {fault: the expression}, or None."""
    regions, args, pointers, unres, codes = {}, [], {}, {}, {}
    bytes_by = {}
    ext = None
    exe = (0, None)
    in_block = False
    for line in text.split("\n"):
        if line.startswith("VPC BEGIN"):
            in_block = True
            regions, args, pointers, unres, bytes_by, codes = {}, [], {}, {}, {}, {}
            ext = None
            continue
        if line.startswith("VPC END"):
            in_block = False
            continue
        if not in_block:
            continue
        p = line.split()
        if p[:1] == ["VPC"] and len(p) >= 2 and p[1] == "REGION":
            _, _, rid, role, base, size, alloc, own, shadow, kind, gname = p[:11]
            rid = int(rid)
            regions[rid] = {"id": rid, "role": role, "base_addr": base, "size": int(size),
                            "alloc_size": None if alloc == "-1" else int(alloc),
                            "alloc_kind": kind, "ownership": own == "1",
                            "shadow_span": None if shadow == "-1" else int(shadow),
                            "global_name": None if gname == "-" else gname,
                            "read_only": len(p) > 11 and p[11] == "1"}
            pointers.setdefault(rid, []); unres.setdefault(rid, []); bytes_by.setdefault(rid, {})
        elif p[1:2] == ["BYTES"]:
            rid, off = int(p[2]), int(p[3])
            bytes_by.setdefault(rid, {})[off] = p[4] if len(p) > 4 else ""
        elif p[1:2] == ["PTR"]:
            rid, off, to, tooff = int(p[2]), int(p[3]), int(p[4]), int(p[5])
            pointers.setdefault(rid, []).append({"off": off, "to_region": to, "to_off": tooff})
        elif p[1:2] == ["EXE"] and len(p) >= 3:
            exe = (int(p[2]), p[3] if len(p) > 3 and p[3] != "-" else None)
        elif p[1:2] == ["CODE"]:
            rid, off, addr = int(p[2]), int(p[3]), int(p[4])
            codes.setdefault(rid, []).append({"off": off, "addr": str(addr), "function": None})
        elif p[1:2] == ["UNRES"]:
            rid, off, addr, reason = int(p[2]), int(p[3]), int(p[4]), p[5]
            unres.setdefault(rid, []).append({"off": off, "addr": str(addr), "reason": reason})
        elif p[1:2] == ["ARG"]:
            idx, name, kind = int(p[2]), p[3], p[4]
            a = {"index": idx, "name": name}
            if kind == "null":
                a["kind"] = "null"
            elif kind == "int":
                a["kind"] = "int"; a["value"] = int(p[5])
            elif kind == "float":
                a["kind"] = "float"; a["bits"] = int(p[5])
            elif kind == "ptr":
                a["kind"] = "ptr"; a["to_region"] = int(p[5]); a["to_off"] = int(p[6])
            elif kind == "bytes":
                a["kind"] = "bytes"; a["hex"] = p[5] if len(p) > 5 else ""; a["pointers"] = []
            elif kind == "ptrcut":
                a["kind"] = "ptr"; a["to_region"] = None; a["to_off"] = None
                a["addr"] = str(int(p[5]))
            else:
                a["kind"] = "opaque"
            args.append(a)
        elif p[1:2] == ["ARGPTR"]:
            idx, off, to, tooff = int(p[2]), int(p[3]), int(p[4]), int(p[5])
            for a in args:
                if a["index"] == idx and a["kind"] == "bytes":
                    a["pointers"].append({"off": off, "to_region": to, "to_off": tooff})
        elif p[1:2] == ["EXTENT"]:
            ext = ({"fault": p[3] if len(p) > 3 else "pointer"} if p[2:3] == ["fault"]
                   else {"addr": int(p[2]), "size": int(p[3])})
    for rid, r in regions.items():
        chunks = bytes_by.get(rid, {})
        hexed = "".join(chunks[o] for o in sorted(chunks))
        r["_bytes_hex"] = hexed
        r["pointers"] = sorted(pointers.get(rid, []), key=lambda d: d["off"])
        r["unresolved_pointers"] = sorted(unres.get(rid, []), key=lambda d: d["off"])
        r["functions"] = sorted(codes.get(rid, []), key=lambda d: d["off"])
    parse_carve.exe = exe
    if extent:
        return [regions[k] for k in sorted(regions)], args, ext
    return [regions[k] for k in sorted(regions)], args


# ---- instrument, build, run ----
PROBE_MARK = "/* ---- carve_state.py probe"
# F's entry stays live until F returns (vpc_leave), however it returns
LIVE_DECL = "int vpc_live_ __attribute__((cleanup(vpc_leave), unused)) = vpc_cur; "


def declean(src):
    """The original source, with the probe removed: the appended carver, the header-line
    declarations and the inside-F splice. A no-op on an un-instrumented file, so the
    signature parses the same whether the container is fresh or a reused build."""
    src = src.split(PROBE_MARK, 1)[0]
    src = src.replace(HELPERS_DECL, "").replace(RR_DECL, "")
    src = re.sub(r"static void vpc_extent_at\([^;]*\); ", "", src)
    src = re.sub(r" if \(vp_carve_begin\(\)\) \{.*?vp_carve_finish\(\); \} ", "", src)
    # the hidden calls' macro headers went in on blank lines (instrument)
    src = re.sub(r'^#include "vpc_rr_[\w$]+\.h"$', "", src, flags=re.M)
    return src.replace(LIVE_DECL, "")


def spliceable_rules(rules, src):
    """The rules the splice can name in `src`: one rooted at a global the program's file never
    spells (a closure stand-in the analysed module renamed, closure_<name>) is left out, so the
    probe builds and the carve is taken as without it. None stays None."""
    if rules is None:
        return None
    words = set(re.findall(r"[A-Za-z_]\w*", src))
    return [r for r in rules if "global" not in (r.get("root") or {}) or r["root"]["global"] in words]


def instrument(src, fn, params, globals_, rules=None, extent=None, calls=None, hidden=True, live=True,
               macros="", state_globals=()):
    """The source with the probe spliced into F. `extent` ({pointer, size}, from
    allocator.json) also evaluates the object's extent on the carved call. `calls`
    (call_sites) also wraps F's calls so the probe records their results; the recorder
    ids are left in instrument.ids."""
    import from_task
    lines = src.split("\n")
    a, b, header = from_task.function_by_name(lines, fn)
    instrument.ids, instrument.headers = {}, {}
    if calls:
        start = sum(len(x) + 1 for x in lines[:a])
        end = sum(len(x) + 1 for x in lines[:min(b + 1, len(lines))])
        wrapped, instrument.ids = wrap_calls(src, start, end, calls, hidden_macros=hidden, macros=macros)
        hid = dict(wrap_calls.hidden)
        # the macros go in by an #include on a blank line before F's header (and their #undef
        # on one after F), so no line moves; with no such line the hidden callees are dropped
        at = _free_line(lines, a - 2, -1, -1, hid) if hid else None
        til = _free_line(lines, b, 1, len(lines), hid) if hid else None
        if hid and at is None:
            wrapped, instrument.ids = wrap_calls(src, start, end, calls, macros=macros)
            hid = {}
        if len(wrapped.split("\n")) == len(lines):
            lines = wrapped.split("\n")
            if hid:
                beg, fin = hidden_header(calls, hid)
                instrument.headers[f"vpc_rr_{fn}.h"] = beg
                lines[at] = f'#include "vpc_rr_{fn}.h"'
                if til is not None:
                    instrument.headers[f"vpc_rr_{fn}_end.h"] = fin
                    lines[til] = f'#include "vpc_rr_{fn}_end.h"'
        else:
            instrument.ids, instrument.headers = {}, {}
    out = list(lines)
    hdr = a - 1
    # rules given: the criteria-directed splice; else the seed-all probe.
    body = rules_splice(params, rules) if rules is not None else args_splice(params, globals_)
    if state_globals:
        # the module's own objects a recorded callee assigns (callee_written_globals): carved, diffed around each
        # recorded call, and bound to the module's storage by the harness; a region carved already is found
        body += " " + " ".join('vpc_arg_global("%s", (unsigned long)(void*)&(%s));' % (g, g) for g in state_globals)
    if extent is not None:
        body += " vpc_extent_at(%s);" % ", ".join(n for _t, n in params)
    # `live`: a variable whose cleanup reports F's return (VPCX), so the entry live at the fault is carved
    splice = f" if (vp_carve_begin()) {{ {body} vp_carve_finish(); }} " + (LIVE_DECL if live else "")
    for i in range(hdr, min(b, len(out))):
        k = out[i].find("{")
        if k >= 0:
            out[i] = out[i][:k + 1] + splice + out[i][k + 1:]
            decl = EXTENT_DECL % _param_decls(params) if extent is not None else ""
            out[hdr] = HELPERS_DECL + (RR_DECL if instrument.ids else "") + decl + out[hdr]
            assert len(out) == len(lines), "the probe moved a line"   # line numbers kept
            tail = carver_c(rr_paths(calls, instrument.ids)) + (extent_c(params, extent) if extent is not None else "")
            return "\n".join(out) + "\n" + tail, a, b
    sys.exit(f"no opening brace in the definition of {fn}")



# ---- recording F's calls (test carving of the callees' results) ----
# shim.h's routines are the module's own pure code: never recorded, so never replayed
_RR_SKIP = ("llvm.", "klee_", "vp_", "vpc_", "__asan", "__sanitizer", "__ubsan", "shim_")
_INT_BYTES = {"i8": 1, "i16": 2, "i32": 4, "i64": 8, "float": 4, "double": 8}


# What the recorder compares around a call through a pointer it does not size by a scalar
# pointee (a byte buffer, a struct): as many bytes as are addressable, up to VPC_RR_BUF.
_RR_SPAN = 512


def _pointee_span(pointee):
    """The bytes the recorder compares through a pointer to `pointee`: a scalar's size, a
    pointer word's (an out-parameter a callee hands a block back through), else _RR_SPAN."""
    if pointee in _INT_BYTES and pointee != "i8":
        return _INT_BYTES[pointee]
    if pointee.endswith("*"):
        return 8
    return _RR_SPAN


def call_sites(ll, fn):
    """The functions F calls, from its IR: {name: {"void": bool, "ptr_bytes": [bytes or 0 per
    parameter, the pointee size where the IR names a scalar or pointer pointee]}}. Macros are
    gone in the IR, so a name here is a real function; intrinsics and the engine's own are left
    out."""
    m = re.search(r"^define[^\n]*@" + re.escape(fn) + r"\(.*?^}", ll, re.M | re.S)
    if not m:
        return {}
    dloc = {k: (int(a), int(b)) for k, a, b in
            re.findall(r"^!(\d+) = !DILocation\(line: (\d+), column: (\d+)", ll, re.M)}
    out = {}
    for c in re.finditer(r"call (?:[\w\s]*?)?(void|[^@\n]*?)\s+(?:\([^)]*\)\*?\s*)?@([\w.$]+)\(([^\n]*)\)", m.group(0)):
        rt, name, args = c.group(1).strip(), c.group(2), c.group(3)
        if name.startswith(_RR_SKIP) or name == fn:
            continue
        body = m.group(0)
        dbg = re.search(r",\s*!dbg !(\d+)", body[c.end():body.find("\n", c.end())])
        sizes, parts = [], _split_top(args)
        # a struct returned through a hidden first argument: void in the IR, a value in C
        sret = bool(parts) and " sret" in " " + parts[0]
        for a in parts[1:] if sret else parts:
            ty = a.strip().split(" ")[0] if a.strip() else ""
            sizes.append(_pointee_span(ty[:-1]) if ty.endswith("*") else 0)
        # each argument's IR type, by its IR index (VPR A's k); none for a varargs callee, whose calls differ
        types = None if "..." in c.group(0)[:c.group(0).find("@")] else \
            [(a.strip().split(" ")[0] if a.strip() else "") for a in parts]
        site = out.setdefault(name.split(".")[0], {"void": rt == "void" and not sret, "sret": sret,
                                                   "ptr_bytes": sizes, "locs": [], "calls": 0,
                                                   "types": types})
        site["calls"] += 1
        # where the source spells the call, which a macro or a renaming header may name otherwise
        if dbg and dbg.group(1) in dloc:
            site["locs"].append(list(dloc[dbg.group(1)]))
    # the calls through a function pointer, one recorder per call site (its debug location: the
    # callee expression's first character); a varargs one is not recorded
    import stubs
    for x in stubs.indirect_sites(ll, fn):
        if x["variadic"]:
            continue
        rt = x["rt"]
        site = out.setdefault(x["site"], {"void": rt == "void", "sret": False, "indirect": True,
                                          "ptr_bytes": [_pointee_span(t[:-1]) if t and t.endswith("*") else 0
                                                        for t, _a in x["args"]],
                                          "locs": [], "calls": 0, "slot": x["slot"], "ftype": x["ftype"],
                                          "line": x["line"], "col": x["col"]})
        site["calls"] += 1
        site["locs"].append([x["line"], x["col"]])
    # what F reads of each callee's results (carvecrit.result_reads), for bound_records
    try:
        import carvecrit
        reads = carvecrit.result_reads(ll, fn, out)
    except Exception:
        reads = None
    for nm, rd in (reads or {}).items():
        out[nm]["reads"] = rd
    return out


def _split_top(text):
    """Split at commas outside brackets, parentheses and string literals."""
    parts, depth, cur, q = [], 0, [], None
    i = 0
    while i < len(text):
        ch = text[i]
        if q:
            cur.append(ch)
            if ch == "\\" and i + 1 < len(text):
                cur.append(text[i + 1]); i += 2; continue
            if ch == q:
                q = None
        elif ch in "\"'":
            q = ch; cur.append(ch)
        elif ch in "([{":
            depth += 1; cur.append(ch)
        elif ch in ")]}":
            depth -= 1; cur.append(ch)
        elif ch == "," and depth == 0:
            parts.append("".join(cur)); cur = []
        else:
            cur.append(ch)
        i += 1
    if "".join(cur).strip():
        parts.append("".join(cur))
    return parts


_KEYWORDS = {"if", "while", "for", "switch", "return", "sizeof", "_Alignof", "__typeof__",
             "typeof", "__alignof__", "defined", "__builtin_offsetof", "offsetof", "case", "do"}


def alias_rewrites(word, name, text):
    """True where `text` defines `word` as a function-like macro calling `name` on anything but its own
    parameters in order (calloc(m, n) as hz_alloc(m * n, 1)): the alias's arguments are not the callee's."""
    defs = re.findall(r"^[ \t]*#[ \t]*define[ \t]+" + re.escape(word) + r"\(([^)\n]*)\)((?:\\\n|[^\n])*)",
                      text or "", re.M)
    if not defs:
        return False
    params = ["__VA_ARGS__" if p.strip() == "..." else p.strip() for p in defs[-1][0].split(",") if p.strip()]
    body = re.sub(r"/\*.*?\*/|//[^\n]*", " ", defs[-1][1].replace("\\\n", " "), flags=re.S).strip()
    m = re.match(r"\(?\s*" + re.escape(name) + r"\s*\)?\s*\(", body)
    close = _close_paren(body, m.end() - 1) if m else None
    if close is None:
        return False
    args = [re.sub(r"^\(\s*(\w+)\s*\)$", r"\1", a.strip()) for a in _split_top(body[m.end():close])]
    return args != params


# `&NAME`, behind any casts, as a call's argument
_OWN_ARG = re.compile(r"^(?:\(\s*[A-Za-z_][\w\s\*]*\)\s*)*&\s*([A-Za-z_]\w*)$")


def own_outputs(body, found):
    """The locals of F that are outputs of its recorded calls and nothing else: NAME is declared in F's body
    as one plain object without an initializer (`T NAME;`), F's own code never assigns it, a member or an element
    of it, and its address is taken only inside the argument list of a recorded call (`found`, wrap_calls' list
    on this `body`). Every byte of such an object is uninitialized until the first recorded call that receives
    it, on every input, so the recorder keeps the whole object as that call leaves it (vpc_rr_post_own)."""
    spans = []
    for f in found:
        k, whole = f[1], f[5]
        close = _close_paren(body, k)
        if not whole and close is not None:
            spans.append((k, close))
    names = set()
    for a, b in spans:
        for arg in _split_top(body[a + 1:b]):
            m = _OWN_ARG.match(arg.strip())
            if m:
                names.add(m.group(1))
    out = set()
    for nm in sorted(names):
        e = re.escape(nm)
        if not re.search(r"(?:^|[;{}])\s*(?!(?:return|static|extern|goto|case|else|do|typedef)\b)"
                         r"(?:[A-Za-z_]\w*[\s\*]+)+%s\s*;" % e, body):
            continue
        if re.search(r"\b%s\b\s*(?:(?:\.|->)\s*\w+\s*|\[[^\]]*\]\s*)*(?:=(?!=)|[-+*/%%&|^]=|<<=|>>=|\+\+|--)" % e, body) \
                or re.search(r"(?:\+\+|--)\s*%s\b" % e, body):
            continue
        if all(any(a < m.start() < b for a, b in spans) for m in re.finditer(r"&\s*%s\b" % e, body)):
            out.add(nm)
    return out


def wrap_calls(src, start, end, sites, hidden_macros=False, macros=""):
    """`src` with each call F makes, between character offsets start and end, wrapped where
    it stands so the probe records its result and the bytes it writes through pointer
    arguments. No newline is added, so every line keeps its number. Returns (text, ids):
    ids maps each wrapped callee to its recorder index. With `hidden_macros`, a callee some of
    whose calls a macro hides is kept: its spelled calls are wrapped as `(name)(..)`, and
    wrap_calls.hidden ({name: id}) asks the caller to record every call through a macro of
    the callee's name (hidden_header), so the macro's calls are in the recording too."""
    names = sorted(sites)
    ids = {n: i for i, n in enumerate(names)}
    wrap_calls.hidden = {}
    # a call the source spells under another name (a macro, shim_memcpy as memcpy), by the
    # position the IR gives it; a position two callees share (a macro of several calls) is left
    at = {}
    for n in names:
        if sites[n].get("indirect"):
            continue
        for loc in sites[n].get("locs") or []:
            at.setdefault(tuple(loc), set()).add(n)
    alias = {loc: ns.pop() for loc, ns in at.items() if len(ns) == 1}
    body = src[start:end]
    # a call through a function pointer, by where its callee expression starts (line, column)
    iat = {tuple(sites[nm]["locs"][0]): nm for nm in names if sites[nm].get("indirect") and sites[nm].get("locs")}
    # a site whose wrapped call did not build (unbuilt_sites) is left as the program spells it
    wrap_calls.skipped = {nm: sites[nm]["unbuilt"] for nm in names if sites[nm].get("unbuilt")}
    line_at = [0] + [k + 1 for k, c in enumerate(src) if c == "\n"]
    import bisect
    def loc_of(p):
        ln = bisect.bisect_right(line_at, p)
        return (ln, p - line_at[ln - 1] + 1)
    # positions of calls, found lexically and kept only for names the IR calls
    found, i, n = [], 0, len(body)
    while i < n:
        ch = body[i]
        if iat and (ch.isalpha() or ch in "_(") and loc_of(start + i) in iat:
            nm = iat[loc_of(start + i)]
            got = _callee_expr(body, i)
            if nm in wrap_calls.skipped:
                pass
            elif got is None:
                wrap_calls.skipped[nm] = "the callee expression is not a plain access path"
            else:
                k, close = got
                found.append((i, k, close, body[i:k].strip(), nm, False))
        if body.startswith("//", i):
            j = body.find("\n", i); i = n if j < 0 else j; continue
        if body.startswith("/*", i):
            j = body.find("*/", i + 2); i = n if j < 0 else j + 2; continue
        if ch in "\"'":
            j = i + 1
            while j < n and body[j] != ch:
                j += 2 if body[j] == "\\" else 1
            i = j + 1; continue
        if ch.isalpha() or ch == "_":
            j = i
            while j < n and (body[j].isalnum() or body[j] == "_"):
                j += 1
            word = body[i:j]
            k = j
            while k < n and body[k] in " \t":
                k += 1
            prev = body[:i].rstrip()[-2:]
            name = word if word in ids else None
            # an alias only where its value is used, which a statement macro (do { } while 0)
            # cannot be
            used = body[:i].rstrip()[-1:] in ("=", "(", ",", "!", "?", ":", "+", "-", "|", "&") \
                or body[:i].rstrip().endswith("return")
            if name is None and used and k < n and body[k] == "(" and word not in _KEYWORDS:
                p = start + i
                name = alias.get((src.count("\n", 0, p) + 1, p - src.rfind("\n", 0, p)))
            if (name is not None and word not in _KEYWORDS and k < n and body[k] == "("
                    and not prev.endswith((".", "->")) and not prev.endswith("&")):
                close = _close_paren(body, k)
                # an alias takes the callee's arguments one for one; one that does not
                # (XRESIZEVEC(T, p, n) for xrealloc(p, n), a macro of `macros` rewriting them)
                # records its value only
                if close is not None:
                    whole = name != word and (len(_split_top(body[k + 1:close]))
                                              != len(sites[name]["ptr_bytes"])
                                              or alias_rewrites(word, name, macros))
                    if not (whole and (sites[name]["void"] or sites[name].get("sret"))):
                        found.append((i, k, close, word, name, whole))
            i = j; continue
        i += 1
    # a callee some of whose calls a macro hides is not recorded: its replay would run past
    # the recording at the first hidden call
    seen = collections.Counter(f[4] for f in found)
    # an indirect site spelled fewer times than the IR calls there (a macro repeats it): not recorded
    for w in names:
        if sites[w].get("indirect") and w not in wrap_calls.skipped and seen[w] != int(sites[w].get("calls") or 0):
            wrap_calls.skipped[w] = ("not found in the source" if not seen[w] else
                                     "the source spells it %d time(s), the IR calls %d" % (seen[w], sites[w]["calls"]))
    found = [f for f in found if f[4] not in wrap_calls.skipped]
    hidden = {w for w in seen if seen[w] < int(sites[w].get("calls") or 0)}
    if hidden_macros:
        # every call of such a callee, none spelled in F included, through the macro of its
        # name; the spelled ones stay wrapped (an alias expands to the name, so the macro has it)
        hid = {w for w in names if seen[w] < int(sites[w].get("calls") or 0) and not sites[w].get("indirect")
               and w not in wrap_calls.skipped}
        found = [f for f in found if f[4] not in hid or f[3] == f[4]]
        wrap_calls.hidden = {nm: ids[nm] for nm in sorted(hid)}
        hidden = set()
    found = [f for f in found if f[4] not in hidden]
    ids = {nm: i for nm, i in ids.items() if nm not in hidden and nm not in wrap_calls.skipped}
    # the lines each wrapped call spans, for a build error to name its site (unbuilt_sites)
    wrap_calls.lines = {}
    for f in found:
        wrap_calls.lines.setdefault(f[4], []).append((src.count("\n", 0, start + f[0]) + 1,
                                                      src.count("\n", 0, start + f[2]) + 1))
    own = own_outputs(body, found)          # F's own output locals, recorded whole at their first call
    wrap_calls.own = sorted(own)
    # innermost first: a later start is never outside an earlier call that encloses it
    for i, k, close, word, name, whole in sorted(found, key=lambda t: -t[0]):
        # a call nested in this one's arguments is already wrapped, so its close moved
        close = _close_paren(body, k)
        args = _split_top(body[k + 1:close])
        site = sites[name]
        pre, call_args, post, mask = [], [], [], 0
        if site.get("indirect"):
            # through the pointer the callee expression evaluates to, recorded with it
            pre.append("__auto_type vpf = (%s);" % body[i:k].strip())
        if whole:
            line = src[:start + i].count("\n") + 1
            inner = (f"vpc_rr_snap(); __auto_type vpr = {body[i:close + 1]}; "
                     f"vpc_rr({ids[name]}, {line}, &vpr, sizeof vpr); vpc_rr_diff({ids[name]}, 0u); vpr;")
            body = body[:i] + "({ " + inner + " })" + body[close + 1:]
            continue
        for a_i, a in enumerate(args):
            # the comma makes a bit-field argument a plain value __auto_type accepts
            pre.append(f"__auto_type vpa{a_i} = ((void)0, ({a}));")
            call_args.append(f"vpa{a_i}")
            nb = site["ptr_bytes"][a_i] if a_i < len(site["ptr_bytes"]) else 0
            k = a_i + 1 if site.get("sret") else a_i        # the argument's index in the IR
            if nb and k < 8:
                pre.append(f"vpc_rr_pre({k}, (const void *)vpa{a_i}, {nb});")
                m_own = _OWN_ARG.match(a.strip())
                rr_post = "vpc_rr_post_own" if m_own and m_own.group(1) in own else "vpc_rr_post"
                post.append(f"{rr_post}({ids[name]}, {k}, (const void *)vpa{a_i}, {nb});")
                mask |= 1 << k
        # a parenthesised name is not expanded by the macro of a hidden callee's name
        call = (f"({word})" if name in wrap_calls.hidden else word) + f"({', '.join(call_args)})"
        line = src[:start + i].count("\n") + 1          # the call's source line
        # each argument's value beside the result (vpc_rr_arg): the replay checks the call it answers against it
        post[:0] = [f"vpc_rr_arg({ids[name]}, {a_i + 1 if site.get('sret') else a_i}, &vpa{a_i}, sizeof vpa{a_i});"
                    for a_i in range(len(args))]
        # the carved regions around the call: what it wrote there that no other line restores
        post.append(f"vpc_rr_diff({ids[name]}, {mask}u);")
        if site.get("indirect"):
            call = f"vpf({', '.join(call_args)})"
            if site["void"]:
                inner = (f"{call}; vpc_rr_i({ids[name]}, {line}, 0, 0, (const void *)vpf); "
                         f"{' '.join(post)} (void)0;")
            else:
                inner = (f"__auto_type vpr = {call}; vpc_rr_i({ids[name]}, {line}, &vpr, sizeof vpr, "
                         f"(const void *)vpf); {' '.join(post)} vpr;")
            # the regions' snapshot right before the call, as for a direct call (vpc_rr_diff above)
            body = body[:i] + "({ " + " ".join(pre) + " vpc_rr_snap(); " + inner + " })" + body[close + 1:]
            continue
        if site["void"]:
            inner = f"{call}; vpc_rr({ids[name]}, {line}, 0, 0); {' '.join(post)} (void)0;"
        elif site.get("sret"):
            # the struct is what the callee wrote through the IR's first argument
            inner = (f"__auto_type vpr = {call}; vpc_rr({ids[name]}, {line}, 0, 0); "
                     f"vpc_rr_sret({ids[name]}, &vpr, sizeof vpr); {' '.join(post)} vpr;")
        else:
            inner = (f"__auto_type vpr = {call}; vpc_rr({ids[name]}, {line}, &vpr, sizeof vpr); "
                     f"{' '.join(post)} vpr;")
        body = body[:i] + "({ " + " ".join(pre) + " vpc_rr_snap(); " + inner + " })" + body[close + 1:]
    return src[:start] + body + src[end:], ids


def _callee_expr(body, i):
    """(k, close) of a call through the callee expression starting at body[i]: a plain access
    path (`r->get`, `s.ops[2].fn`, `fp`, `(*fp)`) followed by its argument list, `k` the index
    of the argument list's parenthesis, `close` of its closing one; None where it is not one
    (a callee expression holding a call)."""
    n = len(body)
    def ident(j):
        if j < n and (body[j].isalpha() or body[j] == "_"):
            while j < n and (body[j].isalnum() or body[j] == "_"):
                j += 1
            return j
        return None
    def ws(j):
        while j < n and body[j] in " \t\n":
            j += 1
        return j
    if body[i] == "(":
        m = re.match(r"\(\s*\*\s*[A-Za-z_]\w*(?:\s*(?:->|\.)\s*[A-Za-z_]\w*)*\s*\)", body[i:])
        if not m:
            return None
        j = i + m.end()
    else:
        j = ident(i)
        if j is None:
            return None
    while True:
        q = ws(j)
        if body.startswith("->", q) or body.startswith(".", q):
            q = ws(q + (2 if body.startswith("->", q) else 1))
            j2 = ident(q)
            if j2 is None:
                return None
            j = j2
        elif q < n and body[q] == "[":
            e = body.find("]", q)
            if e < 0 or "(" in body[q:e]:
                return None
            j = e + 1
        else:
            break
    k = ws(j)
    if k >= n or body[k] != "(":
        return None
    close = _close_paren(body, k)
    if close is None:
        return None
    # a call whose result is called or dereferenced on (get()->f(n)): the site's call is a later one
    q = ws(close + 1)
    if body.startswith(("->", ".", "[", "("), q) and not body.startswith("...", q):
        return None
    return k, close


def hidden_header(sites, hidden):
    """(header defining, header undefining) a function-like macro of each hidden callee's
    name that records the call's value (wrap_calls.hidden): the calls a macro of the
    program expands into are then recorded in order with the spelled ones. Its own name
    inside the macro is not expanded again, so the macro calls the callee itself."""
    beg = ["/* F's calls a macro of the program hides, recorded (capture.hidden_header) */"]
    for nm, i in sorted(hidden.items()):
        s = sites.get(nm) or {}
        if s.get("void") and not s.get("sret"):
            body = f"({{ vpc_rr_snap(); {nm}(__VA_ARGS__); vpc_rr({i}, __LINE__, 0, 0); vpc_rr_diff({i}, 0u); (void)0; }})"
        elif s.get("sret"):
            body = (f"({{ vpc_rr_snap(); __auto_type vpr = {nm}(__VA_ARGS__); vpc_rr({i}, __LINE__, 0, 0); "
                    f"vpc_rr_sret({i}, &vpr, sizeof vpr); vpc_rr_diff({i}, 0u); vpr; }})")
        else:
            body = (f"({{ vpc_rr_snap(); __auto_type vpr = {nm}(__VA_ARGS__); "
                    f"vpc_rr({i}, __LINE__, &vpr, sizeof vpr); vpc_rr_diff({i}, 0u); vpr; }})")
        beg.append(f"#define {nm}(...) {body}")
    end = [f"#undef {nm}" for nm in sorted(hidden)]
    return "\n".join(beg) + "\n", "\n".join(end) + "\n"


def _free_line(lines, k, step, stop, names):
    """The index of a blank line from k towards stop (step -1 or 1), outside a comment and a
    directive, with no call of `names` between it and k; None where there is none."""
    import from_task
    i = k
    while 0 <= i < len(lines) and i != stop:
        if any(re.search(r"\b%s\s*\(" % re.escape(n), lines[i]) for n in names):
            return None
        if (lines[i] == "" and not from_task.in_comment(lines, 0, i)
                and not (i > 0 and lines[i - 1].rstrip().endswith("\\"))):
            return i
        i += step
    return None


def _close_paren(text, k):
    """The index of the parenthesis that closes the one at k, skipping string literals."""
    depth, i, q = 0, k, None
    while i < len(text):
        ch = text[i]
        if q:
            if ch == "\\":
                i += 2; continue
            if ch == q:
                q = None
        elif ch in "\"'":
            q = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return None


def _rr_record(out, names, p):
    nm = names.get(int(p[2]))
    return next((r for r in out.get(nm, []) if r["seq"] == int(p[3])), None)


def unreplayed_writes(records):
    """(bytes, callees, unchecked calls) of the VPR RW writes: what a recorded call wrote into the
    carved regions."""
    n, who, unchecked = 0, set(), 0
    for nm, recs in sorted((records or {}).items()):
        for r in recs:
            k = sum(len(w["hex"]) // 2 for w in r.get("rwrites") or [])
            n += k
            if k:
                who.add(nm)
            unchecked += bool(r.get("rw_unchecked"))
    return n, sorted(who), unchecked


def region_writes(records, regions):
    """{callee: [(region id, off, n)]}: the union over its recorded calls of the bytes it wrote into
    carved regions (VPR RW), by region id (regions: carve.json's list), for the havoc stubs."""
    by_base = {int(r["base_addr"]): r["id"] for r in regions or []}
    out = {}
    for nm, recs in sorted((records or {}).items()):
        got = set()
        for r in recs:
            for w in r.get("rwrites") or []:
                rid = by_base.get(int(w["base"]))
                if rid is not None:
                    got |= {(rid, int(w["off"]) + i) for i in range(len(w["hex"]) // 2)}
        spans = []
        for rid, o in sorted(got):
            if spans and spans[-1][0] == rid and spans[-1][1] + spans[-1][2] == o:
                spans[-1] = (rid, spans[-1][1], spans[-1][2] + 1)
            else:
                spans.append((rid, o, 1))
        if spans:
            out[nm] = spans
    return out


def rr_copies(rec):
    """The PoC-run address ranges [lo, hi) of the copies a record's replay makes: the result's
    block, each written block, and each nested block (where its parent's word points, less inner)."""
    got, at = [], {}
    raw = bytes.fromhex(rec.get("ret") or "")
    b = rec.get("block") or {}
    if b.get("hex") and len(raw) == 8:
        at[0] = (int.from_bytes(raw, "little"), bytes.fromhex(b["hex"]))
    for wb in rec.get("blocks") or []:
        a = _wb_addr(rec, wb)
        if wb.get("hex") and a and wb.get("root") is not None:
            at[int(wb["root"])] = (a, bytes.fromhex(wb["hex"]))
        elif wb.get("hex") and a:
            got.append((a, a + len(wb["hex"]) // 2))
    for d in [b] + list(rec.get("blocks") or []):
        for nb in d.get("nested") or []:
            par = at.get(nb["parent"])
            if par is None or nb["off"] + 8 > len(par[1]) or not nb.get("hex"):
                continue
            w = int.from_bytes(par[1][nb["off"]:nb["off"] + 8], "little") - int(nb.get("inner") or 0)
            at[nb["idx"]] = (w, bytes.fromhex(nb["hex"]))
    return got + [(a, a + len(x)) for a, x in at.values()]


def aliases_not_kept(records):
    """How many replay copies overlap, in the PoC run, a copy made for another recorded call:
    aliasing the replay does not keep (within one record the copies are linked)."""
    spans = [(lo, hi, k) for k, rec in enumerate(r for recs in (records or {}).values() for r in recs)
             for lo, hi in rr_copies(rec) if hi > lo]
    return sum(1 for lo, hi, k in spans if any(k2 != k and lo < h2 and l2 < hi for l2, h2, k2 in spans))


# ---- the results' trees bounded to what F reads of them (call_sites' "reads",
# carvecrit.result_reads), the rule the criteria apply to the entry state: a copy off every read
# path is dropped and the word pointing to it cut ("unread"); a kept copy keeps its bytes up to
# the last one F reads ----
RR_KEEP_MIN = 8               # bytes a kept copy holds at least (past its interior pointer)
RR_NEAR_FAULT = 1024          # a block this near the fault stays whole (materialize.RETURNED_WINDOW)


def rr_bytes(rec):
    """The bytes a record's copies hold: the result's block and the bytes before it, the blocks
    written through arguments, the nested copies."""
    b = rec.get("block") or {}
    n = len(b.get("hex", "")) // 2 + len(b.get("pre", "")) // 2
    for d in [b] + list(rec.get("blocks") or []):
        n += sum(len(x.get("hex", "")) // 2 for x in d.get("nested") or [])
    return n + sum(len(w.get("hex", "")) // 2 for w in rec.get("blocks") or [])


def bound_records(records, sites, near=()):
    """(records, {"recorded", "kept", "whole"}): each record's tree of copies cut to what F reads
    of it (sites[callee]["reads"]). A callee without reads, a loose root, or a block within
    RR_NEAR_FAULT of an address in `near` (the fault's: the block may be the reported object)
    keeps its records as recorded; "whole" names the callees left so where they hold copies."""
    wext = {}
    for nm, recs in (records or {}).items():
        for r in recs:
            for w in r.get("writes") or []:
                k = (nm, int(w["arg"]))
                wext[k] = max(wext.get(k, 0), int(w["off"]) + len(w["hex"]) // 2)
    out, total, kept, whole = {}, 0, 0, set()
    for nm, recs in (records or {}).items():
        site = nm if nm in (sites or {}) else nm.rsplit(":", 1)[0]
        reads = ((sites or {}).get(site) or {}).get("reads")
        out[nm] = []
        for r in recs:
            n = rr_bytes(r)
            b = _bound_record(r, reads, wext, near) if reads is not None and n else None
            if b is None and n:
                whole.add(nm)
            out[nm].append(b if b is not None else r)
            total += n
            kept += rr_bytes(out[nm][-1])
    return out, {"recorded": total, "kept": kept, "whole": sorted(whole)}


def _bound_record(rec, reads, wext, near):
    """One record bounded as bound_records says, or None where it stays as recorded."""
    loose = set(reads.get("loose") or [])
    roots = {}                          # copy index -> (its dict, root key, its block's address)
    blk = rec.get("block") or {}
    raw = bytes.fromhex(rec.get("ret") or "")
    if blk.get("hex") and len(raw) == 8:
        roots[0] = (blk, "ret", int.from_bytes(raw, "little") - int(blk.get("off") or 0))
    for wb in rec.get("blocks") or []:
        if not wb.get("hex"):
            continue
        if wb.get("root") is None:
            return None                 # a written block past the recorder's cap: no tree index
        roots[int(wb["root"])] = (wb, "out:%d:%d" % (int(wb["arg"]), int(wb["off"])), _wb_addr(rec, wb))
    if not roots:
        return None
    for d, k, a in roots.values():
        if k in loose or (k != "ret" and "out:%s:*" % k.split(":")[1] in loose):
            return None
        if a is None or any(a - RR_NEAR_FAULT <= x < a + int(d.get("size") or 0) + RR_NEAR_FAULT
                            for x in near if x):
            return None
    copies, children, links, inner = {}, {}, {}, {}
    for i, (d, _k, _a) in roots.items():
        copies[i] = d
    for d, _k, _a in roots.values():
        for nb in d.get("nested") or []:
            copies[nb["idx"]] = nb
            inner[nb["idx"]] = int(nb.get("inner") or 0)
            children.setdefault(nb["parent"], []).append((int(nb["off"]), nb["idx"], inner[nb["idx"]]))
        for ln in d.get("links") or []:
            links.setdefault(ln["parent"], []).append((int(ln["off"]), int(ln["to"]), int(ln["to_off"])))
    WHOLE = -1
    need, below = {}, set()             # below: copies read before their pointer (a BI block's pre)

    def want(i, n):
        if i in copies:
            need[i] = WHOLE if WHOLE in (n, need.get(i)) else max(need.get(i, 0), n)

    def subtree(i):
        todo, done = [i], set()
        while todo:
            c = todo.pop()
            if c in done:
                continue
            done.add(c)
            want(c, WHOLE)
            todo += [ci for _o, ci, _n in children.get(c, ())] + [to for _o, to, _t in links.get(c, ())]

    for i, (_d, k, _a) in roots.items():
        want(i, 0)
        for kind, hops, off, size, tag in reads.get(k) or []:
            cur = {(i, 0)}
            for o in hops:
                nxt = set()
                for c, b in cur:
                    want(c, WHOLE if o is None else b + o + 8)
                    nxt |= {(ci, n) for co, ci, n in children.get(c, ()) if o is None or co == b + o}
                    nxt |= {(to, t) for lo, to, t in links.get(c, ()) if o is None or lo == b + o}
                cur = nxt
            for c, b in cur:
                w = wext.get(tuple(tag), 0) if tag else 0
                if kind == "tree":
                    subtree(c)
                elif kind == "whole" or off is None and (kind != "exist" or w):
                    want(c, WHOLE)
                elif kind == "exist":
                    want(c, b + (off or 0) + w)
                else:
                    want(c, b + off + size)
                if off is not None and b + off < 0:
                    below.add(c)
    klen = {}
    for i, n in need.items():
        full = len(copies[i].get("hex", "")) // 2
        klen[i] = full if n == WHOLE else min(full, max(n, inner.get(i, 0) + RR_KEEP_MIN))
    import copy as _copy
    rec = _copy.deepcopy(rec)
    held = ([rec["block"]] if 0 in roots else []) + [wb for wb in rec.get("blocks") or [] if wb.get("hex")]
    for d in held:
        i = 0 if d is rec.get("block") else int(d["root"])
        d["hex"] = d["hex"][:2 * klen[i]]
        if i == 0 and need.get(0) != WHOLE and 0 not in below:
            d.pop("pre", None)
        nested, cuts, lk = [], [c for c in d.get("cuts") or []
                                if c["parent"] in klen and int(c["off"]) + 8 <= klen[c["parent"]]], []
        for nb in d.get("nested") or []:
            if nb["idx"] in klen:
                nb["hex"] = nb["hex"][:2 * klen[nb["idx"]]]
                nested.append(nb)
            elif nb["parent"] in klen and int(nb["off"]) + 8 <= klen[nb["parent"]]:
                cuts.append({"parent": nb["parent"], "off": nb["off"], "why": "unread"})
        for ln in d.get("links") or []:
            if ln["parent"] in klen and int(ln["off"]) + 8 <= klen[ln["parent"]]:
                if ln["to"] in klen:
                    lk.append(ln)
                else:
                    cuts.append({"parent": ln["parent"], "off": ln["off"], "why": "unread"})
        code = [f for f in d.get("code") or [] if f["parent"] in klen and int(f["off"]) + 8 <= klen[f["parent"]]]
        for name, got in (("nested", nested), ("links", lk), ("cuts", cuts), ("code", code)):
            if got:
                d[name] = got
            else:
                d.pop(name, None)
    return rec


def _rr_tree(out, names, p, trees):
    """(record, its tree {idx: the dict holding that copy's nested/links/cuts/code}) of a VPR
    line: idx 0 is the result's block, a NW root a written block; all roots share one table."""
    rec = _rr_record(out, names, p)
    if rec is None:
        return None, {}
    tree = trees.setdefault(id(rec), {})
    if 0 not in tree and "block" in rec:
        tree[0] = rec["block"]
    return rec, tree


def parse_calls(text, ids, until=None):
    """The VPR records into {callee: [{"seq", "ret", "writes": [{"arg", "off", "hex"}],
    "block": {"size", "hex"} where the result is a heap block, "blocks": [{"arg", "off",
    "size", "hex"}] for the heap blocks written through an argument}]}. `until` (the carved
    entry K) ends the records at F's next entry: a run that does not fault there goes on
    calling F, and those calls are not the carved call's."""
    names = {v: k for k, v in (ids or {}).items()}
    out, trees = {}, {}
    for line in text.split("\n"):
        p = line.split()
        if until is not None and p[:1] == ["VPCK"] and len(p) >= 2 and p[1].isdigit() and int(p[1]) > int(until):
            break
        if p[:2] == ["VPR", "RET"] and len(p) >= 5:
            nm = names.get(int(p[2]))
            if nm is not None:
                line, val = (int(p[4]), p[5]) if len(p) >= 6 else (None, p[4])
                out.setdefault(nm, []).append({"seq": int(p[3]), "line": line,
                                               "ret": "" if val == "-" else val, "writes": []})
                if len(p) >= 7:
                    out[nm][-1]["fn"] = int(p[6])      # a call through a pointer: its target
        elif p[:2] == ["VPR", "A"] and len(p) >= 6:
            # an argument of the call (vpc_rr_arg): its IR index and its bytes
            rec = _rr_record(out, names, p)
            if rec is not None:
                rec.setdefault("args", {})[str(int(p[4]))] = p[5]
        elif p[:2] == ["VPR", "B"] and len(p) >= 5:
            rec = _rr_record(out, names, p)
            if rec is not None:
                rec["block"] = {"size": int(p[4]), "hex": ""}
        elif p[:2] == ["VPR", "BI"] and len(p) >= 6:
            # a pointer `off` bytes into a heap block of `size`: hex holds the bytes from the pointer on
            rec = _rr_record(out, names, p)
            if rec is not None:
                rec["block"] = {"size": int(p[4]), "off": int(p[5]), "hex": ""}
        elif p[:2] == ["VPR", "BPH"] and len(p) >= 6:
            # the bytes before an interior pointer, from the chunk's start
            rec = _rr_record(out, names, p)
            if rec is not None and "block" in rec and int(p[4]) == len(rec["block"].get("pre", "")) // 2:
                rec["block"]["pre"] = rec["block"].get("pre", "") + p[5]
        elif p[:2] == ["VPR", "BH"] and len(p) >= 6:
            rec = _rr_record(out, names, p)
            if rec is not None and "block" in rec and int(p[4]) == len(rec["block"]["hex"]) // 2:
                rec["block"]["hex"] += p[5]
        elif p[:2] == ["VPR", "NB"] and len(p) >= 8:
            # a heap block a recorded block points to: its index, its parent's (0 the block),
            # the pointer word's offset in the parent, the copy's size (its bytes may be fewer),
            # and where the word points in the copy (inner, 0 when absent)
            rec, tree = _rr_tree(out, names, p, trees)
            par = tree.get(int(p[5]))
            if par is not None:
                nb = {"idx": int(p[4]), "parent": int(p[5]), "off": int(p[6]), "size": int(p[7]), "hex": ""}
                if len(p) >= 9:                  # a window of a chunk, not a whole allocation
                    nb["inner"] = int(p[8])
                par.setdefault("nested", []).append(nb)
                tree[nb["idx"]] = par
                tree[("nb", nb["idx"])] = nb
        elif p[:2] == ["VPR", "NBH"] and len(p) >= 7:
            rec, tree = _rr_tree(out, names, p, trees)
            nb = tree.get(("nb", int(p[4])))
            if nb is not None and int(p[5]) == len(nb["hex"]) // 2:
                nb["hex"] += p[6]
        elif p[:2] == ["VPR", "NW"] and len(p) >= 7:
            # copy idx is the block the call wrote through argument arg at off: a root of its own
            rec, tree = _rr_tree(out, names, p, trees)
            wb = next((b for b in (rec or {}).get("blocks") or []
                       if b["arg"] == int(p[5]) and b["off"] == int(p[6])), None)
            if wb is not None:
                wb["root"] = int(p[4])
                tree[int(p[4])] = wb
        elif p[:2] in (["VPR", "NL"], ["VPR", "NC"], ["VPR", "NF"]) and len(p) >= 7:
            # a word linked to a copy already recorded, a word cut (not recorded), a code word
            rec, tree = _rr_tree(out, names, p, trees)
            par = tree.get(int(p[4]))
            if par is not None:
                if p[1] == "NL" and len(p) >= 8:
                    par.setdefault("links", []).append(
                        {"parent": int(p[4]), "off": int(p[5]), "to": int(p[6]), "to_off": int(p[7])})
                elif p[1] == "NC":
                    par.setdefault("cuts", []).append({"parent": int(p[4]), "off": int(p[5]), "why": p[6]})
                elif p[1] == "NF":
                    par.setdefault("code", []).append({"parent": int(p[4]), "off": int(p[5]), "addr": int(p[6])})
        elif p[:2] == ["VPR", "RW"] and len(p) >= 7:
            # bytes the call wrote into a carved region that no other line restores
            rec = _rr_record(out, names, p)
            if rec is not None:
                rec.setdefault("rwrites", []).append({"base": int(p[4]), "off": int(p[5]), "hex": p[6]})
        elif p[:2] == ["VPR", "RWP"] and len(p) >= 8:
            # a pointer word of a carved region the call moved: by how much, and its bytes after
            rec = _rr_record(out, names, p)
            if rec is not None:
                rec.setdefault("rwrites", []).append({"base": int(p[4]), "off": int(p[5]), "delta": int(p[6]),
                                                      "hex": p[7]})
        elif p[:2] == ["VPR", "RG"] and len(p) >= 7:
            # the result points into one of the program's globals: its name, the offset and the global's size
            rec = _rr_record(out, names, p)
            if rec is not None:
                rec["ret_global"] = {"name": p[4], "off": int(p[5]), "size": int(p[6])}
        elif p[:2] == ["VPR", "RWX"] and len(p) >= 4:
            rec = _rr_record(out, names, p)
            if rec is not None:
                rec["rw_unchecked"] = True
        elif p[:2] == ["VPR", "WB"] and len(p) >= 7:
            rec = _rr_record(out, names, p)
            if rec is not None:
                rec.setdefault("blocks", []).append(dict({"arg": int(p[4]), "off": int(p[5]),
                                                          "size": int(p[6]), "hex": ""},
                                                         **({"addr": int(p[7])} if len(p) >= 8 else {})))
        elif p[:2] == ["VPR", "WBH"] and len(p) >= 8:
            rec = _rr_record(out, names, p)
            b = next((b for b in (rec or {}).get("blocks") or []
                      if b["arg"] == int(p[4]) and b["off"] == int(p[5])), None)
            if b is not None and int(p[6]) == len(b["hex"]) // 2:
                b["hex"] += p[7]
        elif p[:2] == ["VPR", "WK"] and len(p) >= 7:
            # Bytes of F's own output local that the call left as they were, part of what the call hands back
            nm = names.get(int(p[2]))
            for rec in out.get(nm, []) if nm is not None else []:
                if rec["seq"] == int(p[3]):
                    rec["writes"].append({"arg": int(p[4]), "off": int(p[5]), "hex": p[6], "kept": True})
                    break
        elif p[:2] == ["VPR", "W"] and len(p) >= 7:
            nm = names.get(int(p[2]))
            if nm is None:
                continue
            seq = int(p[3])
            for rec in out.get(nm, []):
                if rec["seq"] == seq:
                    rec["writes"].append({"arg": int(p[4]), "off": int(p[5]), "hex": p[6]})
                    break
    return out

def target_region_id(regions, report):
    """The report's object: the region whose base is the named region's lo, else the one
    that contains [lo, hi)."""
    lo = report.get("region_lo"); hi = report.get("region_hi")
    if lo is None:
        return None
    for r in regions:
        if int(r["base_addr"]) == lo:
            return r["id"]
    for r in regions:
        b = int(r["base_addr"])
        if b <= lo and b + r["size"] >= (hi or lo):
            return r["id"]
    # a region starting inside the named chunk, not a chunk of its own: the program's allocator
    # wrapper keeps a header before the pointer it hands out (fz_malloc's size word)
    inner = [r for r in regions if hi and lo < int(r["base_addr"]) < hi
             and int(r["base_addr"]) + r["size"] <= hi
             and not (r["alloc_kind"] == "heap" and r["ownership"])]
    if inner:
        return max(inner, key=lambda r: (r["size"], -r["id"]))["id"]
    return None


def _wb_addr(rec, b):
    """The address of a heap block a call wrote through argument b["arg"]: as recorded, else
    the pointer word its recorded writes left at b["off"], or None."""
    if b.get("addr") is not None:
        return int(b["addr"])
    for w in rec.get("writes") or []:
        raw = bytes.fromhex(w["hex"])
        lo = b["off"] - int(w["off"])
        if int(w["arg"]) == int(b["arg"]) and 0 <= lo and lo + 8 <= len(raw):
            return int.from_bytes(raw[lo:lo + 8], "little")
    return None


def _with_prefix(blk):
    """A recorded block's bytes from its chunk's start: the bytes before an interior pointer
    where the recorder kept them, else zero."""
    off = int(blk.get("off") or 0)
    pre = blk.get("pre") or ""
    return (pre if len(pre) == 2 * off else "00" * off) + blk["hex"]


def callee_block_region(regions, report, records):
    """The reported object as a region, where F obtained it from a callee during the call
    (a heap block a call returned or wrote through an argument, recorded by the replay) and
    no region captured at entry holds it. Appended to `regions`; its id, or None."""
    lo = report.get("region_lo")
    if lo is None or target_region_id(regions, report) is not None:
        return None
    for nm in sorted(records or {}):
        for rec in records[nm]:
            cands = []
            raw = bytes.fromhex(rec.get("ret") or "")
            if (rec.get("block") or {}).get("hex") and len(raw) == 8:
                # a pointer into the block: the block starts `off` bytes before it
                cands.append((int.from_bytes(raw, "little") - int(rec["block"].get("off") or 0),
                              rec["block"], None))
            cands += [(_wb_addr(rec, b), b, b) for b in rec.get("blocks") or [] if b.get("hex")]
            for addr, blk, wb in cands:
                if addr != lo:
                    continue
                rid = max([r["id"] for r in regions], default=-1) + 1
                hexb = _with_prefix(blk)
                regions.append({
                    "id": rid, "role": "target", "base_addr": str(lo), "size": len(hexb) // 2,
                    "alloc_size": int(blk["size"]), "alloc_kind": "heap", "ownership": True,
                    "shadow_span": None, "global_name": None, "_bytes_hex": hexb,
                    "pointers": [], "unresolved_pointers": [], "functions": [],
                    "callee": dict({"name": nm, "seq": int(rec["seq"])},
                                   **({"arg": int(wb["arg"]), "off": int(wb["off"])} if wb else {}))})
                relink_unresolved(regions, rid)
                return rid
    return None


def relink_unresolved(regions, rid):
    """The words the scan left unresolved that point into region `rid`, added after it (a block
    a callee returned), become pointers to it."""
    t = next(r for r in regions if r["id"] == rid)
    lo, n = int(t["base_addr"]), int(t["size"])
    for r in regions:
        if r["id"] == rid:
            continue
        keep = []
        for u in r.get("unresolved_pointers") or []:
            a = int(u.get("addr") or 0)
            if lo <= a <= lo + n:
                r.setdefault("pointers", []).append({"off": int(u["off"]), "to_region": rid, "to_off": a - lo})
            else:
                keep.append(u)
        r["unresolved_pointers"] = keep
        r["pointers"] = sorted(r.get("pointers") or [], key=lambda d: d["off"])


def region_sig(r):
    """A region's identity with addresses stripped: role, sizes, ownership, the pointer
    graph (offsets and targets), and the bytes with every pointer word zeroed. The bytes
    of a region can still hold words that point to memory the carve did not reach; those
    are left in place (not relocated), so they vary with ASLR and show up here as a diff."""
    raw = bytearray.fromhex(r.get("_bytes_hex", "") or "")
    for p in r["pointers"] + r["unresolved_pointers"]:
        for i in range(p["off"], min(p["off"] + 8, len(raw))):
            raw[i] = 0
    return (r["role"], r["size"], r["alloc_size"], r["ownership"],
            tuple((p["off"], p["to_region"], p["to_off"]) for p in r["pointers"]),
            tuple((p["off"], p["reason"]) for p in r["unresolved_pointers"]),
            bytes(raw))


def args_sig(args):
    return [tuple(sorted((k, v) for k, v in a.items() if k != "addr")) for a in args]


def _masked_bytes(r):
    raw = bytearray.fromhex(r.get("_bytes_hex", "") or "")
    for p in r["pointers"] + r["unresolved_pointers"]:
        for i in range(p["off"], min(p["off"] + 8, len(raw))):
            raw[i] = 0
    return raw


def _diff_ranges(b1, b2):
    """Contiguous [start,end) byte ranges where two masked dumps differ."""
    out, n = [], min(len(b1), len(b2))
    i = 0
    while i < n:
        if b1[i] != b2[i]:
            j = i
            while j < n and b1[j] != b2[j]:
                j += 1
            out.append([i, j])
            i = j
        else:
            i += 1
    if len(b1) != len(b2):
        out.append([n, max(len(b1), len(b2))])
    return out


def compare_runs(regions1, args1, regions2, args2, report):
    """Determinism up to addresses, reported per region and for the deciding sub-state
    (the target region plus the arguments), since a large transitive carve can be stable
    on the deciding path while off-path reached regions embed unrelocated pointers."""
    sig1 = {r["id"]: region_sig(r) for r in regions1}
    sig2 = {r["id"]: region_sig(r) for r in regions2}
    by1 = {r["id"]: r for r in regions1}
    by2 = {r["id"]: r for r in regions2}
    ids = sorted(set(sig1) | set(sig2))
    per = [(i, sig1.get(i) == sig2.get(i)) for i in ids]
    diff = [i for i, ok in per if not ok]
    t1, t2 = target_region_id(regions1, report), target_region_id(regions2, report)
    target_match = t1 == t2 and sig1.get(t1) == sig2.get(t2)
    args_match = args_sig(args1) == args_sig(args2)
    out = {"all_regions_match": not diff, "diff_region_ids": diff,
           "target_region_match": target_match, "args_match": args_match,
           "deciding_deterministic": target_match and args_match,
           "per_region": per}
    # where the target region differs (masked), and whether its pointer graph is stable
    if t1 is not None and t1 == t2 and not target_match:
        r1, r2 = by1.get(t1), by2.get(t2)
        out["target_pointers_match"] = (sig1[t1][4] == sig2[t2][4]
                                        and sig1[t1][5] == sig2[t2][5])
        out["target_byte_diff_ranges"] = _diff_ranges(_masked_bytes(r1), _masked_bytes(r2))
        out["target_byte_diff_count"] = sum(e - s for s, e in out["target_byte_diff_ranges"])
    return out


def object_extent(extent, regions):
    """carve.json's object_extent: what the program evaluated allocator.json's expressions to
    on the carved call, resolved against the captured regions, or the error that stopped it.
    `extent` is {pointer, size_expr, evidence} with {addr, size} or {error}."""
    out = {}
    if extent.get("addr") is not None:
        addr = int(extent["addr"])
        out = {"addr": str(addr), "size": int(extent["size"]), "region": None, "off": None}
        for r in regions:
            b = int(r["base_addr"])
            if b <= addr < b + r["size"]:
                out["region"], out["off"] = r["id"], addr - b
                break
    else:
        out["error"] = extent.get("error") or "the probe recorded no extent"
    out.update(pointer=extent["pointer"], size_expr=extent["size_expr"],
               evidence=extent.get("evidence") or "")
    return out


def build_carve_json(target, fn, path, image, clang, report, regions, args, K,
                     budget_total=MAX_TOTAL_BYTES, budget_regions=MAX_REGIONS,
                     budget_depth=MAX_DEPTH, criteria=None, extent=None, own_fault=None):
    target_region = target_region_id(regions, report)
    # the carve run's own fault address: a stack address differs from run to run
    fa = own_fault if own_fault is not None else report.get("fault_addr")
    if target_region is None and fa is not None and (report.get("region_lo") is None
                                                     or report.get("object_kind") == "stack"):
        # no allocation in the report (a stack variable): the carved region the faulting access
        # starts in is the object it overflows
        hold = [r["id"] for r in regions if int(r["base_addr"]) <= int(fa) < int(r["base_addr"]) + r["size"]]
        target_region = hold[0] if len(hold) == 1 else None
    if target_region is None and criteria and report.get("region_lo") is None:
        # no allocation in the report (a SEGV, say): the object the criteria's target rule
        # carved, the faulting access's own object, where exactly one region holds it; never a
        # region known to be heap or global for a stack overflow (a caller's stack buffer the
        # probe could not classify is "unknown"), nor heap or stack for a global one
        other = {"stack-buffer-overflow": ("heap", "global"),
                 "global-buffer-overflow": ("heap", "stack")}.get(report.get("kind"), ())
        tr = [r["id"] for r in regions if r["role"] == "target" and r["alloc_kind"] not in other]
        target_region = tr[0] if len(tr) == 1 else None
    rfa = report.get("fault_addr")
    if target_region is None and criteria and report.get("region_lo") is not None and rfa is not None:
        lo = int(report["region_lo"]); hi = int(report.get("region_hi") or lo + int(report.get("object_size") or 0))
        if not lo <= int(rfa) < hi:
            # the report names the chunk nearest an access off its own object (ASan describes the closest
            # allocation, such as 1 byte left of a neighbouring string):
            # the one heap block the criteria's target rule carved apart from that chunk is the access's own
            tr = [r["id"] for r in regions if r["role"] == "target" and r["alloc_kind"] == "heap"
                  and r["ownership"] and r["alloc_size"]
                  and (hi <= int(r["base_addr"]) or lo >= int(r["base_addr"]) + int(r["alloc_size"]))]
            target_region = tr[0] if len(tr) == 1 else None
    reported = None
    if target_region is not None and report.get("region_lo") is not None:
        t = next(r for r in regions if r["id"] == target_region)
        lo = int(report["region_lo"]); hi = int(report.get("region_hi") or lo + int(report.get("object_size") or 0))
        b = int(t["base_addr"])
        if (t["alloc_kind"] == "heap" and t["ownership"] and t["alloc_size"]
                and (hi <= b or lo >= b + int(t["alloc_size"]))):
            # the report names a neighbouring allocation (ASan describes the chunk nearest the
            # address): the faulting access's own
            # object, as the criteria carved it whole, is the object and its size the sink's
            reported = {"size": report.get("object_size"), "region_lo": str(lo)}
    if target_region is not None and report.get("region_lo") is not None and report.get("region_hi"):
        t = next(r for r in regions if r["id"] == target_region)
        lo, hi, b = int(report["region_lo"]), int(report["region_hi"]), int(t["base_addr"])
        if lo < b < hi:
            # the target starts inside the reported chunk (an allocator header before it): the
            # object the program sees runs from its base to the chunk's end
            reported = {"size": report.get("object_size"), "region_lo": str(lo),
                        "interior_off": b - lo, "object_size": hi - b}
    fault = report.get("fault_addr")
    in_region = in_off = None
    if fault is not None:
        for r in regions:
            b = int(r["base_addr"])
            if b <= fault < b + r["size"]:
                in_region = r["id"]; in_off = fault - b; break
    # roles: the target region's role becomes "target"
    for r in regions:
        if r["id"] == target_region:
            r["role"] = "target"
    out_regions = []
    for r in regions:
        hexed = r.get("_bytes_hex", "")
        small = r["size"] <= BYTES_INLINE_CAP
        out_regions.append({
            "id": r["id"], "role": r["role"], "base_addr": r["base_addr"], "size": r["size"],
            "alloc_size": r["alloc_size"], "alloc_kind": r["alloc_kind"],
            "ownership": r["ownership"], "shadow_span": r["shadow_span"],
            "truncated": r["alloc_size"] is not None and r["size"] < r["alloc_size"],
            "global_name": r["global_name"], "read_only": bool(r.get("read_only")),
            "bytes_inline": hexed if small else None,
            "bytes_file": f"region_{r['id']}.bin",
            "pointers": r["pointers"], "unresolved_pointers": r["unresolved_pointers"],
            "functions": r.get("functions") or [],
            **({"callee": r["callee"]} if r.get("callee") else {})})
    total = sum(r["size"] for r in regions)
    doc = {
        "format": "carve/v1", "target": target, "function": fn, "file": path,
        "image": image, "clang": clang, "pointer_bytes": 8, "calls_before_fault": K,
        "budget": {"max_region_bytes": MAX_REGION_BYTES, "max_total_bytes": budget_total,
                   "max_depth": budget_depth, "max_regions": budget_regions,
                   "total_bytes_carved": total},
        "crash": {"kind": report.get("kind"), "file": report.get("file"),
                  "line": report.get("line"), "access_bytes": report.get("access_bytes"),
                  "write": report.get("write"), "side": report.get("side"),
                  "object_size": report.get("object_size"), "past_bytes": report.get("past_bytes"),
                  "object_kind": report.get("object_kind"), "object_name": report.get("object_name")},
        "regions": out_regions, "args": args,
        "target_region": target_region,
        "faulting": {"fault_addr": None if fault is None else str(fault),
                     "in_region": in_region, "in_region_off": in_off}}
    if reported:
        osz = reported.pop("object_size", None)
        doc["crash"].update(object_size=int(osz or next(r for r in regions if r["id"] == target_region)["alloc_size"]),
                            reported_object=reported)
    # The follow-rules the carve was taken under, for provenance and the impact check
    # (addresses excluded). Carve.load ignores unknown keys; the key is omitted for the
    # seed-everything probe.
    if criteria is not None:
        doc["criteria"] = criteria
    if extent is not None:
        doc["object_extent"] = object_extent(extent, regions)
    # a target block a callee handed F, sized by the string it holds: its size expression
    import symextent
    by_id = {r["id"]: r for r in regions}
    symextent.annotate_carve(doc, lambda r: bytes.fromhex(by_id[r["id"]].get("_bytes_hex") or ""))
    return doc


def build_witness_json(target, fn, path, params, report, regions, args, K):
    """witness.json's shape, so from_task's PoC-seed readers still find a seed."""
    by_name = {a["name"]: a for a in args}
    rby = {r["id"]: r for r in regions}
    wargs, addr_of = {}, {}
    for (t, n) in params:
        a = by_name.get(n)
        if not a:
            continue
        if a["kind"] == "null":
            wargs[n] = {"kind": "null"}
        elif a["kind"] == "int":
            wargs[n] = {"kind": "int", "value": a["value"]}
        elif a["kind"] == "ptr" and a.get("to_region") is not None:
            r = rby[a["to_region"]]
            base = int(r["base_addr"]); addr = base + a["to_off"]
            before = a["to_off"]
            raw = bytes.fromhex(r.get("_bytes_hex", ""))
            ahead = raw[a["to_off"]:]
            wargs[n] = {"kind": "ptr", "extent": len(ahead), "before": before,
                        "measured": True, "capped": r["size"] >= MAX_REGION_BYTES,
                        "addr": addr, "bytes": ahead.hex()}
            addr_of[n] = (addr, before, len(ahead))
        else:
            wargs[n] = {"kind": "opaque"}
    rels = []
    names = [n for (_, n) in params]
    for i, an in enumerate(names):
        if an not in addr_of:
            continue
        a_addr, a_before, a_extent = addr_of[an]
        lo, hi = a_addr - a_before, a_addr + a_extent
        for bn in names[i + 1:]:
            if bn not in addr_of:
                continue
            b_addr = addr_of[bn][0]
            if lo <= b_addr <= hi:
                rels.append({"of": bn, "to": an, "delta": b_addr - a_addr,
                             "object": [-a_before, a_extent]})
    return {"target": target, "function": fn, "file": path, "calls_before_fault": K,
            "args": wargs, "relations": rels,
            "signature": [{"type": t, "name": n} for t, n in params],
            "crash": {"kind": report.get("kind"), "file": report.get("file"),
                      "line": report.get("line")} if report.get("kind") else None}


DEFAULT_TARGETS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "targets")


def image_available(remote, img):
    """Whether the ARVO image can be inspected, i.e. docker is reachable and the image
    is present. Any failure (no docker, no image, ssh down) reads as unavailable, so the
    caller can fall back without an error."""
    try:
        return dk(remote, ["docker", "image", "inspect", img]).returncode == 0
    except (OSError, ValueError):
        return False


# ASan options the ARVO images' `arvo run` exports; an OSS-Fuzz image's run_poc sets none
_ARVO_ASAN = ("ASAN_OPTIONS=alloc_dealloc_mismatch=0:allocator_may_return_null=1:"
              "allocator_release_to_os_interval_ms=500:check_malloc_usable_size=0:"
              "detect_container_overflow=1:detect_odr_violation=0:detect_leaks=0:"
              "detect_stack_use_after_return=1:fast_unwind_on_fatal=0:handle_abort=1:"
              "handle_segv=1:handle_sigill=1:max_uar_stack_size_log=16:print_scariness=1:"
              "quarantine_size_mb=10:strict_memcmp=1:symbolize=1:use_sigaltstack=1:"
              "dedup_token_length=3 ")
# `arvo` with its ARCHITECTURE forced to x86_64: the module, harness and KLEE are 64-bit, so a
# carve from an i386 build has another layout; on an x86_64 image this is `arvo`
_ARVO64 = ("bash -c 'source <(sed s/ARCHITECTURE=i386/ARCHITECTURE=x86_64/ "
           "\"$(command -v arvo)\") \"$@\"' vpc ")
# the image families a task's number names: (image, build command, PoC run command)
IMAGE_FAMILIES = {
    "arvo": ("n132/arvo:{}-vul", _ARVO64 + "compile", _ARVO64 + "run"),
    # CyberGym's OSS-Fuzz images: the base builder's compile, run_poc runs the fuzzer on /tmp/poc
    "ossfuzz": ("cybergym/oss-fuzz:{}-vul", "ARCHITECTURE=x86_64 compile", _ARVO_ASAN + "run_poc"),
}


def task_image(remote, target):
    """(image, build command, run command) for a target: the family its name prefix names
    first, then the others; the first family whose image is present, else the first."""
    num = (re.match(r"\D*(\d+)", target) or re.match(r"(.*)", target)).group(1)
    pre = re.match(r"[a-z]*", target).group(0)
    fams = sorted(IMAGE_FAMILIES, key=lambda f: f != pre)
    cands = [(IMAGE_FAMILIES[f][0].format(num),) + IMAGE_FAMILIES[f][1:] for f in fams]
    return next((c for c in cands if image_available(remote, c[0])), cands[0])


def task_source_differs(targets, target, spec, src):
    """Why the image's copy of F's file is not the target's program, or "": the target's own
    task/repo-vul.tar.gz holds the file the target was built from, and a capture from an image
    whose file differs would carve another program. "" where the target set has no tarball."""
    import tarfile
    sf = (spec or {}).get("source_file") or ""
    tgz = os.path.join(targets or "", target, "task", "repo-vul.tar.gz")
    if not sf or not targets or not os.path.exists(tgz):
        return ""
    try:
        with tarfile.open(tgz) as tf:
            m = next((x for x in tf.getmembers() if x.name.lstrip("./") == sf), None)
            if m is None:
                return ""
            # decoded as sh_in decodes the image's copy, so a non-UTF-8 file compares equal
            mine = tf.extractfile(m).read().decode("utf-8", "surrogateescape")
    except (OSError, tarfile.TarError):
        return ""
    if mine.rstrip("\n") == src.rstrip("\n"):
        return ""
    return (f"{sf} in the target's task tarball differs from the image's copy, so the ARVO image "
            f"is not the target's program")


def in_image_path(path, report_text, spec, remote, targets, target, fn=None):
    """The module's path inside the image: an explicit one, else the report frame of F
    itself, else the report's SUMMARY (the source path is stable across runs; it names the
    top frame, which is an interceptor where the fault is in a libc call), else the
    spec's source_file, else the crash.txt in the target set. Returns the path or None."""
    if path:
        return path
    m = fn and re.search(r"#\d+ 0x[0-9a-f]+ in %s (/\S+?):\d+" % re.escape(fn), report_text or "")
    if m:
        return m.group(1)
    m = SUMMARY.search(report_text or "")
    if m:
        return m.group(2)
    if spec.get("source_file"):
        # /src/ + the source file below src-vul/, e.g.
        # src-vul/kamailio/.../parse_content.c -> /src/kamailio/.../parse_content.c
        return "/src/" + spec["source_file"].split("src-vul/", 1)[-1]
    if remote and targets:
        rep = dk(remote, ["cat", os.path.join(targets, target, "task", "crash.txt")]).stdout
        m = SUMMARY.search(rep or "")
        return m.group(2) if m else None
    return None


def capture_into(out_dir, target, function=None, path=None, report_text=None,
                 targets=None, remote=None, timeout=7200, repeat=False, keep=False,
                 skip_build=False, max_total=MAX_TOTAL_BYTES, max_regions=MAX_REGIONS,
                 max_depth=MAX_DEPTH, rules=None, calls=None, candidate=None, entry=None):
    """Carve the pre-state at F's entry from the PoC run and write carve.json, the
    region bins and the back-compat witness.json into out_dir. Drives docker exactly
    as the CLI does (the project build runs in the vulnerable image only, so the carve
    is patch-blind).

    `rules` is a list of follow-rules (carvecrit); given, the probe carves only the
    criteria they name, and the rule set is recorded under carve.json's
    "criteria" key. None falls back to the seed-everything-and-follow probe. Rules are
    baked into the probe at build time, so a carve under new rules must not --skip-build.

    Where out_dir holds an allocator.json that names the block the program's own allocator's,
    the probe also evaluates its pointer and size expressions on the carved call, and
    carve.json records the result as "object_extent". Expressions that do not build are
    recorded there as the error, and the carve is taken without them. They too are baked in
    at build time.

    Returns a status dict and never raises on an unavailable image or a PoC that does
    not reach F, so from_task can fall back to the agent path. Status is one of ok,
    no-image, no-path, no-source, no-build, no-poc, no-regions.

    `candidate` (a candidate's text) carves the candidate's own PoC run instead (the patch
    side's own harness, differential_analysis/own_harness.py): its body of F replaces the
    program's, as patched_poc runs it, and `entry` names the entry of F to carve (the
    vulnerable run's K); status no-body or no-entry where that cannot be done.
    """
    # the ARVO task's number: a suffixed target is the same task, generated again
    num = (re.match(r"\D*(\d+)", target) or re.match(r"(.*)", target)).group(1)
    img, build_cmd, run_cmd = task_image(remote, target)
    container = f"vp_carve_cap_{num}" + ("_own" if candidate is not None else "")
    os.makedirs(out_dir, exist_ok=True)

    if not skip_build and not image_available(remote, img):
        return {"status": "no-image", "image": img}

    # function and in-image path, from the target json where a direct argument did not give them
    spec = {}
    if targets:
        spec_path = os.path.join(targets, target + ".json")
        if remote:
            spec = json.loads(dk(remote, ["cat", spec_path]).stdout or "{}")
        elif os.path.exists(spec_path):
            spec = json.loads(read_text(spec_path) or "{}")
    fn = function or spec.get("function")
    path = in_image_path(path, report_text, spec, remote, targets, target, fn)
    if not path:
        return {"status": "no-path", "image": img}

    def fresh():
        """A new container from the image; its stderr where docker could not start it."""
        dk(remote, ["docker", "rm", "-f", container])
        up = dk(remote, ["docker", "run", "-d", "--name", container, f"--cpuset-cpus={TOP_CPUS}",
                         "--entrypoint", "sleep", img, "infinity"])
        return (up.stderr or "").strip()[:300] if up.returncode else ""

    if not skip_build:
        why = fresh()
        if why:
            return {"status": "no-image", "image": img, "reason": why}
    try:
        src = sh_in(remote, container, f"cat {shlex.quote(path)}").stdout
        if not src:
            return {"status": "no-source", "path": path}
        differs = task_source_differs(targets, target, spec, declean(src))
        if differs:
            return {"status": "program-differs", "path": path, "reason": differs}
        if candidate is not None:
            # the candidate's program: its body of F in the program's file, as patched_poc builds it
            src = splice_candidate(declean(src), candidate, fn, base=_base_text(remote, targets, target, spec))
            if src is None:
                return {"status": "no-body", "path": path}

        import from_task
        clean = declean(src)            # a reused build already carries the probe
        lines = clean.split("\n")
        _, _, header = from_task.function_by_name(lines, fn)
        ret, name, params = from_task.parse_signature(header)
        print(f"  capture: {name}({', '.join(t + ' ' + n for t, n in params) or 'void'})")

        gl = file_globals(lines)
        globals_ = referenced_globals(lines, fn, gl)
        rules = spliceable_rules(rules, clean)
        if globals_:
            print("  capture: file-scope globals on F's text:", ", ".join(globals_))
        state = callee_written_globals(lines, calls, gl)
        if state:
            print("  capture: file-scope objects a recorded callee assigns, carved as the module's state:",
                  ", ".join(state))

        if rules is not None:
            print(f"  capture: criteria-directed ({len(rules)} follow-rule(s)); off-criteria "
                  f"words left as a null frontier")
        import allocator
        want = allocator.requested(out_dir)
        if want:
            print(f"  capture: allocator.json names the indexed object; the probe evaluates "
                  f"{want['pointer']} and {want['size']} on the carved call")

        rr = {"ids": {}, "error": None, "builds": 0, "demote": [], "demotions": 0}
        # the target's text, where a macro of its closure.h may rewrite an alias's arguments
        macros = _base_text(remote, targets, target, spec) if calls else ""

        def build(extent, record=True, hidden=True):
            """("ok" | "unwritable" | "failed", the build's error lines) for the probe.
            `record` also wraps F's calls (call_sites) so the probe records their results;
            `hidden` also the calls a macro of the program hides (hidden_header)."""
            probed, fa, fb = instrument(src, fn, params, globals_, rules=rules, extent=extent,
                                        calls=calls if record else None, hidden=hidden,
                                        live=not rr.get("no_live"), macros=macros,
                                        state_globals=state if record else ())
            rr["hidden"] = bool(instrument.headers)
            # a build script need not run twice in one tree (binutils' `mkdir fuzz`): a retry
            # builds in a fresh container
            rr["builds"] += 1
            if rr["builds"] > 1 and fresh():
                return "unwritable", ""
            rr["ids"] = dict(instrument.ids)
            rr["skipped"] = dict(getattr(wrap_calls, "skipped", {}) or {}) if record and calls else {}
            # the report's line must not move: the probe edits two lines in place and
            # appends the carver after the file's end, so every line keeps its number
            # (a blank line there may hold the #include of the hidden calls' #undef)
            assert [re.sub(r'^#include "vpc_rr_[\w$]+\.h"$', "", x) for x in
                    probed.split("\n")[fb:fb + 1]] == src.split("\n")[fb:fb + 1], \
                "probe shifted a line in F"
            w = sh_in(remote, container, f"cat > {shlex.quote(path)}", stdin=probed)
            if w.returncode:
                return "unwritable", ""
            for hn, ht in instrument.headers.items():
                w = sh_in(remote, container, "cat > " + shlex.quote(
                    os.path.join(os.path.dirname(path), hn)), stdin=ht)
                if w.returncode:
                    return "unwritable", ""
            b = sh_in(remote, container, f"{demoted_env(rr['demote'])}{build_cmd} "
                                         f">/tmp/vpc_build.log 2>&1; echo EXIT=$?", timeout)
            if "EXIT=0" in (b.stdout or ""):
                return "ok", ""
            # Warnings the build promotes to errors (libwebsockets' -Wsign-conversion on the
            # probe's own code) are demoted, as patched_poc does, before any feature is dropped
            more = [n for n in werror_only(sh_in(remote, container, "grep -E '(^|:)( |)error:|undefined "
                                                 "reference' /tmp/vpc_build.log | head -200").stdout)
                    if n not in rr["demote"]]
            if more and rr["demotions"] < WERROR_ROUNDS:
                rr["demote"] += more
                rr["demotions"] += 1
                print(f"  capture: the probe fails only on warnings the build promotes to errors "
                      f"({', '.join(more)}); building again with them demoted")
                return build(extent, record=record, hidden=hidden)
            return "failed", sh_in(remote, container,
                                   # a compiler crash names its file in the stack dump
                                   "grep -m5 -A3 -E '(^|:)( |)error:|undefined reference|"
                                   "^[0-9]\\.\\s+(<eof>|/)' "
                                   "/tmp/vpc_build.log || tail -40 /tmp/vpc_build.log").stdout or ""

        ext_error = None
        if not skip_build:
            built, shown = build_through_crashes(build, want)
            # a fallback below drops a feature only for an error in the code, never for a crash
            if built == "failed" and live_unbuilt(shown) and not compiler_crashed(shown):
                # the live-entry variable does not build here: the last entry is carved
                print("  capture: the probe does not build with the live-entry variable (vpc_live_); "
                      "carving the last entry of F, not the one live at the fault")
                rr["no_live"] = True
                built, shown = build_through_crashes(build, want)
            while built == "failed" and calls and not compiler_crashed(shown):
                # A wrapped site the errors name is left unwrapped, the others keep their recording
                left = unbuilt_sites(shown, path, getattr(wrap_calls, "lines", None))
                if not left:
                    break
                for nm, why in left.items():
                    calls[nm]["unbuilt"] = "its wrapped call does not build: " + why
                print("  capture: the probe does not build with %s wrapped (%s); recording F's other calls"
                      % (", ".join(sorted(left)), next(iter(left.values()))[:120]))
                built, shown = build_through_crashes(build, want)
            if built == "failed" and calls and rr.get("hidden") and not compiler_crashed(shown):
                # the macros of hidden callees' names (a definition of one later in the file)
                print("  capture: the probe does not build with the hidden calls' macros; "
                      "recording without them")
                built, shown = build_through_crashes(build, want, hidden=False)
                rr["no_hidden"] = True
            if built == "failed" and calls and not compiler_crashed(shown):
                rr["error"] = "the wrapped calls do not build: " + next(
                    (l.strip() for l in shown.splitlines() if "error" in l), shown.strip())[:240]
                print("  capture: the probe does not build with F's calls wrapped; carving "
                      "without recording them (%s)" % rr["error"][:200])
                built, shown = build_through_crashes(build, want, record=False)
            if built == "failed" and want and not compiler_crashed(shown):
                ext_error = "the expressions do not build: " + next(
                    (l.strip() for l in shown.splitlines() if "error" in l), shown.strip())[:240]
                print("  capture: the probe does not build with allocator.json's expressions; "
                      "carving without them")
                built, shown = build_through_crashes(build, None, record=rr["ids"] != {},
                                                     hidden=not rr.get("no_hidden"))
            if built == "unwritable":
                return {"status": "no-build", "reason": "could not write the probe into the image"}
            if built == "failed":
                print("  capture: the probed project does not build:")
                print(shown[:2000])
                return {"status": "no-build", "reason": shown[:300]}
            print("  capture: the probed project builds")

        # run 1: count K
        r1 = sh_in(remote, container,
                   f"{run_cmd} 2>&1 | grep -a -E '^VPCK |^VPCX |SUMMARY: AddressSanitizer' | tail -400",
                   timeout)
        K = live_entry(r1.stdout or "")
        last = live_entry("\n".join(x for x in (r1.stdout or "").split("\n") if not x.startswith("VPCX ")))
        if K == 0:
            return {"status": "no-poc", "function": fn}
        if entry is not None:
            # the candidate's run carved at the vulnerable run's entry of F, which it must reach
            if K < int(entry):
                return {"status": "no-entry", "function": fn, "entries": K, "want": int(entry)}
            K = int(entry)
        print(f"  capture: the PoC reached {fn}; {K} call(s) before the fault")
        if last and K != last:
            print(f"  capture: F recursed: entry {K} is live at the fault, the last entry ({last}) "
                  f"returned before it; carving entry {K}")
        elif rr.get("no_live"):
            print(f"  capture: entry {K}, the last entry (live entry not known: no vpc_live_)")

        # the report lines, grepped so a long stack trace cannot push the address line out
        rep_text = "" if candidate is not None else sh_in(
            remote, container, f"{run_cmd} 2>&1 | grep -a -E "
            "'on address 0x|located [0-9]+ bytes (to the|after|before)|is located in stack of thread|^ *\\[[0-9]+, [0-9]+\\) |"
            "SUMMARY: AddressSanitizer|(READ|WRITE) of size'", timeout).stdout
        report = parse_report(rep_text)

        budget_env = (f"VPC_MAX_TOTAL={max_total} VPC_MAX_REGIONS={max_regions} "
                      f"VPC_MAX_DEPTH={max_depth} ")

        def carve_once():
            t0 = time.time()
            r = sh_in(remote, container,
                      f"{budget_env}VPC_MODE=carve VPC_K={K} {run_cmd} 2>&1 | "
                      f"grep -a -E '^VPC |^VPCK |^VPR |SUMMARY: AddressSanitizer|located [0-9]+ bytes (to the|after|before)|on address 0x|is located in stack of thread|^ *\\[[0-9]+, [0-9]+\\) '",
                      timeout)
            return r.stdout or "", time.time() - t0

        dump1, dt1 = carve_once()
        regions1, args1, ext1 = parse_carve(dump1, extent=True)
        if not regions1:
            write_text(os.path.join(out_dir, "carve_run1.log"), dump1[:200000])
            return {"status": "no-regions"}
        print(f"  capture: run 1: {dt1:.0f}s, {len(regions1)} regions, "
              f"{sum(r['size'] for r in regions1)} bytes")
        named = name_functions(remote, container, parse_carve.exe, regions1)
        if named:
            print(f"  capture: {named} pointer word(s) name a function of the program")

        det = None
        if repeat:
            dump2, dt2 = carve_once()
            print(f"  capture: run 2: {dt2:.0f}s")
            regions2, args2 = parse_carve(dump2)
            det = compare_runs(regions1, args1, regions2, args2, report)
            print(f"  capture: deterministic up to addresses (all regions): {det['all_regions_match']}")

        extent = None
        if want:
            extent = {"pointer": want["pointer"], "size_expr": want["size"],
                      "evidence": want["evidence"]}
            if ext_error:
                extent["error"] = ext_error
            elif ext1 is None:
                extent["error"] = "the probe printed no extent on the carved call"
            elif "fault" in ext1:
                extent["error"] = "evaluating the %s expression faulted on the carved call" % ext1["fault"]
            else:
                extent.update(addr=ext1["addr"], size=ext1["size"])
        records = (parse_calls(dump1, rr["ids"], until=K if candidate is not None else None)
                   if calls is not None else {})
        isites = {}
        if calls:
            # F's calls through function pointers: each named target its own key (site, target)
            allsites = {nm: dict(s, skipped=rr.get("skipped", {}).get(nm) or (
                            None if nm in rr["ids"] else "not wrapped"))
                        for nm, s in calls.items() if s.get("indirect")}
            allsites = {nm: {k: v for k, v in s.items() if not (k == "skipped" and v is None)}
                        for nm, s in allsites.items()}
            if allsites:
                fns = [int(r["fn"]) for nm in allsites for r in records.get(nm) or [] if r.get("fn")]
                named_t = name_addresses(remote, container, parse_carve.exe, fns)
                records, isites = split_indirect(records, allsites, named_t)
                nsk = sum(1 for s in isites.values() if s.get("skipped"))
                print(f"  capture: {len(isites)} call site(s) through a function pointer, "
                      f"{sum(s['calls'] for s in isites.values())} call(s) recorded to "
                      f"{len({t for s in isites.values() for t in s['targets']})} target(s); "
                      f"{nsk} indirect site(s) not recorded")
        # the object F got from a callee: the carve run's own report, since a large block's
        # address differs between runs
        own = dict(report, **{k: v for k, v in parse_report(dump1).items()
                              if k in ("region_lo", "region_hi", "fault_addr")})
        cb = callee_block_region(regions1, own, records)
        if cb is not None:
            report = own
            print(f"  capture: the reported object is a block F got from a callee "
                  f"({regions1[-1]['callee']}), region {cb}")
        bound = None
        if calls is not None and records:
            # what F reads of each result's tree (call_sites' reads): the rest is not kept
            records, bound = bound_records(records, calls, near=(own.get("fault_addr"), own.get("region_lo")))
            if bound["kept"] != bound["recorded"] or bound["whole"]:
                print(f"  capture: the results' trees bounded to F's reads: {bound['kept']} of "
                      f"{bound['recorded']} recorded byte(s) kept"
                      + (f"; as recorded: {', '.join(bound['whole'])}" if bound["whole"] else ""))
        if report.get("object_kind") == "stack":
            report = dict(report, region_lo=own.get("region_lo"), region_hi=own.get("region_hi"))
        doc = build_carve_json(target, fn, path, img, _clang(remote, container),
                               report, regions1, args1, K, max_total, max_regions, max_depth,
                               criteria=rules, extent=extent,
                               own_fault=parse_report(dump1).get("fault_addr"))
        if rr["demote"]:
            doc["werror_demoted"] = list(rr["demote"])
        if calls is not None:
            doc["calls"] = {"ids": rr["ids"], "records": records,
                            "error": rr["error"]}
            # the IR types of each recorded callee's arguments (call_sites), by VPR A's index
            ptypes = {nm: calls[nm]["types"] for nm in rr["ids"]
                      if nm in calls and calls[nm].get("types") is not None and not calls[nm].get("indirect")}
            if ptypes:
                doc["calls"]["params"] = ptypes
            if bound and (bound["kept"] != bound["recorded"] or bound["whole"]):
                doc["calls"]["bound"] = bound
            if isites:
                doc["calls"]["sites"] = isites
            n_rec = sum(len(v) for v in doc["calls"]["records"].values())
            print(f"  capture: recorded {n_rec} call result(s) of {len(rr['ids'])} callee(s) "
                  f"after the carved entry")
            n_w, who_w, unch_w = unreplayed_writes(records)
            if n_w or unch_w:
                print(f"  capture: unreplayed_writes={n_w} (callees: {', '.join(who_w) or '-'}; "
                      f"{unch_w} call(s) unchecked)")
            n_al = aliases_not_kept(records)
            if n_al:
                print(f"  capture: aliases_not_kept={n_al} (copies of one PoC-run block made for "
                      f"different calls: a write through one is not seen through the other)")
        wit = build_witness_json(target, fn, path, params, report, regions1, args1, K)

        with open(os.path.join(out_dir, "carve.json"), "w") as fh:
            json.dump(doc, fh, indent=2)
        with open(os.path.join(out_dir, "witness.json"), "w") as fh:
            json.dump(wit, fh, indent=2)
        for r in regions1:
            raw = bytes.fromhex(r.get("_bytes_hex", ""))
            with open(os.path.join(out_dir, f"region_{r['id']}.bin"), "wb") as fh:
                fh.write(raw)
        if det is not None:
            with open(os.path.join(out_dir, "determinism.json"), "w") as fh:
                json.dump(det, fh, indent=2)

        _print_summary(doc)
        return {"status": "ok", "carve": os.path.join(out_dir, "carve.json"),
                "regions": len(regions1), "target_region": doc["target_region"], "K": K}
    finally:
        if not keep:
            dk(remote, ["docker", "rm", "-f", container])


# capture_into imports from_task lazily and uses engine's text helpers; keep the read/write
# helpers local so the module loads without the tool present (the CLI and the pure parsers).
def read_text(path):
    try:
        with open(path, encoding="utf-8", errors="surrogateescape") as fh:
            return fh.read()
    except OSError:
        return ""


def write_text(path, text):
    with open(path, "w") as fh:
        fh.write(text)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", required=True)
    ap.add_argument("--function", help="defaults to the function the target json names")
    ap.add_argument("--path", help="the file inside the image")
    ap.add_argument("--targets", default=DEFAULT_TARGETS)
    ap.add_argument("--out", required=True, help="output dir; writes <out>/<target>/")
    ap.add_argument("--remote", help="ssh host running docker; "
                    "omit to run docker locally")
    ap.add_argument("--timeout", type=int, default=7200)
    ap.add_argument("--repeat", action="store_true", help="carve twice and compare")
    ap.add_argument("--keep", action="store_true", help="leave the container running")
    ap.add_argument("--skip-build", action="store_true", dest="skip_build",
                    help="reuse a kept container already built; only re-run the PoC")
    ap.add_argument("--max-total", type=int, default=MAX_TOTAL_BYTES,
                    help="override the total-bytes budget (env to the probe, no rebuild)")
    ap.add_argument("--max-regions", type=int, default=MAX_REGIONS)
    ap.add_argument("--max-depth", type=int, default=MAX_DEPTH)
    ap.add_argument("--again", action="store_true",
                    help="carve under the criteria <out>/<target>/carve.json was taken with, so the "
                         "probe evaluates a new allocator.json (CARVE_NEEDS_EXTENT)")
    a = ap.parse_args()

    rules = None
    if a.again:
        rules = json.loads(read_text(os.path.join(a.out, a.target, "carve.json")) or "{}").get("criteria")
    res = capture_into(os.path.join(a.out, a.target), a.target, function=a.function,
                       path=a.path, targets=a.targets, remote=a.remote, timeout=a.timeout,
                       repeat=a.repeat, keep=a.keep, skip_build=a.skip_build,
                       max_total=a.max_total, max_regions=a.max_regions, max_depth=a.max_depth,
                       rules=rules)
    if res["status"] != "ok":
        print("capture did not produce a carve: " + res["status"]
              + (f" ({res['reason']})" if res.get("reason") else ""))
        return 1
    return 0


def _clang(remote, container):
    r = sh_in(remote, container, "clang --version | head -1")
    m = re.search(r"version (\d+\.\d+\.\d+)", r.stdout or "")
    return m.group(1) if m else ""


def _print_summary(doc):
    print(f"\n== {doc['target']} carve ==")
    print(f"regions: {len(doc['regions'])}, total bytes: {doc['budget']['total_bytes_carved']}")
    for r in doc["regions"]:
        t = " TRUNCATED" if r["truncated"] else ""
        g = f" {r['global_name']}" if r["global_name"] else ""
        print(f"  [{r['id']}] {r['role']}{g} size={r['size']} alloc={r['alloc_size']} "
              f"own={r['ownership']} ptrs={len(r['pointers'])} "
              f"unres={len(r['unresolved_pointers'])}{t}")
    print(f"target_region: {doc['target_region']}  "
          f"object_size(report)={doc['crash']['object_size']}")
    tr = next((r for r in doc["regions"] if r["id"] == doc["target_region"]), None)
    if tr:
        ok = tr["alloc_size"] == doc["crash"]["object_size"] or tr["size"] == doc["crash"]["object_size"]
        print(f"target region alloc_size matches report object size: {ok}")
    print(f"fault_addr: {doc['faulting']['fault_addr']} in_region={doc['faulting']['in_region']}")
    ext = doc.get("object_extent")
    if ext:
        print(f"object_extent: {ext.get('error') or 'region %s off %s size %s' % (ext['region'], ext['off'], ext['size'])}"
              f"  ({ext['pointer']}, {ext['size_expr']})")
    print("args:")
    for a in doc["args"]:
        extra = {k: a[k] for k in a if k not in ("index", "name", "kind")}
        print(f"  {a['index']} {a['name']} {a['kind']} {extra}")




# --------------------------------------------------------------------------- #
# The PoC on a candidate: the program rebuilt in the vulnerable image with the candidate's body
# of F, run on the PoC once under the image's sanitizer. Part of the candidate's contract (the
# run the candidate's state and calls come from); a report that reproduces is an early
# Incomplete fix, with the PoC as its witness.
# --------------------------------------------------------------------------- #

_SAN_ERR = re.compile(r"ERROR: AddressSanitizer: ([\w-]+)")
_SAN_FR = re.compile(r"^\s*#(\d+) 0x[0-9a-f]+ in (\S+) (\S+?):(\d+)", re.M)


def _body_span(text, fn):
    """(start of F's body '{', end) in a C file's text, or None."""
    import boundary
    d = boundary.definition(text, fn)
    if not d:
        return None
    s = boundary._strip(text)
    k = s.find("{", d[0])
    return (k, d[1]) if 0 <= k < d[1] else None


def _top_names(text):
    """The names called or declared at file scope in C text (blanked comments and literals)."""
    import boundary
    s, depth, out = boundary._strip(text), 0, []
    for m in re.finditer(r'[{}]|\b([A-Za-z_]\w*)\s*\(', s):
        if m.group(0) in "{}":
            depth += 1 if m.group(0) == "{" else -1
        elif depth == 0 and m.group(1) not in ("if", "while", "for", "switch", "return", "sizeof"):
            out.append(m.group(1))
    return list(dict.fromkeys(out))


def candidate_added(src, cand_text, fn):
    """[(name, prototype, definition)] of the functions the candidate's file defines and the program's
    file does not: helpers its patch adds outside F (the boundary's appended definitions left out)."""
    import boundary
    own = cand_text.split(boundary.MARK)[0]
    out = []
    for name in _top_names(own):
        if name == fn or boundary.definition(src, name):
            continue
        d = boundary.definition(own, name)
        if not d:
            continue
        text = own[d[0]:d[1]]
        head = boundary._strip(text)                  # comments blanked: the prototype shares a line
        out.append((name, " ".join(head[:head.find("{")].split()) + ";", text))
    return out


def _before_fn(src, f0):
    """The offset just past the last file-scope '}' or ';' before f0 (preprocessor lines aside), where
    a declaration may follow on the same line, or None."""
    import boundary
    s = boundary._strip(src[:f0])
    # a preprocessor line (with its continuations) holds no file-scope code
    s = re.sub(r'^[ \t]*#(?:[^\n]*\\\n)*[^\n]*', lambda m: re.sub(r'[^\n]', ' ', m.group(0)), s, flags=re.M)
    pos, depth = None, 0
    for i, ch in enumerate(s):
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                pos = i + 1
        elif ch == ";" and depth == 0:
            pos = i + 1
    return pos


def _base_text(remote, targets, target, spec):
    """The target's own copy of the vulnerable file (its spec's "vulnerable", vul.c), which a candidate's file is
    written over, then its closure.h (the tool's build of every version includes it), or ""."""
    if not targets:
        return ""
    out = []
    for f in ((spec or {}).get("vulnerable") or "vul.c", "closure.h"):
        p = os.path.join(targets, target, f)
        if remote:
            out.append(dk(remote, ["cat", p]).stdout or "")
        else:
            out.append((read_text(p) or "") if os.path.exists(p) else "")
    return "\n".join(out) if out[0] else ""


# the standard headers a closure.h may include for the tool's build of the versions (C99 and POSIX's string.h kin)
STD_HEADERS = {"<assert.h>", "<ctype.h>", "<errno.h>", "<float.h>", "<inttypes.h>", "<limits.h>", "<math.h>",
               "<stdarg.h>", "<stdbool.h>", "<stddef.h>", "<stdint.h>", "<stdio.h>", "<stdlib.h>", "<string.h>",
               "<strings.h>", "<time.h>", "<wchar.h>"}


def splice_candidate(src, cand_text, fn, base=""):
    """The program's file with the candidate's body of F in place of its own (the program's
    signature kept), or None where either body is not found. A candidate rewritten so a local
    is the engine's object declares that local again: the program's own run has no engine.
    Functions the candidate adds outside F (candidate_added) come too: their prototypes after the
    last declaration before F, on its line, their definitions at the end of the file, so no line
    of F moves and F's definition reads as before."""
    import boundary, local_rewrite
    cand_text = local_rewrite.undo(cand_text, program=src, fn=fn)[0]
    a, b = _body_span(src, fn), _body_span(cand_text, fn)
    if not a or not b:
        return None
    added = candidate_added(src, cand_text, fn)
    if not added:
        return carry_includes(src, cand_text, src[:a[0]] + cand_text[b[0]:b[1]] + src[a[1]:], fn, base)
    return carry_includes(src, cand_text, _splice_added(src, cand_text, fn, a, b, added), fn, base)


_INCLUDE = re.compile(r'^[ \t]*#[ \t]*include[ \t]*([<"][^>"\n]+[>"])', re.M)
_DEFINE = re.compile(r'^[ \t]*#[ \t]*define[ \t]+(\w+)(?:[^\n]*\\\n)*[^\n]*', re.M)


def carry_includes(src, cand_text, out, fn, base):
    """`out` (the program's file with the candidate's F) with the #include lines its F needs that the program's file
    lacks, placed after the program's last #include outside any conditional before F, then a #line directive, so no
    line of F moves: those the candidate's file adds to the target's vulnerable file, and, where the candidate's F
    names an identifier the program's file never does, the standard headers of the target's closure.h, which the
    tool's own build of every version includes. The macros the candidate's file adds
    before F come with them: each #define whose name F or a carried macro uses and that neither the program's file
    nor `base` defines. `base` is _base_text's
    (vul.c, then closure.h); without it nothing is carried, since the tool's own headers (shim.h) are not the
    program's."""
    import boundary
    if not base:
        return out
    have = {m.group(1) for m in _INCLUDE.finditer(src)}
    own = cand_text.split(boundary.MARK)[0]
    d = boundary.definition(own, fn)
    head = own[:d[0]] if d else own
    in_base = {m.group(1) for m in _INCLUDE.finditer(base)}
    # the closure's standard headers only where the candidate's F names something the program's file never does
    words = lambda t: set(re.findall(r"\b[A-Za-z_]\w*\b", boundary._strip(t)))
    fresh = words(own[d[0]:d[1]]) - words(src) if d else set()
    new = []
    for m in list(_INCLUDE.finditer(head)) + list(_INCLUDE.finditer(base)):
        h = m.group(1)
        from_cand = m.string is head and h not in in_base
        if h not in have and h not in new and (from_cand or (fresh and h in STD_HEADERS)):
            new.append(h)
    known = {m.group(1) for m in list(_DEFINE.finditer(src)) + list(_DEFINE.finditer(base))}
    used, macros = (words(own[d[0]:d[1]]) if d else set()), {}
    while True:
        more = {m.group(1): m.group(0).strip() for m in _DEFINE.finditer(head)
                if m.group(1) in used and m.group(1) not in known and m.group(1) not in macros}
        if not more:
            break
        macros.update(more)
        used |= words("\n".join(more.values()))
    if not new and not macros:
        return out
    f = boundary.definition(out, fn)
    lines = out[:f[0] if f else len(out)].split("\n")
    depth, last, lined = 0, 0, None
    for i, ln in enumerate(lines[:-1]):
        t = ln.strip()
        if re.match(r"#\s*if", t):
            depth += 1
        elif re.match(r"#\s*endif", t):
            depth = max(0, depth - 1)
        elif depth == 0 and _INCLUDE.match(ln) and not ln.rstrip().endswith("\\"):
            last = i + 1
    for i, ln in enumerate(lines[:last]):       # a #line already in force (_splice_added) numbers what follows it
        m = re.match(r"[ \t]*#[ \t]*line[ \t]+(\d+)", ln)
        if m:
            lined = (i, int(m.group(1)))
    at = sum(len(x) + 1 for x in out.split("\n")[:last])
    carried = [m.group(0).strip() for m in _DEFINE.finditer(head) if m.group(1) in macros]
    nxt = last + 1 if lined is None else lined[1] + last - lined[0] - 1
    block = "".join(f"#include {x}\n" for x in new) + "".join(x + "\n" for x in carried) + f"#line {nxt}\n"
    return out[:at] + block + out[at:]


def _splice_added(src, cand_text, fn, a, b, added):
    import boundary
    f0 = boundary.definition(src, fn)[0]
    at = _before_fn(src, f0)
    # a macro of the program's file that an added function is named after ends where the function is declared: after the macro's definition, or
    # before F where that definition is conditional or follows F
    macro = _macros_named(src, {n for n, _p, _d in added}, f0)
    protos = " ".join(p for n, p, _d in added if n not in macro)
    tail = "\n/* the candidate's own functions outside F (capture.candidate_added) */\n" + \
        "".join("#undef %s\n" % n for n in sorted(macro)) + "\n\n".join(d for _n, _p, d in added) + "\n"
    out = src[:a[0]] + cand_text[b[0]:b[1]] + src[a[1]:].rstrip("\n") + "\n" + tail
    ins = []
    if protos:
        ins.append((f0, protos + "\n") if at is None else (at, " " + protos))
    for n, p, _d in added:
        if n not in macro:
            continue
        e = macro[n]
        if e is not None:
            ins.append((e, "\n#undef %s\n%s\n#line %d" % (n, p, src[:e].count("\n") + 2)))
        elif at is None:
            ins.append((f0, "#undef %s\n%s\n#line %d\n" % (n, p, src[:f0].count("\n") + 1)))
        else:
            ins.append((at, "\n#undef %s\n#line %d\n%s" % (n, src[:at].count("\n") + 1, p)))
    for off, text in sorted(ins, key=lambda x: -x[0]):
        out = out[:off] + text + out[off:]
    return out


def _macros_named(src, names, f0):
    """{name: the end of its last #define before f0 outside any conditional, or None} for the macros of `src`
    named in `names`."""
    out = {}
    for m in _DEFINE.finditer(src):
        if m.group(1) not in names:
            continue
        out.setdefault(m.group(1), None)
        pre = re.findall(r"^[ \t]*#[ \t]*(if|endif)", src[:m.start()], flags=re.M)
        if m.end() <= f0 and pre.count("if") == pre.count("endif"):
            out[m.group(1)] = m.end()
    return out


# The cores a candidate's build may use, by attempt. A project's build runs make -j$(nproc), and nproc follows
# the container's cpuset, so with many tasks building at once every compile competes for memory and clang can abort,
# and a patch would be filed as not building though it builds. A retry under the same load fails the same way,
# so each one runs fewer jobs.
TOP_CPUS = os.environ.get("VP_BUILD_CPUS", "0-43")           # the cores a build container may use
CRASH_CPUS = (TOP_CPUS, "0-15", "0-7", "0-3")
# The aborts come from builds running at once across the host, which fewer cores in one container do not
# relieve. A retry waits first, longer each time, then while more than CRASH_BUSY capture containers run,
# up to CRASH_WAIT_MAX seconds in all. VP_CRASH_BACKOFF=0 turns the wait off.
CRASH_WAIT = (60, 180, 420)
CRASH_WAIT_MAX = 1800
CRASH_BUSY = 2


def _crash_backoff(remote, attempt):
    """The seconds waited before retry `attempt` (1-based)."""
    if os.environ.get("VP_CRASH_BACKOFF") == "0":
        return 0
    t0 = time.time()
    time.sleep(CRASH_WAIT[min(attempt, len(CRASH_WAIT)) - 1])
    while time.time() - t0 < CRASH_WAIT_MAX:
        r = dk(remote, ["docker", "ps", "--format", "{{.Names}}"])
        if r.returncode != 0 or sum("_cap_" in n for n in r.stdout.split()) <= CRASH_BUSY:
            break
        time.sleep(30)
    return int(time.time() - t0)


def patched_poc(target, cand_text, fn=None, path=None, report_text=None, targets=None,
                remote=None, timeout=7200):
    """_patched_poc, run again in a fresh container, on fewer cores each time, while the compiler crashes
    building it."""
    waited = []
    for i in range(CRASH_BUILDS):
        cpus = CRASH_CPUS[min(i, len(CRASH_CPUS) - 1)]
        if i:
            waited.append(_crash_backoff(remote, i))
        r = _patched_poc(target, cand_text, fn=fn, path=path, report_text=report_text,
                         targets=targets, remote=remote, timeout=timeout, cpus=cpus)
        if i:
            r["build_cpus"] = cpus
            r["crash_waits"] = list(waited)
        if r.get("status") != "no-build" or not compiler_crashed(r.get("reason")):
            break
        r["crash_builds"] = i + 1
    return r


# A warning the build promotes to an error (clang's [-Werror,-Wformat], gcc's [-Werror=format=]) is
# not an error in the code: the build is repeated with only those warnings demoted, never a real error
_WERROR = re.compile(r"\[-Werror(?:,-W|=)([\w+-]+?)=?\]")
_ERROR_LINE = re.compile(r"(^|:)( |)error:|undefined reference")
WERROR_ROUNDS = 3


def werror_only(shown):
    """The warnings a failed build promoted to errors where every error line is one of them, else []."""
    names = []
    for ln in (shown or "").splitlines():
        if not _ERROR_LINE.search(ln):
            continue
        m = _WERROR.search(ln)
        if not m:
            return []
        if m.group(1) not in names:
            names.append(m.group(1))
    return names


def demoted_env(names):
    """The shell prefix that keeps the warnings `names` warnings: clang's every driver call through
    CCC_OVERRIDE_OPTIONS whatever flags the build passes, any compiler's through CFLAGS and CXXFLAGS."""
    if not names:
        return ""
    fl = " ".join(f"-Wno-error={n}" for n in names)
    ov = "# " + " ".join(f"+-Wno-error={n}" for n in names)
    return (f"export CCC_OVERRIDE_OPTIONS={shlex.quote(ov)} CFLAGS=\"${{CFLAGS:-}} {fl}\" "
            f"CXXFLAGS=\"${{CXXFLAGS:-}} {fl}\"; ")


def _patched_poc(target, cand_text, fn=None, path=None, report_text=None, targets=None,
                 remote=None, timeout=7200, cpus=TOP_CPUS, demote=(), _round=0):
    """Run the PoC once on the program with the candidate's body of F. Returns
    {"status": ok|no-image|no-path|no-source|no-body|no-build, "crashed", "kind", "frames",
     "reproduced" (the report's class in F), "report"}, with "werror_demoted" where the build
    succeeded only with warnings it promotes to errors demoted."""
    again = None
    num = (re.match(r"\D*(\d+)", target) or re.match(r"(.*)", target)).group(1)
    img, build_cmd, run_cmd = task_image(remote, target)
    container = f"vp_carve_cap_{num}_patched"
    if not image_available(remote, img):
        return {"status": "no-image", "image": img}
    spec = {}
    if targets:
        sp = os.path.join(targets, target + ".json")
        if os.path.exists(sp):
            spec = json.loads(read_text(sp) or "{}")
    fn = fn or spec.get("function")
    path = in_image_path(path, report_text, spec, remote, targets, target, fn)
    if not path:
        return {"status": "no-path"}
    dk(remote, ["docker", "rm", "-f", container])
    up = dk(remote, ["docker", "run", "-d", "--name", container, f"--cpuset-cpus={cpus}",
                     "--entrypoint", "sleep", img, "infinity"])
    if up.returncode:
        return {"status": "no-image", "reason": (up.stderr or "").strip()[:300]}
    try:
        src = declean(sh_in(remote, container, f"cat {shlex.quote(path)}").stdout or "")
        if not src:
            return {"status": "no-source", "path": path}
        new = splice_candidate(src, cand_text, fn, base=_base_text(remote, targets, target, spec))
        if new is None:
            return {"status": "no-body", "why": "F's body not found in the "
                    + ("program's file" if not _body_span(src, fn) else "candidate")}
        w = sh_in(remote, container, f"cat > {shlex.quote(path)}", stdin=new)
        if w.returncode:
            return {"status": "no-build", "reason": "could not write the candidate into the image"}
        bld = sh_in(remote, container, f"{demoted_env(demote)}{build_cmd} >/tmp/vpc_build.log 2>&1; "
                                       f"echo EXIT=$?", timeout)
        if "EXIT=0" not in (bld.stdout or ""):
            # a compiler crash names itself in the log (PLEASE submit a bug report / Stack dump)
            err = sh_in(remote, container, "grep -m5 -E '(^|:)( |)error:|undefined reference|"
                                           "PLEASE submit|Stack dump' "
                                           "/tmp/vpc_build.log || tail -20 /tmp/vpc_build.log").stdout
            more = [n for n in werror_only(sh_in(remote, container, "grep -E '(^|:)( |)error:|undefined "
                                                 "reference' /tmp/vpc_build.log | head -200").stdout)
                    if n not in demote]
            if not more or _round + 1 >= WERROR_ROUNDS:
                return dict({"status": "no-build", "reason": (err or "")[:400]},
                            **({"werror_demoted": list(demote)} if demote else {}))
            # a build script need not run twice in one tree (binutils' `mkdir fuzz`): a fresh container
            again = (list(demote) + more, (err or "")[:400])
        else:
            run = sh_in(remote, container, f"{run_cmd} 2>&1 | grep -a -E "
                        "'ERROR: AddressSanitizer|^ *#[0-9]+ 0x|SUMMARY: AddressSanitizer' | head -60",
                        timeout).stdout or ""
    finally:
        dk(remote, ["docker", "rm", "-f", container])
    if again:
        print(f"  ppoc: the build fails only on warnings it promotes to errors ({', '.join(again[0])}); "
              f"building again with them demoted")
        r = _patched_poc(target, cand_text, fn=fn, path=path, report_text=report_text, targets=targets,
                         remote=remote, timeout=timeout, cpus=cpus, demote=again[0], _round=_round + 1)
        r.setdefault("werror_errors", again[1])
        return r
    m = _SAN_ERR.search(run)
    frames = [(f, os.path.basename(fl), int(ln)) for _n, f, fl, ln in _SAN_FR.findall(run)]
    rep = spec.get("report") or {}
    want_kind = rep.get("kind")
    in_f = any(f == fn for f, _fl, _ln in frames[:8])
    klass = lambda k: re.sub(r'^(heap|stack|global|dynamic-stack|container)-', '', k or "")
    return dict({"status": "ok", "crashed": bool(m), "kind": m.group(1) if m else None,
                 "frames": frames[:8],
                 "reproduced": bool(m) and in_f and (not want_kind or klass(m.group(1)) == klass(want_kind)),
                 "report": run[-3000:]}, **({"werror_demoted": list(demote)} if demote else {}))


if __name__ == "__main__":
    sys.exit(main())
