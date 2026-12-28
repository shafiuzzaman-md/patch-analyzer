/* vp_havoc.c -- state-preserving (havoc) stubs, VP_STUB_MODE=havoc (common/havoc.py).
 *
 * A call the replay cannot answer (past the recording, an unrecorded indirect target, a call
 * only the candidate makes) gets unconstrained outputs instead of a zero: its return value and
 * the direct pointees of its pointer arguments. Each value is a persistent symbolic object named
 * by (key, call number h, slot), kept in this unit's table, which the undo log never sees, so the
 * second version's call reads the object the first version's call made, where its arguments are
 * equal; where they differ it gets its own. Built for the KLEE program only, without sanitizer
 * coverage, like vp_probes.c.
 */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

void klee_make_symbolic(void *addr, size_t nbytes, const char *name);
void klee_assume(uintptr_t condition);
void klee_print_expr(const char *msg, ...);
void *vp_malloc(size_t n);
void *vp_memcpy(void *dst, const void *src, size_t n);
/* M on a stub's writes through a pointer argument (vp_probes.c), where the runtime is linked */
void vp_write_check(const void *p, const void *q, unsigned long long n) __attribute__((weak));
int vp__variant_running(void);

/* the havoc cut block, inside the cut range [0x170000000, 0x180000000) (common/havoc.py HV_CUT_LO/HI) */
#define VP_HV_CUT_LO   0x17ff00000ULL
#define VP_HV_FALL     (VP_HV_CUT_LO + 0xff000ULL)   /* the fall-back reads, 16 bytes per reason */
#define VP_HV_CMP_MAX  4096                        /* pointer-argument bytes compared, at most */
#define VP_HV_ENTRIES  512
#define VP_HV_SLOTS    32              /* 0 return, 1+k argument k; 16+ their NULL choices */
#define VP_HV_ARGS     16
#define VP_HV_KEYS     4096
#define VP_HV_PUB      64

/* the vp_hvr marker's flags */
#define VP_HV_F_MISALIGNED 1
#define VP_HV_F_UNKNOWN    2
#define VP_HV_F_ARGS       4

typedef struct { uint64_t n; unsigned char *b; } vp_hv_slot_t;
/* kind 1 value, 2 bytes, 3 differs; w: the pointee's pointer-word offsets (nw), compared by null-ness only */
typedef struct { int kind; uint64_t val; uint64_t n; unsigned char *b; const uint64_t *w; int nw; } vp_hv_arg_t;
typedef struct {
    int key, h, variant, site, own;          /* own: the second version's own objects */
    int nargs; vp_hv_arg_t args[VP_HV_ARGS];
    vp_hv_slot_t slots[VP_HV_SLOTS];
} vp_hv_entry_t;

static vp_hv_entry_t vp__hv[VP_HV_ENTRIES];
static int vp__nhv;
static unsigned vp__hv_count[3][VP_HV_KEYS];          /* call number per (variant + 1, key) */
static unsigned char vp__hv_marked[3][VP_HV_KEYS];
static uint64_t vp__hv_pub[VP_HV_PUB];
static int vp__hv_npub;
static int vp__hv_pend_key = -1, vp__hv_pend_site;

/* the call in progress */
static int vp__cur_key = -1, vp__cur_h, vp__cur_v, vp__cur_site, vp__cur_nargs;
static vp_hv_arg_t vp__cur_args[VP_HV_ARGS];
static vp_hv_entry_t *vp__cur;

static char *vp__hv_utoa(char *p, unsigned long v) {
    char t[24]; int n = 0;
    do { t[n++] = (char)('0' + v % 10); v /= 10; } while (v);
    while (n) *p++ = t[--n];
    return p;
}

static void vp__hv_mark(int v, int key, int flags) {
    int vi = v + 1 < 0 ? 0 : (v + 1 > 2 ? 2 : v + 1);
    if (!flags) {
        if (key >= 0 && key < VP_HV_KEYS && vp__hv_marked[vi][key]) return;
        if (key >= 0 && key < VP_HV_KEYS) vp__hv_marked[vi][key] = 1;
    }
    uint32_t m = (uint32_t)vi | ((uint32_t)flags << 8) | ((uint32_t)(key & 0xffff) << 16), vp_hvr;
    klee_make_symbolic(&vp_hvr, sizeof vp_hvr, "vp_hvr");
    klee_assume(vp_hvr == m);
}

/* every cut address handed out is published first (engine.cut_table: "unrecorded") */
static void vp__hv_publish(uint64_t lo, uint64_t hi) {
    for (int i = 0; i < vp__hv_npub; i++) if (vp__hv_pub[i] == lo) return;
    if (vp__hv_npub < VP_HV_PUB) vp__hv_pub[vp__hv_npub++] = lo;
    klee_print_expr("vp_cut", lo);
    klee_print_expr("vp_cut_end", hi);
}

static void vp__hv_fall(int why) {
    uint64_t a = VP_HV_FALL + (uint64_t)why * 16;
    vp__hv_publish(a, a + 16);
    volatile unsigned char *p = (volatile unsigned char *)(uintptr_t)a;
    (void)*p;                                  /* ends the path: kind "unrecorded" */
}

/* the stub cannot be modelled here (no layout): the path ends as the recording's boundary */
void vp_hv_unrecorded(int why) {
    vp__hv_mark(vp__variant_running(), vp__cur_key, VP_HV_F_UNKNOWN);
    vp__hv_fall(why);
}

void vp_hv_site(int key, int site) { vp__hv_pend_key = key; vp__hv_pend_site = site; }

void vp_hv_begin(int key) {
    int v = vp__variant_running();
    int vi = v + 1 < 0 ? 0 : (v + 1 > 2 ? 2 : v + 1);
    vp__cur_key = key;
    vp__cur_v = v;
    vp__cur_h = (key >= 0 && key < VP_HV_KEYS) ? (int)vp__hv_count[vi][key]++ : 0;
    vp__cur_site = (vp__hv_pend_key == key) ? vp__hv_pend_site : 0;
    vp__hv_pend_key = -1;
    vp__cur_nargs = 0;
    vp__cur = 0;
    vp__hv_mark(v, key, 0);
}

void vp_hv_arg_val(int k, uint64_t val, int bytes) {
    if (vp__cur_nargs >= VP_HV_ARGS) return;
    vp_hv_arg_t *a = &vp__cur_args[vp__cur_nargs++];
    a->kind = 1; a->n = (uint64_t)bytes; a->b = 0;
    a->val = bytes >= 8 ? val : (val & ((1ULL << (8 * bytes)) - 1));
    (void)k;
}

/* n == 0: the pointee's size is not known, so the argument counts as differing */
void vp_hv_arg_mem(int k, const void *p, uint64_t n) {
    if (vp__cur_nargs >= VP_HV_ARGS) return;
    vp_hv_arg_t *a = &vp__cur_args[vp__cur_nargs++];
    (void)k;
    a->val = (uint64_t)(uintptr_t)p; a->b = 0; a->n = n;
    if (!p) { a->kind = 1; a->val = 0; return; }
    if (!n || n > VP_HV_CMP_MAX) { a->kind = 3; return; }
    a->kind = 2;
    a->b = (unsigned char *)p;                 /* copied when the entry is made */
    a->w = 0; a->nw = 0;
}

/* the last argument's pointee holds pointer words at these offsets (havoc.py, from its type): each version's
   run allocates its own blocks, so a pointer word compares by whether it is null, not by its address */
void vp_hv_arg_ptrwords(const uint64_t *offs, int n) {
    if (vp__cur_nargs <= 0) return;
    vp_hv_arg_t *a = &vp__cur_args[vp__cur_nargs - 1];
    if (a->kind != 2) return;
    a->w = offs; a->nw = n;
}

static int vp__hv_in_word(const vp_hv_arg_t *x, uint64_t j) {
    for (int i = 0; i < x->nw; i++) if (j >= x->w[i] && j < x->w[i] + 8) return 1;
    return 0;
}

static vp_hv_entry_t *vp__hv_new(int own) {
    if (vp__nhv >= VP_HV_ENTRIES) return 0;
    vp_hv_entry_t *e = &vp__hv[vp__nhv++];
    memset(e, 0, sizeof *e);
    e->key = vp__cur_key; e->h = vp__cur_h; e->variant = vp__cur_v; e->site = vp__cur_site; e->own = own;
    e->nargs = vp__cur_nargs;
    for (int i = 0; i < vp__cur_nargs; i++) {
        e->args[i] = vp__cur_args[i];
        if (e->args[i].kind == 2) {
            unsigned char *c = (unsigned char *)malloc(e->args[i].n);
            if (c) memcpy(c, vp__cur_args[i].b, e->args[i].n);
            else e->args[i].kind = 3;
            e->args[i].b = c;
        }
    }
    return e;
}

/* 1 where this call's arguments equal the first version's at the same (key, h) */
static int vp__hv_args_equal(const vp_hv_entry_t *e) {
    if (e->nargs != vp__cur_nargs) return 0;
    uint64_t diff = 0;                         /* one branch on the whole comparison */
    for (int i = 0; i < vp__cur_nargs; i++) {
        const vp_hv_arg_t *x = &e->args[i], *y = &vp__cur_args[i];
        if (x->kind == 3 || y->kind == 3 || x->kind != y->kind) return 0;
        if (x->kind == 1) diff |= x->val ^ y->val;
        if (x->kind == 2) {
            if (x->n != y->n) return 0;
            for (uint64_t j = 0; j < x->n; j++)
                if (!vp__hv_in_word(y, j)) diff |= (uint64_t)(x->b[j] ^ y->b[j]);
            for (int i = 0; i < y->nw; i++) {
                uint64_t o = y->w[i], wx = 0, wy = 0;
                if (o + 8 > x->n) continue;
                for (int k = 0; k < 8; k++) { wx |= (uint64_t)x->b[o + k] << (8 * k); wy |= (uint64_t)y->b[o + k] << (8 * k); }
                diff |= (uint64_t)((wx == 0) != (wy == 0));
            }
        }
    }
    return diff == 0;
}

/* which objects this call reads: the shared ones, its own, or none (the path ended) */
static vp_hv_entry_t *vp__hv_decide(void) {
    if (vp__cur) return vp__cur;
    vp_hv_entry_t *first = 0;
    for (int i = 0; i < vp__nhv; i++)
        if (!vp__hv[i].own && vp__hv[i].key == vp__cur_key && vp__hv[i].h == vp__cur_h) { first = &vp__hv[i]; break; }
    if (!first || first->variant == vp__cur_v) {
        vp__cur = first ? first : vp__hv_new(0);
    } else if (first->site != vp__cur_site) {
        /* the versions reach (key, h) at other sites: the pairing is not by site and number */
        vp__hv_mark(vp__cur_v, vp__cur_key, VP_HV_F_MISALIGNED);
        vp__hv_fall(1);
        return 0;
    } else if (vp__hv_args_equal(first)) {
        vp__cur = first;
    } else {
        vp__hv_mark(vp__cur_v, vp__cur_key, VP_HV_F_ARGS);
        vp__cur = vp__hv_new(1);
    }
    if (!vp__cur) vp__hv_fall(3);              /* the table is full */
    return vp__cur;
}

static unsigned char *vp__hv_slot(int slot, uint64_t n) {
    vp_hv_entry_t *e = vp__hv_decide();
    if (!e || slot < 0 || slot >= VP_HV_SLOTS) { vp__hv_fall(3); return 0; }
    vp_hv_slot_t *s = &e->slots[slot];
    if (s->b) {
        if (s->n >= n) return s->b;
        vp__hv_fall(3);                        /* the other version asks more bytes of it */
        return 0;
    }
    s->n = n ? n : 1;
    s->b = (unsigned char *)malloc(s->n);
    char name[64], *q = name;
    memcpy(q, "vp_hv_", 6); q += 6;
    q = vp__hv_utoa(q, (unsigned long)e->key); *q++ = '_';
    q = vp__hv_utoa(q, (unsigned long)e->h); *q++ = '_';
    q = vp__hv_utoa(q, (unsigned long)slot);
    if (e->own) { *q++ = '_'; *q++ = 'v'; q = vp__hv_utoa(q, (unsigned long)(e->variant + 1)); }
    *q = 0;
    klee_make_symbolic(s->b, s->n, name);
    return s->b;
}

uint64_t vp_hv_word(int slot) {
    unsigned char *b = vp__hv_slot(slot, 8);
    uint64_t w = 0;
    if (b) memcpy(&w, b, 8);
    return w;
}

static uint64_t vp__hv_cut_addr(int key, uint64_t off) {
    uint64_t a = VP_HV_CUT_LO + ((uint64_t)(key & 0xfef) << 8) + (off & 0xf8);
    vp__hv_publish(a, a + 8);
    return a;
}

static void vp__hv_cut_words(unsigned char *p, const uint64_t *ptrs, int nptrs, uint64_t size, int log) {
    for (int i = 0; i < nptrs; i++) {
        if (ptrs[i] + 8 > size) continue;
        uint64_t a = vp__hv_cut_addr(vp__cur_key, ptrs[i]);
        if (log) vp_memcpy(p + ptrs[i], &a, 8);
        else memcpy(p + ptrs[i], &a, 8);
    }
}

/* a pointer result: NULL, or a fresh block with symbolic bytes and its pointer words cut */
void *vp_hv_ptr(int slot, uint64_t size, const uint64_t *ptrs, int nptrs) {
    unsigned char *sel = vp__hv_slot(16 + (slot & 15), 1);
    if (!sel) return 0;
    if (!(*sel & 1)) return 0;
    unsigned char *b = vp__hv_slot(slot, size);
    if (!b) return 0;
    unsigned char *p = (unsigned char *)vp_malloc(size);
    if (!p) return 0;
    memcpy(p, b, size);
    vp__hv_cut_words(p, ptrs, nptrs, size, 0);
    return p;
}

/* a pointer argument's pointee: `size` symbolic bytes written through the undo log */
void vp_hv_out(int slot, void *p, uint64_t size, const uint64_t *ptrs, int nptrs) {
    if (!p || !size) return;
    unsigned char *b = vp__hv_slot(slot, size);
    if (!b) return;
    if (vp_write_check) vp_write_check(p, p, size);    /* the stub's write is an access M checks */
    vp_memcpy(p, b, size);
    vp__hv_cut_words((unsigned char *)p, ptrs, nptrs, size, 1);
}

/* The harness's own symbolic values made while a version runs (klee_make_symbolic in an agent's stub of a callee,
 * filling a result at call time; vp_probes.c's vp_make_symbolic routes them here). They are paired
 * between the two versions by this unit's rule for the havoc stubs above, through its own table and code
 * (vp_hv_begin, vp__hv_decide, vp__hv_slot): key = the object's name, hashed into keys VP_HV_HKEY_LO.., apart from
 * the build's callee keys; h = this version's call number for that key; site = the ordinal of F's direct call
 * into the harness-defined function it runs under (vp_hv_hsite, marked like vp_hv_site by havoc.mark_sites;
 * 0 below F's direct calls, or before any in this version); no arguments are compared. The second version reads
 * the first version's object at the same (key, h) where the sites agree; where they differ the pairing is not by
 * site and number and the path ends (VP_HV_F_MISALIGNED, kind "unrecorded"); a (key, h) only one version reaches
 * gets its own object. The bytes are written through the undo log (vp_memcpy), so the restore rewinds them. */
#define VP_HV_HKEY_LO 3840
static int vp__hs_site, vp__hs_variant = -2;
void vp_hv_hsite(int key, int site) { vp__hs_site = (key << 17) ^ site; vp__hs_variant = vp__variant_running(); }
void vp_hv_harness_symbolic(void *p, size_t n, const char *name) {
    uint32_t h = 2166136261u;
    for (const char *c = name ? name : ""; *c; c++) h = (h ^ (unsigned char)*c) * 16777619u;
    int key = VP_HV_HKEY_LO + (int)(h % (uint32_t)(VP_HV_KEYS - VP_HV_HKEY_LO));
    vp__hv_pend_key = key;
    vp__hv_pend_site = vp__hs_variant == vp__variant_running() ? vp__hs_site : 0;
    vp_hv_begin(key);
    unsigned char *b = vp__hv_slot(0, n);
    if (b && p && n) vp_memcpy(p, b, n);
}
extern void (*vp__hs_hook)(void *p, size_t n, const char *name);
__attribute__((constructor)) static void vp__hs_init(void) { vp__hs_hook = vp_hv_harness_symbolic; }

/* a pointer argument whose pointee is a pointer word: a havoc pointer stored there */
void vp_hv_outp(int slot, void *p, uint64_t size, const uint64_t *ptrs, int nptrs) {
    if (!p) return;
    void *q = vp_hv_ptr(slot, size, ptrs, nptrs);
    if (vp_write_check) vp_write_check(p, p, sizeof q);
    vp_memcpy(p, &q, sizeof q);
}
