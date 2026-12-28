/* vp_undolog.c -- engine runtime for checkpoint and restore around one call.
 * Compile WITHOUT -fsanitize-coverage. See vp_undolog.h. */
#include "vp_undolog.h"
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#ifndef VP_UNDER_KLEE
#include <malloc.h>
#endif

/* ---- configuration ---- */
#ifndef VP_LOG_CAP
#define VP_LOG_CAP (1u << 20)   /* default */
#endif
#define VP_EPH_CAP   4096
#define VP_DEFER_CAP 4096

typedef struct { uintptr_t base, end; } vp_range_t;

#ifdef VP_UNDER_KLEE
unsigned klee_is_symbolic(uintptr_t n);
#define VP_SYM(a) klee_is_symbolic(a)
#else
#define VP_SYM(a) 0
#endif

/* ---- undo log: one entry per concrete address, the first store's, which holds the pre-state (a later
 * store there of no greater width adds nothing); one per store through a symbolic address ---- */
typedef struct { void *addr; uint8_t size; uint8_t old[8]; } vp_entry_t;
static vp_entry_t vp__log[VP_LOG_CAP];
static uint32_t   vp__nlog = 0;
/* The log's index by concrete address, open addressing; a slot belongs to the current log while its
 * generation matches, so clearing it is one increment. A symbolic address is never hashed (as vp__obs). */
#define VP_LOG_IDX (2 * VP_LOG_CAP < (1u << 16) ? 2 * VP_LOG_CAP : (1u << 16))
#define VP_LOG_PROBES 32
typedef struct { uint32_t gen, ix; } vp_log_slot_t;
static vp_log_slot_t vp__log_idx[VP_LOG_IDX];
static uint32_t      vp__log_gen = 1;
static void vp__log_clear(void) {
    vp__nlog = 0;
    if (++vp__log_gen == 0) { memset(vp__log_idx, 0, sizeof vp__log_idx); vp__log_gen = 1; }
}
uint32_t vp_log_size(void) { return vp__nlog; }

/* ---- ephemeral heap blocks (allocated inside the window) ---- */
static vp_range_t vp__eph[VP_EPH_CAP];
static uint32_t   vp__eph_ord[VP_EPH_CAP];   /* allocation order within the window */
static uint32_t   vp__eph_seq = 0;
static int        vp__neph = 0;

/* The whitelist: once a pre-state is registered, only its bytes are logged, since
 * the stack watermark does not hold under KLEE, whose stack grows upward. */
#define VP_TRACK_CAP 256
static vp_range_t vp__track[VP_TRACK_CAP];
static int        vp__ntrack = 0;
static int        vp__whitelist = 0;

/* Allocas made inside the window, registered as made, so a callback's store into one
 * is skipped. Overflow marks the run unsound. */
#ifndef VP_FRAME_CAP
#define VP_FRAME_CAP 16384             /* distinct ranges; the engine passes its own (engine.FRAME_CAP) */
#endif
static vp_range_t vp__frame[VP_FRAME_CAP];
static int        vp__nframe = 0;

/* ---- deferred frees of pre-existing blocks ---- */
static void      *vp__defer[VP_DEFER_CAP];
static int        vp__ndefer = 0;

/* ---- window state ---- */
static int        vp__armed = 0;
static uintptr_t  vp__arm_sp = 0;       /* stack watermark captured at vp_arm */
static int        vp__reentry = 0;      /* guard against callback recursion */
static int        vp__unsound = 0;
static const char *vp__reason = 0;

#ifdef VP_UNDER_KLEE
void klee_warning(const char *message);
void klee_make_symbolic(void *addr, size_t nbytes, const char *name);
void klee_assume(uintptr_t condition);
#endif

/* Where the first escaping store of this state was: the reason says the class, this the address that left
 * the registered pre-state. Emitted as named ktest objects, this runtime's own way of handing a fact to the
 * engine (vp_probes.c's vp_reached, vp_havoc.c's vp_hvr, vp_probes.c's vp_mismatch), because vp_undolog.c
 * includes no stdio and must not format strings on the path of every store. */
static uintptr_t vp__unsound_at = 0;
static unsigned  vp__unsound_w  = 0;

static void vp__mark_unsound_at(const char *why, uintptr_t a, size_t n) {
    if (!vp__unsound) {
        /* set first: the make_symbolic writes below are stores, and this blocks re-entry */
        vp__unsound = 1; vp__reason = why;
        vp__unsound_at = a; vp__unsound_w = (unsigned)n;
#ifdef VP_UNDER_KLEE
        klee_warning(why);                  /* engine.unsound_reasons reads it back from warnings.txt */
        if (a) {
            uintptr_t va; unsigned vw;
            klee_make_symbolic(&va, sizeof va, "vp_unsound_addr"); klee_assume(va == a);
            klee_make_symbolic(&vw, sizeof vw, "vp_unsound_size"); klee_assume(vw == (unsigned)n);
        }
#endif
    }
}

static void vp__mark_unsound(const char *why) { vp__mark_unsound_at(why, 0, 0); }

int         vp_unsound(void)        { return vp__unsound; }
const char *vp_unsound_reason(void) { return vp__unsound ? vp__reason : 0; }
/* the first escaping store of this run, for the native replay, which has no ktest to read  */
void vp_unsound_where(uintptr_t *addr, unsigned *width) {
    if (addr)  *addr  = vp__unsound_at;
    if (width) *width = vp__unsound_w;
}

/* Is [a, a+size) inside any ephemeral block? */
static int vp__is_ephemeral(uintptr_t a, size_t size) {
    for (int i = 0; i < vp__neph; i++)
        if (a >= vp__eph[i].base && a + size <= vp__eph[i].end) return 1;
    return 0;
}

/* Is [a, a+size) inside memory a frame inside the window owns? */
static int vp__is_frame_local(uintptr_t a, size_t size) {
    for (int i = 0; i < vp__nframe; i++)
        if (a >= vp__frame[i].base && a + size <= vp__frame[i].end) return 1;
    return 0;
}

void vp_frame_local(const void *p, size_t n) {
    if (!vp__armed || !p) return;
    /* A callee called again in a loop reuses its frame, so the same range is registered on every call. A range the
       table holds is not added twice, however far back it sits. */
    for (int i = vp__nframe - 1; i >= 0; i--)
        if (vp__frame[i].base == (uintptr_t)p && vp__frame[i].end == (uintptr_t)p + n) return;
    if (vp__nframe >= VP_FRAME_CAP) { vp__mark_unsound("frame-local table full"); return; }
    vp__frame[vp__nframe].base = (uintptr_t)p;
    vp__frame[vp__nframe].end  = (uintptr_t)p + n;
    vp__nframe++;
}

/* Is [a, a+size) inside a registered pre-existing object? */
static int vp__is_tracked(uintptr_t a, size_t size) {
    for (int i = 0; i < vp__ntrack; i++)
        if (a >= vp__track[i].base && a + size <= vp__track[i].end) return 1;
    return 0;
}
int vp_tracked(const void *p) { return !p || vp__is_tracked((uintptr_t)p, 1); }
/* The end of the registered pre-state object p lies in (one past its last byte), or 0. */
unsigned long vp_tracked_end(const void *p) {
    uintptr_t a = (uintptr_t)p;
    for (int i = 0; i < vp__ntrack; i++)
        if (a >= vp__track[i].base && a <= vp__track[i].end) return (unsigned long)vp__track[i].end;
    return 0;
}
/* The end of the block the armed window allocated that p lies in (a replayed result's copy), or 0. */
unsigned long vp_eph_end(const void *p) {
    uintptr_t a = (uintptr_t)p;
    for (int i = 0; i < vp__neph; i++)
        if (a >= vp__eph[i].base && a <= vp__eph[i].end) return (unsigned long)vp__eph[i].end;
    return 0;
}

/* ---- the native twin's object snapshot (enumerate_native.py, whose shim vp_native_klee.c sets the flag): a window whose
 * stores into the tracked objects outgrow the log keeps each tracked object whole instead, its bytes before the window (pre) and, for the window the next is
 * compared against, after it (post). Its stores into them are then not logged; the restore copies pre back and the
 * comparison reads the objects against post. Under KLEE the flag stays 0 and the log overflows. ---- */
int vp__twin_snapshot = 0;                 /* set by the native twin's shim before main */
static int        vp__snap_on = 0, vp__snap_post = 0, vp__nsnap = 0, vp__captured = 0;
static vp_range_t vp__snap_r[VP_TRACK_CAP];
static uint8_t   *vp__snap_pre[VP_TRACK_CAP], *vp__snap_after[VP_TRACK_CAP];
static int vp__in_snap(uintptr_t a, size_t size) {
    for (int i = 0; i < vp__nsnap; i++)
        if (a >= vp__snap_r[i].base && a + size <= vp__snap_r[i].end) return i;
    return -1;
}
static void vp__snap_free(void) {
    for (int i = 0; i < vp__nsnap; i++) {
        free(vp__snap_pre[i]); free(vp__snap_after[i]);
        vp__snap_pre[i] = vp__snap_after[i] = 0;
    }
    vp__nsnap = 0; vp__snap_on = 0; vp__snap_post = 0;
}

void vp_track(const void *p, size_t n) {
    vp__whitelist = 1;
    if (!p) return;
    /* Memory the armed window made is its own, not pre-state, though a stub registers it: the window's stores into it
       are skipped and it compares through the pointers that reach it (an nl_langinfo stub, for example). */
    if (vp__armed && (vp__is_ephemeral((uintptr_t)p, n) || vp__is_frame_local((uintptr_t)p, n))) return;
    if (vp__ntrack >= VP_TRACK_CAP) { vp__mark_unsound("tracked-object table full"); return; }
    vp__track[vp__ntrack].base = (uintptr_t)p;
    vp__track[vp__ntrack].end  = (uintptr_t)p + n;
    vp__ntrack++;
}

#ifdef VP_SINK_OBJECT
/* The engine's pinned range, the sink object with its redzones. Kept apart from the
 * harness's table so vp_untrack_all cannot drop it. */
static vp_range_t vp__pinned;
static int        vp__has_pin = 0;

/* every block the engine pinned (the object, the input): the engine's, never freed by F */
#define VP_ENGINE_CAP 4
static vp_range_t vp__engine[VP_ENGINE_CAP];
static unsigned   vp__nengine = 0;               /* the latest VP_ENGINE_CAP pins */
static int vp__engine_block(const void *p) {
    for (unsigned i = 0; i < vp__nengine && i < VP_ENGINE_CAP; i++)
        if ((uintptr_t)p >= vp__engine[i].base && (uintptr_t)p < vp__engine[i].end) return 1;
    return 0;
}

void vp__pin(const void *p, size_t n) {
    if (p && !vp__engine_block(p)) {
        vp__engine[vp__nengine % VP_ENGINE_CAP].base = (uintptr_t)p;
        vp__engine[vp__nengine % VP_ENGINE_CAP].end = (uintptr_t)p + n;
        vp__nengine++;
    }
    vp__pinned.base = (uintptr_t)p;
    vp__pinned.end  = (uintptr_t)p + n;
    vp__has_pin = (p != 0);
    if (vp__has_pin) {
        vp__whitelist = 1;
        if (vp__ntrack < VP_TRACK_CAP) vp__track[vp__ntrack++] = vp__pinned;
    }
}
void vp__pin_clear(void) { vp__has_pin = 0; }

void vp_untrack_all(void) {
    vp__ntrack = 0;
    vp__whitelist = 0;
    if (vp__has_pin) {               /* the engine's object survives, and so does the mode */
        vp__track[vp__ntrack++] = vp__pinned;
        vp__whitelist = 1;
    }
}
#else
void vp_untrack_all(void) { vp__ntrack = 0; vp__whitelist = 0; }
#endif /* VP_SINK_OBJECT */

/* Is `a` a stack slot belonging to a frame created inside the window?
 * Window-local stack lies between the current SP and the SP captured at vp_arm.
 * Skipping it both avoids logging transient locals and, crucially, prevents
 * restore() from writing old values onto reclaimed stack it is itself using. */
static int vp__is_window_stack(uintptr_t a) {
    char probe;
    uintptr_t sp = (uintptr_t)&probe;
    return a >= sp && a < vp__arm_sp;
}

/* ---- the module's own globals, registered per variant by probes.register_module_globals.
 * A later registration restores the first one's bytes; `key` pairs a global across
 * variants. Kept sorted by address. ---- */
typedef struct { uintptr_t base, end; uint32_t key; int variant; unsigned char *snap; int ro; } vp_mg_t;
static vp_mg_t *vp__mg = 0;
static int vp__nmg = 0, vp__capmg = 0;

static int vp__mg_at(uintptr_t a) {
    int lo = 0, hi = vp__nmg - 1, at = -1;
    while (lo <= hi) {
        int mid = (lo + hi) / 2;
        if (vp__mg[mid].base <= a) { at = mid; lo = mid + 1; } else hi = mid - 1;
    }
    return (at >= 0 && a < vp__mg[at].end) ? at : -1;
}
static int vp__is_module_global(uintptr_t a, size_t size) {
    int i = vp__mg_at(a);
    return i >= 0 && !vp__mg[i].ro && a + size <= vp__mg[i].end;
}
/* The same byte of the same global in the other variant, or 0 where it has none. */
static uintptr_t vp__mg_counterpart(uintptr_t a) {
    int i = vp__mg_at(a);
    if (i < 0) return 0;
    for (int k = 0; k < vp__nmg; k++)
        if (vp__mg[k].key == vp__mg[i].key && vp__mg[k].variant != vp__mg[i].variant &&
            vp__mg[k].end - vp__mg[k].base == vp__mg[i].end - vp__mg[i].base)
            return vp__mg[k].base + (a - vp__mg[i].base);
    return 0;
}

static void vp__mg_add(uintptr_t b, size_t n, uint32_t key, int variant, unsigned char *snap, int ro) {
    if (vp__nmg >= vp__capmg) {
        int cap = vp__capmg ? 2 * vp__capmg : 256;
        vp_mg_t *t = (vp_mg_t *)realloc(vp__mg, (size_t)cap * sizeof *t);
        if (!t) { vp__mark_unsound("module global table allocation"); return; }
        vp__mg = t; vp__capmg = cap;
    }
    int at = vp__nmg;
    while (at > 0 && vp__mg[at - 1].base > b) { vp__mg[at] = vp__mg[at - 1]; at--; }
    vp__mg[at].base = b; vp__mg[at].end = b + n;
    vp__mg[at].key = key; vp__mg[at].variant = variant; vp__mg[at].snap = snap; vp__mg[at].ro = ro;
    vp__nmg++;
}
void vp_module_global(const void *p, size_t n, uint32_t key, int variant) {
    if (!p || !n) return;
    uintptr_t b = (uintptr_t)p;
    int i = vp__mg_at(b);
    if (i >= 0 && vp__mg[i].base == b) {                 /* a later run: its initial bytes */
        if (vp__mg[i].snap) memcpy((void *)p, vp__mg[i].snap, n);
        return;
    }
    unsigned char *snap = (unsigned char *)malloc(n);
    if (!snap) { vp__mark_unsound("module global snapshot allocation"); return; }
    memcpy(snap, p, n);
    vp__mg_add(b, n, key, variant, snap, 0);
}
/* A module constant, registered only so a pointer to one variant's copy pairs with the
 * other's. Never restored; a store to it is outside the pre-state. */
void vp_module_symbol(const void *p, size_t n, uint32_t key, int variant) {
    if (!p || !n || vp__mg_at((uintptr_t)p) >= 0) return;
    vp__mg_add((uintptr_t)p, n, key, variant, 0, 1);
}
/* What a build without that variant's module links against: nothing to register. */
__attribute__((weak)) void vp_module_globals_vul(void) {}
__attribute__((weak)) void vp_module_globals_patched(void) {}

enum { VP__RECORD, VP__SKIP, VP__OUTSIDE };
/* The C library's errno, which F may set (errno = 0 before strtol): pre-state, logged. */
static int vp__is_errno(uintptr_t a, size_t size) {
    uintptr_t e = (uintptr_t)&errno;
    return a >= e && a + size <= e + sizeof(int);
}
/* What a store to [a, a+size) means to the log: recorded, skipped as memory born
 * in the window, or outside the pre-state, which the log cannot undo. */
static int vp__store_kind(uintptr_t a, size_t size) {
    if (vp__whitelist) {
        /* Log the registered pre-state and nothing else. A store that is neither
         * tracked nor born in the window is pre-existing memory the driver never
         * registered. */
        if (vp__is_tracked(a, size) || vp__is_module_global(a, size) || vp__is_errno(a, size))
            return VP__RECORD;
        return (vp__is_ephemeral(a, size) || vp__is_frame_local(a, size)) ? VP__SKIP : VP__OUTSIDE;
    }
    if (vp__is_window_stack(a) || vp__is_ephemeral(a, size) || vp__is_frame_local(a, size))
        return VP__SKIP;
    return VP__RECORD;
}

static void vp__obs_post(void);
/* Take the tracked objects whole: pre is each object's bytes before the window, the log's entries in them
 * unwound into it and dropped from the log. 0 where it cannot (an allocation fails). */
static int vp__snap_begin(void) {
    vp__reentry = 1;
    if (!vp__nsnap) {
        for (int i = 0; i < vp__ntrack && i < VP_TRACK_CAP; i++) {
            vp__snap_r[i] = vp__track[i];
            vp__snap_pre[i] = (uint8_t *)malloc(vp__track[i].end - vp__track[i].base + 1);
            if (!vp__snap_pre[i]) { vp__nsnap = i; vp__reentry = 0; return 0; }
        }
        vp__nsnap = vp__ntrack;
    }
    for (int i = 0; i < vp__nsnap; i++)
        memcpy(vp__snap_pre[i], (const void *)vp__snap_r[i].base, vp__snap_r[i].end - vp__snap_r[i].base);
    uint32_t n = 0;
    for (int32_t i = (int32_t)vp__nlog - 1; i >= 0; i--) {         /* backwards: the earliest entry wins */
        int s = vp__in_snap((uintptr_t)vp__log[i].addr, vp__log[i].size);
        if (s >= 0) memcpy(vp__snap_pre[s] + ((uintptr_t)vp__log[i].addr - vp__snap_r[s].base),
                           vp__log[i].old, vp__log[i].size);
    }
    for (uint32_t i = 0; i < vp__nlog; i++)                         /* the rest of the log stays, in order */
        if (vp__in_snap((uintptr_t)vp__log[i].addr, vp__log[i].size) < 0) vp__log[n++] = vp__log[i];
    vp__nlog = n;
    if (++vp__log_gen == 0) { memset(vp__log_idx, 0, sizeof vp__log_idx); vp__log_gen = 1; }
    for (uint32_t i = 0; i < vp__nlog; i++) {                       /* the index again, over what is left */
        uintptr_t a = (uintptr_t)vp__log[i].addr;
        uint32_t h = (uint32_t)(((uint64_t)a * 0x9E3779B97F4A7C15ULL) >> 40) % VP_LOG_IDX;
        for (int q = 0; q < VP_LOG_PROBES; q++, h = (h + 1) % VP_LOG_IDX)
            if (vp__log_idx[h].gen != vp__log_gen) { vp__log_idx[h].gen = vp__log_gen; vp__log_idx[h].ix = i; break; }
    }
    vp__snap_on = 1;
    if (vp__captured && !vp__snap_post) vp__obs_post();   /* the window compared against kept its writes in the log */
    vp__reentry = 0;
    return 1;
}

/* Append one store to the log (called before the store executes), unless an entry at this concrete
 * address already covers its width: the restore and the comparisons read a byte's earliest entry only. */
static void vp__record(void *addr, size_t size) {
    uintptr_t a = (uintptr_t)addr;
    uint32_t slot = VP_LOG_IDX;
    if (vp__snap_on && vp__in_snap(a, size) >= 0) return;          /* the object is kept whole */
    if (!VP_SYM(a)) {
        uint32_t h = (uint32_t)(((uint64_t)a * 0x9E3779B97F4A7C15ULL) >> 40) % VP_LOG_IDX;
        for (int p = 0; p < VP_LOG_PROBES; p++, h = (h + 1) % VP_LOG_IDX) {
            if (vp__log_idx[h].gen != vp__log_gen) { slot = h; break; }
            const vp_entry_t *e = &vp__log[vp__log_idx[h].ix];
            if ((uintptr_t)e->addr != a) continue;
            if (e->size >= size) return;
            slot = h;                        /* wider than before: its own entry, which the slot now names */
            break;
        }
    }
    if (vp__nlog >= VP_LOG_CAP && !vp__snap_on && vp__twin_snapshot && vp__snap_begin()) {
        if (vp__in_snap(a, size) >= 0) return;
        slot = VP_LOG_IDX;                   /* the index was rebuilt */
    }
    if (vp__nlog >= VP_LOG_CAP) { vp__mark_unsound("undo log overflow"); return; }
    vp__reentry = 1;
    if (slot < VP_LOG_IDX) { vp__log_idx[slot].gen = vp__log_gen; vp__log_idx[slot].ix = vp__nlog; }
    vp_entry_t *e = &vp__log[vp__nlog++];
    e->addr = addr; e->size = (uint8_t)size;
    memcpy(e->old, addr, size);          /* old value, read BEFORE the store overwrites it */
    vp__reentry = 0;
}

/* The vulnerable version runs last in every composed callee, and the native enumerator gives each input a process of
 * its own: once M has failed in it, nothing reads the state it leaves, so a store it makes past the registered
 * pre-state (the overflow itself running on) makes nothing unsound. vp_probes.c's, weak where it is not linked. */
__attribute__((weak)) int vp__variant_running(void);
__attribute__((weak)) int vp_probe_viol(int variant);
static int vp__after_m_last(void) {
    return vp__variant_running && vp_probe_viol && vp__variant_running() == 0 && vp_probe_viol(0);
}

/* ---- a carved region that is one of the module's own file-scope objects is bound to the module's storage.
 * vp_module_storage: the registered global with that pairing key (probes.global_key) in `variant`, holding n bytes;
 * a constant too where ro_ok. vp_module_storage_cur: the same in the running variant (the vulnerable one where no
 * variant runs). vp_bind_global: the carved pre-state written into each variant's storage, by the harness after the
 * per-run restore (vp_module_globals_*); how many variants hold the global. ---- */
void *vp_module_storage(uint32_t key, int variant, size_t n, int ro_ok) {
    for (int k = 0; k < vp__nmg; k++)
        if (vp__mg[k].key == key && vp__mg[k].variant == variant && (ro_ok || !vp__mg[k].ro)
            && vp__mg[k].end - vp__mg[k].base >= n)
            return (void *)vp__mg[k].base;
    return 0;
}
void *vp_module_storage_cur(uint32_t key, size_t n, int ro_ok) {
    int v = vp__variant_running ? vp__variant_running() : 0;
    return vp_module_storage(key, v, n, ro_ok);
}
int vp_bind_global(uint32_t key, const void *bytes, size_t n) {
    int done = 0;
    for (int v = 0; v < 2; v++) {
        void *q = vp_module_storage(key, v, n, 0);
        if (q) { memcpy(q, bytes, n); done++; }
    }
    return done;
}

static void vp__log_store(void *addr, size_t size) {
    if (!vp__armed || vp__reentry) return;
    switch (vp__store_kind((uintptr_t)addr, size)) {
    case VP__RECORD:  vp__record(addr, size); break;
    case VP__OUTSIDE: if (!vp__after_m_last())
        vp__mark_unsound_at("store outside the registered pre-state", (uintptr_t)addr, size);
        break;
    default: break;
    }
}

/* Log [d, d+n) before a bulk write. Each byte is judged as vp__log_store would
 * judge it, and a run of recorded bytes is one entry of up to eight, so a copy
 * costs an eighth of the log it would byte by byte. */
static void vp__log_range(uint8_t *d, size_t n) {
    if (!vp__armed || vp__reentry) return;
    size_t run = 0;
    for (size_t i = 0; i <= n; i++) {
        int k = i < n ? vp__store_kind((uintptr_t)(d + i), 1) : VP__SKIP;
        if (k == VP__RECORD && run < 8) { run++; continue; }
        if (run) { vp__record(d + i - run, run); run = 0; }
        if (k == VP__RECORD) run = 1;
        else if (k == VP__OUTSIDE && !vp__after_m_last())
            vp__mark_unsound_at("store outside the registered pre-state", (uintptr_t)(d + i), 1);
    }
}

/* ---- sanitizer-coverage callbacks ---- */
void __sanitizer_cov_trace_pc(void) { /* required base, no-op */ }
void __sanitizer_cov_store1(uint8_t  *a) { vp__log_store(a, 1); }
void __sanitizer_cov_store2(uint16_t *a) { vp__log_store(a, 2); }
void __sanitizer_cov_store4(uint32_t *a) { vp__log_store(a, 4); }
void __sanitizer_cov_store8(uint64_t *a) { vp__log_store(a, 8); }
void __sanitizer_cov_store16(void *a) {                 /* 16 bytes -> two 8-byte entries */
    vp__log_store(a, 8);
    vp__log_store((void *)((uintptr_t)a + 8), 8);
}

/* The window's whole write set, read off the log. A location only one window wrote is
 * compared against its logged pre-value, which is what the other window left there. */
#define VP_OBS_CAP 65536               /* bytes, at most */
#define VP_OBS_INIT 4096               /* grown on demand: KLEE copies it per state */
typedef struct { uintptr_t a; uint8_t v; } vp_byte_t;
static vp_byte_t *vp__obs = 0;
static uint32_t   vp__nobs = 0, vp__obs_cap = 0;
/* An index over vp__obs by address, open addressing, twice the table's size. A slot
 * belongs to the current table only while its generation matches, so clearing it is
 * one increment. */
typedef struct { uint32_t gen, ix; } vp_obs_slot_t;
static vp_obs_slot_t *vp__obs_slot = 0;
static uint32_t       vp__obs_gen = 1;
/* Bytes at a symbolic address stay out of the index: hashing one would index the slots
 * symbolically, and KLEE would hand the whole slot array to the solver on every query. */
static uint32_t       vp__obs_nsym = 0;
static void vp__obs_clear(void) { vp__nobs = 0; vp__obs_nsym = 0; vp__obs_gen++; }
static uint32_t vp__obs_hash(uintptr_t a) {
    return (uint32_t)(((uint64_t)a * 0x9E3779B97F4A7C15ULL) >> 32) & (2 * vp__obs_cap - 1);
}

/* The observation is kept per byte, not per store, so store width does not affect the
 * comparison. */
static int vp__obs_find(uintptr_t a) {
    if (!vp__obs_cap) return -1;
    if (vp__obs_nsym || VP_SYM(a)) {
        for (uint32_t i = 0; i < vp__nobs; i++)
            if (vp__obs[i].a == a) return (int)i;
        return -1;
    }
    for (uint32_t h = vp__obs_hash(a); vp__obs_slot[h].gen == vp__obs_gen; h = (h + 1) & (2 * vp__obs_cap - 1))
        if (vp__obs[vp__obs_slot[h].ix].a == a) return (int)vp__obs_slot[h].ix;
    return -1;
}
/* Double the table, rebuilding its index. 0 when it cannot grow. */
static int vp__obs_grow(void) {
    uint32_t cap = vp__obs_cap ? 2 * vp__obs_cap : VP_OBS_INIT;
    if (cap > VP_OBS_CAP) return 0;
    vp_byte_t *t = (vp_byte_t *)realloc(vp__obs, (size_t)cap * sizeof *t);
    vp_obs_slot_t *sl = (vp_obs_slot_t *)calloc((size_t)2 * cap, sizeof *sl);
    if (!t || !sl) { free(sl); if (t) vp__obs = t; return 0; }
    free(vp__obs_slot);
    vp__obs = t; vp__obs_slot = sl; vp__obs_cap = cap; vp__obs_gen = 1;
    for (uint32_t i = 0; i < vp__nobs; i++) {
        if (VP_SYM(vp__obs[i].a)) continue;
        uint32_t h = vp__obs_hash(vp__obs[i].a);
        while (vp__obs_slot[h].gen == vp__obs_gen) h = (h + 1) & (2 * cap - 1);
        vp__obs_slot[h].gen = vp__obs_gen; vp__obs_slot[h].ix = i;
    }
    return 1;
}
/* Append a byte not yet in the table; 0 when it is full. */
static int vp__obs_add(uintptr_t a, uint8_t v) {
    if (vp__nobs >= vp__obs_cap && !vp__obs_grow()) return 0;
    if (VP_SYM(a)) {
        vp__obs_nsym++;
        vp__obs[vp__nobs].a = a;
        vp__obs[vp__nobs].v = v;
        vp__nobs++;
        return 1;
    }
    uint32_t h = vp__obs_hash(a);
    while (vp__obs_slot[h].gen == vp__obs_gen) h = (h + 1) & (2 * vp__obs_cap - 1);
    vp__obs_slot[h].gen = vp__obs_gen;
    vp__obs_slot[h].ix = vp__nobs;
    vp__obs[vp__nobs].a = a;
    vp__obs[vp__nobs].v = v;
    vp__nobs++;
    return 1;
}

/* The calls a window makes that leave the module, in order, by callee id (the IR
 * rewrite places vp_call_event before each; -1 is an indirect call). Their effects
 * are outside the write set, so the sequence itself is compared: a call moved,
 * dropped or added by a candidate is a change in observable behaviour. */
#ifndef VP_CALL_CAP
#define VP_CALL_CAP (1u << 20)        /* calls, at most */
#endif
#ifndef VP_CALL_INIT
#define VP_CALL_INIT 4096             /* grown on demand: KLEE copies it per state */
#endif
static int32_t  *vp__calls = 0, *vp__calls_cap = 0;   /* the running window's, the captured one's */
static uint32_t vp__ncalls = 0, vp__ncalls_cap = 0, vp__calls_len = 0;

/* Double both logs. 0 when they cannot grow. */
static int vp__calls_grow(void) {
    uint32_t len = vp__calls_len ? 2 * vp__calls_len : VP_CALL_INIT;
    if (len > VP_CALL_CAP) return 0;
    int32_t *a = (int32_t *)realloc(vp__calls, (size_t)len * sizeof *a);
    if (a) vp__calls = a;
    int32_t *b = (int32_t *)realloc(vp__calls_cap, (size_t)len * sizeof *b);
    if (b) vp__calls_cap = b;
    if (!a || !b) return 0;
    vp__calls_len = len;
    return 1;
}

void vp_call_event(int id) {
    if (!vp__armed || vp__reentry) return;
    if (vp__ncalls >= vp__calls_len && !vp__calls_grow()) { vp__mark_unsound("call log overflow"); return; }
    vp__calls[vp__ncalls++] = id;
}
uint32_t vp_obs_calls(void) { return vp__ncalls_cap; }

/* The first window's own blocks as they stood when it was captured. They are never
 * freed afterwards (the restore discards the list, not the memory), so what they hold
 * can still be read when the second window is compared against the first. */
static vp_range_t vp__ephc[VP_EPH_CAP];
static uint32_t   vp__ephc_ord[VP_EPH_CAP];
static int        vp__nephc = 0;

void vp_obs_reset(void) { vp__obs_clear(); vp__ncalls = vp__ncalls_cap = 0; vp__nephc = 0; vp__captured = 0; vp__snap_free(); }

/* Record the value the just-finished window left at every byte it wrote.
 * Call after vp_disarm() and before vp_restore(). */
int vp__sink_dead(uintptr_t a) __attribute__((weak));
void vp_obs_capture(void) {
    vp__obs_clear();
    for (int i = 0; i < vp__neph; i++) { vp__ephc[i] = vp__eph[i]; vp__ephc_ord[i] = vp__eph_ord[i]; }
    vp__nephc = vp__neph;
    for (uint32_t i = 0; i < vp__ncalls; i++) vp__calls_cap[i] = vp__calls[i];
    vp__ncalls_cap = vp__ncalls;
    vp__ncalls = 0;
    for (uint32_t i = 0; i < vp__nlog; i++) {
        uintptr_t base = (uintptr_t)vp__log[i].addr;
        for (uint8_t j = 0; j < vp__log[i].size; j++) {
            uintptr_t a = base + j;
            if (vp__sink_dead && vp__sink_dead(a)) continue;
            uint8_t cur = *(const uint8_t *)a;
            int k = vp__obs_find(a);
            if (k >= 0) { vp__obs[k].v = cur; continue; }
            if (!vp__obs_add(a, cur)) { vp__mark_unsound("observation table full"); return; }
        }
    }
    vp__captured = 1;
    if (vp__snap_on) {                     /* the kept objects as this window left them */
        for (int i = 0; i < vp__nsnap; i++) {
            size_t n = vp__snap_r[i].end - vp__snap_r[i].base;
            if (!vp__snap_after[i] && !(vp__snap_after[i] = (uint8_t *)malloc(n + 1))) {
                vp__mark_unsound("object snapshot allocation"); return;
            }
            memcpy(vp__snap_after[i], (const void *)vp__snap_r[i].base, n);
        }
        vp__snap_post = 1;
    }
}

/* The kept objects as the captured window left them, where that window logged its stores: the bytes before it
 * (the next window's pre, which the restore put back) with its writes on top. */
static void vp__obs_post(void) {
    for (int i = 0; i < vp__nsnap; i++) {
        size_t n = vp__snap_r[i].end - vp__snap_r[i].base;
        if (!vp__snap_after[i] && !(vp__snap_after[i] = (uint8_t *)malloc(n + 1))) {
            vp__mark_unsound("object snapshot allocation"); return;
        }
        memcpy(vp__snap_after[i], vp__snap_pre[i], n);
    }
    for (uint32_t k = 0; k < vp__nobs; k++) {
        int s = vp__in_snap(vp__obs[k].a, 1);
        if (s >= 0) vp__snap_after[s][vp__obs[k].a - vp__snap_r[s].base] = vp__obs[k].v;
    }
    vp__snap_post = 1;
}

/* The value this byte held before the current window touched it, which is what
 * the previous window left there: the earliest of the first `upto` log entries
 * covering it holds it, else `dflt`. */
static uint8_t vp__pre_byte(uintptr_t a, uint32_t upto, uint8_t dflt) {
    for (uint32_t k = 0; k < upto; k++) {
        uintptr_t kb = (uintptr_t)vp__log[k].addr;
        if (a >= kb && a < kb + vp__log[k].size)
            return vp__log[k].old[a - kb];
    }
    return dflt;
}

/* Two pointers into window-allocated blocks are equal when the blocks pair by allocation
 * order, size, offset and content, compared recursively. A block already visited counts
 * as equal, which ends a cycle. */
static int vp__eph_at(const vp_range_t *t, int n, uintptr_t v) {
    for (int i = 0; i < n; i++)
        if (v >= t[i].base && (v < t[i].end || (v == t[i].base && t[i].end == t[i].base))) return i;
    return -1;
}
/* Two pointers to the module's own globals or constants are the same value when the
 * second names the first's counterpart in the other variant, at the same offset. */
static int vp__same_sym(uint64_t v1, uint64_t v2) {
    uintptr_t c = vp__mg_counterpart((uintptr_t)v1);
    return c && c == (uintptr_t)v2;
}
static uint8_t vp__iso_seen[VP_EPH_CAP];
static int vp__same_ptr(uint64_t v1, uint64_t v2) {
    int i1 = vp__eph_at(vp__ephc, vp__nephc, (uintptr_t)v1);
    int i2 = vp__eph_at(vp__eph, vp__neph, (uintptr_t)v2);
    if (i1 < 0 || i2 < 0 || vp__ephc_ord[i1] != vp__eph_ord[i2]) return 0;
    uintptr_t n1 = vp__ephc[i1].end - vp__ephc[i1].base, n2 = vp__eph[i2].end - vp__eph[i2].base;
    if (n1 != n2 || v1 - vp__ephc[i1].base != v2 - vp__eph[i2].base) return 0;
    if (vp__iso_seen[i1]) return 1;
    vp__iso_seen[i1] = 1;
    const uint8_t *b1 = (const uint8_t *)vp__ephc[i1].base, *b2 = (const uint8_t *)vp__eph[i2].base;
    for (uintptr_t k = 0; k < n1; k++) {
        if (b1[k] == b2[k]) continue;
        uintptr_t w = k & ~(uintptr_t)7;       /* the word it is in, from the block's start */
        uint64_t x, y;
        if (w + 8 > n1) return 0;
        memcpy(&x, b1 + w, 8); memcpy(&y, b2 + w, 8);
        if (!vp__same_ptr(x, y) && !vp__same_sym(x, y)) return 0;
        k = w + 7;
    }
    return 1;
}
/* The two windows' return values by the same rule: 1 the same value (blocks each window allocated, paired
 * by allocation order, size, offset and content; a module global and its counterpart), 0 window blocks that do not
 * pair, -1 values the rule does not cover. After the second window, before its vp_restore() drops its blocks. */
int vp_ret_pair(const void *rp, const void *rv) {
    uint64_t v1 = (uint64_t)(uintptr_t)rp, v2 = (uint64_t)(uintptr_t)rv;
    if (vp__same_sym(v1, v2)) return 1;
    if (vp__eph_at(vp__ephc, vp__nephc, (uintptr_t)v1) < 0 || vp__eph_at(vp__eph, vp__neph, (uintptr_t)v2) < 0)
        return -1;
    memset(vp__iso_seen, 0, (size_t)vp__nephc);
    return vp__same_ptr(v1, v2);
}

/* A returned pointer the pairing does not cover is compared by what it points to, when both pointers lie in
 * memory the run knows: a block either window allocated, a registered pre-state object (the engine's pinned one
 * among them) or a module global. The comparison runs from each pointer to its block's end, over the shorter of
 * the two, at most VP_RET_PTR_CAP bytes. */
#ifndef VP_RET_PTR_CAP
#define VP_RET_PTR_CAP 4096
#endif
/* [base, end) of the known block a lies in, or 0 */
static int vp__known_block(uintptr_t a, uintptr_t *base, uintptr_t *end) {
    int i;
    if ((i = vp__eph_at(vp__ephc, vp__nephc, a)) >= 0) { *base = vp__ephc[i].base; *end = vp__ephc[i].end; return 1; }
    if ((i = vp__eph_at(vp__eph, vp__neph, a)) >= 0)   { *base = vp__eph[i].base;  *end = vp__eph[i].end;  return 1; }
    for (i = 0; i < vp__ntrack; i++)
        if (a >= vp__track[i].base && a < vp__track[i].end) { *base = vp__track[i].base; *end = vp__track[i].end; return 1; }
    if ((i = vp__mg_at(a)) >= 0) { *base = vp__mg[i].base; *end = vp__mg[i].end; return 1; }
    return 0;
}
/* n bytes at a1 and a2 the same; a differing aligned word is still the same where it holds paired pointers */
static int vp__bytes_pair(uintptr_t a1, uintptr_t a2, uintptr_t n) {
    const uint8_t *b1 = (const uint8_t *)a1, *b2 = (const uint8_t *)a2;
    for (uintptr_t k = 0; k < n; k++) {
        if (b1[k] == b2[k]) continue;
        uintptr_t w1 = (a1 + k) & ~(uintptr_t)7, w2 = (a2 + k) & ~(uintptr_t)7;
        uint64_t x, y;
        if ((a1 + k) - w1 != (a2 + k) - w2 || w1 < a1 || w1 + 8 > a1 + n) return 0;
        memcpy(&x, (const void *)w1, 8); memcpy(&y, (const void *)w2, 8);
        if (!vp__same_ptr(x, y) && !vp__same_sym(x, y)) return 0;
        k = (w1 + 8) - a1 - 1;
    }
    return 1;
}
/* 1 the pointees the same, 0 differing, -1 not comparable. kind: 1 the same, 2 differing, 3 NULL beside a known
 * block (differing), 4 a pointer into memory the run does not know (not comparable). Same window as vp_ret_pair. */
int vp_ret_pointee(const void *rp, const void *rv, int *kind) {
    uintptr_t a1 = (uintptr_t)rp, a2 = (uintptr_t)rv, b1 = 0, e1 = 0, b2 = 0, e2 = 0, n;
    int k1, k2, same;
    if (kind) *kind = 0;
    if (a1 == a2) { if (kind) *kind = 1; return 1; }
    k1 = a1 ? vp__known_block(a1, &b1, &e1) : 0;
    k2 = a2 ? vp__known_block(a2, &b2, &e2) : 0;
    if (!a1 || !a2) {
        if (kind) *kind = (k1 || k2) ? 3 : 4;
        return (k1 || k2) ? 0 : -1;
    }
    if (!k1 || !k2) { if (kind) *kind = 4; return -1; }
    n = e1 - a1 < e2 - a2 ? e1 - a1 : e2 - a2;
    if (n > VP_RET_PTR_CAP) n = VP_RET_PTR_CAP;
    memset(vp__iso_seen, 0, (size_t)vp__nephc);
    same = vp__bytes_pair(a1, a2, n);
    if (kind) *kind = same ? 1 : 2;
    return same;
}
static int vp__same_block_word(uintptr_t w, uintptr_t w2) {
    uint64_t v1 = 0, v2;
    for (int j = 0; j < 8; j++) {
        int k = vp__obs_find(w + j);
        if (k < 0) return 0;                  /* the first window did not write all of it */
        v1 |= (uint64_t)vp__obs[k].v << (8 * j);
    }
    memcpy(&v2, (const void *)w2, 8);
    if (vp__same_sym(v1, v2)) return 1;
    memset(vp__iso_seen, 0, (size_t)vp__nephc);
    return vp__same_ptr(v1, v2);
}

/* Compare the captured window against the one that has just run.
 * Call after the second vp_disarm() and before its vp_restore(). */
int vp_obs_equal(void) {
    /* the same calls left the module, in the same order */
    if (vp__ncalls != vp__ncalls_cap) return 0;
    for (uint32_t i = 0; i < vp__ncalls; i++)
        if (vp__calls[i] != vp__calls_cap[i]) return 0;
    /* every byte the first window wrote must still hold what it left */
    for (uint32_t i = 0; i < vp__nobs; i++) {
        /* a module global is compared with its own copy in the version now running */
        uintptr_t a = vp__obs[i].a, b = a;
        if (vp__snap_post && vp__in_snap(a, 1) >= 0) continue;      /* compared whole below */
        if (vp__is_module_global(a, 1)) {
            b = vp__mg_counterpart(a);
            if (!b) return 0;                  /* a global only one version defines */
        }
        if (*(const uint8_t *)b != vp__obs[i].v &&
            !vp__same_block_word(a & ~(uintptr_t)7, b & ~(uintptr_t)7)) return 0;
    }
    /* every byte only the second window wrote must equal what it found there,
       which is exactly what the first window left, since it did not write it */
    for (uint32_t i = 0; i < vp__nlog; i++) {
        uintptr_t base = (uintptr_t)vp__log[i].addr;
        for (uint8_t j = 0; j < vp__log[i].size; j++) {
            uintptr_t a = base + j;
            if (vp__obs_find(a) >= 0) continue;
            if (vp__snap_post && vp__in_snap(a, 1) >= 0) continue;
            if (vp__sink_dead && vp__sink_dead(a)) continue;
            if (vp__is_module_global(a, 1)) {  /* written by the other version under its own name */
                uintptr_t c = vp__mg_counterpart(a);
                if (c && vp__obs_find(c) >= 0) continue;
            }
            if (*(const uint8_t *)a != vp__pre_byte(a, i, vp__log[i].old[j])) return 0;
        }
    }
    /* the kept objects: each byte as the first window left it, a pointer word paired as above */
    for (int s = 0; vp__snap_post && s < vp__nsnap; s++) {
        const uint8_t *cur = (const uint8_t *)vp__snap_r[s].base, *was = vp__snap_after[s];
        size_t n = vp__snap_r[s].end - vp__snap_r[s].base;
        if (!was) return 0;
        for (size_t k = 0; k < n; k++) {
            if (cur[k] == was[k] || (vp__sink_dead && vp__sink_dead((uintptr_t)(cur + k)))) continue;
            size_t w = k & ~(size_t)7;
            uint64_t v1, v2;
            if (w + 8 > n) return 0;
            memcpy(&v1, was + w, 8); memcpy(&v2, cur + w, 8);
            if (!vp__same_sym(v1, v2)) {
                memset(vp__iso_seen, 0, (size_t)vp__nephc);
                if (!vp__same_ptr(v1, v2)) return 0;
            }
            k = w + 7;
        }
    }
    return 1;
}

/* How many distinct bytes the captured window wrote. */
uint32_t vp_obs_size(void) { return vp__nobs; }

/* ---- window control ---- */
void vp__act_reset(void) __attribute__((weak));     /* vp_probes.c: the activations' objects  */
void vp_reset(void) {
    if (vp__act_reset) vp__act_reset();
    /* clear everything; a pre-existing block F freed stays allocated, as vp_restore leaves it  */
    vp__log_clear();
    vp__neph = vp__ndefer = vp__nframe = vp__ncalls = 0;
    vp__eph_seq = 0;
    vp__armed = vp__reentry = vp__unsound = 0;
    vp__reason = 0; vp__arm_sp = 0;
    /* the tracked set survives vp_reset: it describes the pre-state, not the window */
}

void vp_arm(void) {
    char probe;
    vp__arm_sp = (uintptr_t)&probe;
    if (vp__snap_post && vp__nsnap && !vp__snap_on) vp__snap_begin();
    vp__armed = 1;
}

void vp_disarm(void) { vp__armed = 0; }

void vp_restore(void) {
    /* replay backwards so overlapping stores unwind to the original bytes */
    for (int32_t i = (int32_t)vp__nlog - 1; i >= 0; i--)
        memcpy(vp__log[i].addr, vp__log[i].old, vp__log[i].size);
    vp__log_clear();
    if (vp__snap_on) {                     /* the kept objects, whole */
        for (int i = 0; i < vp__nsnap; i++)
            memcpy((void *)vp__snap_r[i].base, vp__snap_pre[i], vp__snap_r[i].end - vp__snap_r[i].base);
        vp__snap_on = 0;
    }
    /* the window's ephemeral blocks are discarded. A pre-existing block F freed is not: the restored pre-state
       holds it and the next version's run reads it again; like every pre-state
       block, it is the harness's, which frees none */
    vp__ndefer = 0;
    vp__neph = 0;
    vp__eph_seq = 0;
    vp__nframe = 0;
    if (vp__act_reset) vp__act_reset();
#ifdef VP_SYMALLOC
    vp__symblk_drop_armed();
#endif
}

/* ---- bulk-memory holes: log the destination range, then do the real op ---- */
void *vp_memcpy(void *dst, const void *src, size_t n) {
    vp__log_range((uint8_t *)dst, n);
    return memcpy(dst, src, n);
}
void *vp_memmove(void *dst, const void *src, size_t n) {
    vp__log_range((uint8_t *)dst, n);
    return memmove(dst, src, n);
}
void *vp_memset(void *dst, int c, size_t n) {
    vp__log_range((uint8_t *)dst, n);
    return memset(dst, c, n);
}

/* Where probes.py points bulk-memory intrinsics with a destination it cannot prove local,
 * since -fsanitize-coverage emits no store callback for them. */
void vp_cov_memcpy(void *d, const void *s, size_t n)  { vp_memcpy(d, s, n); }
void vp_cov_memmove(void *d, const void *s, size_t n) { vp_memmove(d, s, n); }
void vp_cov_memset(void *d, unsigned char c, size_t n) { vp_memset(d, (int)c, n); }

/* ---- allocator holes ---- */
#if defined(VP_UNDER_KLEE) && defined(VP_SINK_OBJECT)
/* A request of symbolic size n (allocmodel.py): the task's real allocator decides NULL, an abort
 * or the program's exit for a large n; otherwise it succeeds with extent n on a concrete backing
 * of VP_SYM_B bytes (vp_probes.c checks accesses against both). KLEE never sees the size. */
#define VP_SYMALLOC 1
#ifndef VP_ALLOC_NULL
#define VP_ALLOC_NULL 0                /* ASan's allocator_may_return_null */
#endif
#ifndef VP_ALLOC_MAX
#define VP_ALLOC_MAX (1ULL << 40)      /* ASan's maximum request */
#endif
#ifndef VP_ALLOC_EXIT
#define VP_ALLOC_EXIT 0ULL             /* libFuzzer's malloc limit in bytes, 0 none */
#endif
extern unsigned long long vp__sym_cap;                  /* vp_probes.c, the backing B */
#define VP_SYM_B ((size_t)vp__sym_cap)
unsigned klee_is_symbolic(uintptr_t n);
size_t klee_get_obj_size(void *ptr);
void klee_warning_once(const char *message);
void klee_report_error(const char *file, int line, const char *message, const char *suffix)
    __attribute__((noreturn));
int vp__symblk_add(const void *p, size_t n, size_t cap, int armed);
int vp__symblk_find(const void *p);
size_t vp__symblk_cap(int i);
void vp__symblk_del(const void *p);
void vp__symblk_drop_armed(void);
/* 1: the request returns NULL; 0: it succeeds; the path ends where the real program aborts or exits */
static int vp__sym_fails(size_t n) {
    klee_warning_once("vp: a request of symbolic size was modelled (allocmodel)");
    if (n > (size_t)VP_ALLOC_MAX) {
        if (VP_ALLOC_NULL) return 1;
        klee_report_error(__FILE__, __LINE__, "not explored: the request exceeds ASan's maximum "
                          "allocation size, where the real allocator aborts "
                          "(allocator_may_return_null=0)", "vpabort.err");
    }
    if (VP_ALLOC_EXIT && n >= (size_t)VP_ALLOC_EXIT)
        klee_report_error(__FILE__, __LINE__, "not explored: the request reaches libFuzzer's malloc "
                          "limit, where the real program exits (out-of-memory)", "vpoom.err");
    return 0;
}
static void *vp__sym_alloc(size_t n, int zero) {
    if (vp__sym_fails(n)) return 0;
    void *p = zero ? calloc(1, VP_SYM_B) : malloc(VP_SYM_B);
    if (!p) return 0;
    if (!vp__symblk_add(p, n, VP_SYM_B, vp__armed))
        klee_report_error(__FILE__, __LINE__, "not explored: more blocks of symbolic size than the "
                          "runtime tracks", "vpcap.err");
    return p;
}
#endif
static void vp__eph_add(void *p, size_t n) {
    if (!p) return;
    if (vp__neph >= VP_EPH_CAP) { vp__mark_unsound("ephemeral set overflow"); return; }
    vp__eph[vp__neph].base = (uintptr_t)p;
    vp__eph[vp__neph].end  = (uintptr_t)p + n;
    vp__eph_ord[vp__neph]  = vp__eph_seq++;
    vp__neph++;
}
static int vp__eph_find(void *p) {
    for (int i = 0; i < vp__neph; i++) if (vp__eph[i].base == (uintptr_t)p) return i;
    return -1;
}
void *vp_malloc(size_t n) {
#ifdef VP_SYMALLOC
    if (klee_is_symbolic((uintptr_t)n)) {
        void *q = vp__sym_alloc(n, 0);
        if (vp__armed) vp__eph_add(q, VP_SYM_B);
        return q;
    }
#endif
    void *p = malloc(n);
    if (vp__armed) vp__eph_add(p, n);
    return p;
}
void *vp_calloc(size_t nmemb, size_t sz) {
#ifdef VP_SYMALLOC
    if (klee_is_symbolic((uintptr_t)nmemb) || klee_is_symbolic((uintptr_t)sz)) {
        size_t n;
        if (__builtin_mul_overflow(nmemb, sz, &n)) {           /* ASan's calloc-overflow */
            if (VP_ALLOC_NULL) return 0;
            klee_report_error(__FILE__, __LINE__, "not explored: calloc's size overflows, where the "
                              "real allocator aborts (allocator_may_return_null=0)", "vpabort.err");
        }
        void *q = vp__sym_alloc(n, 1);
        if (vp__armed) vp__eph_add(q, VP_SYM_B);
        return q;
    }
#endif
    void *p = calloc(nmemb, sz);
    if (vp__armed) vp__eph_add(p, nmemb * sz);
    return p;
}
int vp__sink_resize(void *p, size_t n) __attribute__((weak));
void *vp_realloc(void *p, size_t n) {
    if (vp__armed && p && vp__eph_find(p) < 0) {
        /* the engine's object grows in place, within its redzone */
        if (vp__sink_resize && vp__sink_resize(p, n) > 0) return p;
        vp__mark_unsound("realloc of pre-existing block in window");
        return p;
    }
#ifdef VP_SYMALLOC
    if (klee_is_symbolic((uintptr_t)n) || (p && vp__symblk_find(p) >= 0)) {
        /* a new block by the same rule, the old bytes up to the smaller backing, the old block freed */
        int old = p ? vp__symblk_find(p) : -1;
        size_t was = !p ? 0 : old >= 0 ? vp__symblk_cap(old) : klee_get_obj_size(p);
        int sym = klee_is_symbolic((uintptr_t)n);
        void *q = sym ? vp__sym_alloc(n, 0) : malloc(n);
        if (!q) return 0;                                   /* the old block stays, as realloc's */
        size_t now = sym ? (size_t)VP_SYM_B : n;
        if (p) { memcpy(q, p, was < now ? was : now); vp_free(p); }
        if (vp__armed) vp__eph_add(q, now);
        return q;
    }
#endif
    void *q = realloc(p, n);
    if (vp__armed) { int i = vp__eph_find(p);
                     if (i >= 0) { vp__eph[i].base = (uintptr_t)q; vp__eph[i].end = (uintptr_t)q + n; }
                     else vp__eph_add(q, n); }
    return q;
}
#ifdef VP_SINK_OBJECT
/* The allocation the report names, made during F's run (engine: probes.bind_target_alloc): the
 * running version's seq-th call at that site returns the engine's object with that version's
 * extent n (vp_probes.c vp__sink_bind); every other call is the allocator's. The real allocator's
 * rule still decides a symbolic n. */
/* weak: a unit test links the undo log without vp_probes.c */
int vp__target_call(void) __attribute__((weak));
void *vp__sink_bind(size_t n) __attribute__((weak));
size_t vp__sink_backing(void) __attribute__((weak));
static int vp__target_now(int seq) { return vp__target_call && vp__sink_bind && vp__target_call() == seq; }
#define VP_TGT_ZERO 4096u        /* calloc: the first bytes zeroed through the log */
void *vp_target_malloc(size_t n, int seq) {
    if (!vp__target_now(seq)) return vp_malloc(n);
#ifdef VP_SYMALLOC
    if (klee_is_symbolic((uintptr_t)n) && vp__sym_fails(n)) return 0;
#endif
    return vp__sink_bind(n);
}
void *vp_target_calloc(size_t nmemb, size_t sz, int seq) {
    if (!vp__target_now(seq)) return vp_calloc(nmemb, sz);
    size_t n;
    if (__builtin_mul_overflow(nmemb, sz, &n)) {
#ifdef VP_SYMALLOC
        if (!VP_ALLOC_NULL)
            klee_report_error(__FILE__, __LINE__, "not explored: calloc's size overflows, where the "
                              "real allocator aborts (allocator_may_return_null=0)", "vpabort.err");
#endif
        return 0;
    }
#ifdef VP_SYMALLOC
    if (klee_is_symbolic((uintptr_t)n) && vp__sym_fails(n)) return 0;
#endif
    unsigned char *p = (unsigned char *)vp__sink_bind(n);
    size_t z = vp__sink_backing ? vp__sink_backing() : 0;
    if (p) vp_memset(p, 0, z < VP_TGT_ZERO ? z : VP_TGT_ZERO);
    return p;
}
void vp_free(void *p);
void *vp_target_realloc(void *old, size_t n, int seq) {
    if (!vp__target_now(seq)) return vp_realloc(old, n);
#ifdef VP_SYMALLOC
    if (klee_is_symbolic((uintptr_t)n) && vp__sym_fails(n)) return 0;
#endif
    unsigned char *p = (unsigned char *)vp__sink_bind(n);
    if (p && old && old != p) {
        int e = vp__eph_find(old);
        size_t was = e >= 0 ? (size_t)(vp__eph[e].end - vp__eph[e].base) : 0, b = vp__sink_backing ? vp__sink_backing() : 0;
#ifdef VP_UNDER_KLEE
        if (e < 0) was = klee_get_obj_size(old);
#else
        if (e < 0) was = malloc_usable_size(old);
#endif
        vp_memcpy(p, old, was < b ? was : b);
        vp_free(old);
    }
    return p;
}
#endif
/* Libiberty's x-allocators (xmalloc.c), which the module calls and does not define: the allocator,
 * a zero size as one byte, never NULL to F. A failed request is xmalloc_failed's exit, so the path ends
 * there (kleefacts REQUEST_FAILS); natively the process exits as the program does. */
#ifdef VP_UNDER_KLEE
void klee_report_error(const char *file, int line, const char *message, const char *suffix)
    __attribute__((noreturn));
#endif
static void *vp__xgot(void *p) {
    if (p) return p;
#ifdef VP_UNDER_KLEE
    klee_report_error(__FILE__, __LINE__, "not explored: the x-allocator's request fails, where the "
                      "real program exits (xmalloc_failed)", "vpxexit.err");
#else
    exit(1);
#endif
}
void *vp_xmalloc(size_t n) { return vp__xgot(vp_malloc(n ? n : 1)); }
void *vp_xcalloc(size_t nmemb, size_t sz) {
    if (!nmemb || !sz) nmemb = sz = 1;
    return vp__xgot(vp_calloc(nmemb, sz));
}
void *vp_xrealloc(void *old, size_t n) {
    if (!n) n = 1;
    return vp__xgot(old ? vp_realloc(old, n) : vp_malloc(n));
}
#ifdef VP_SINK_OBJECT
void *vp_target_xmalloc(size_t n, int seq) { return vp__xgot(vp_target_malloc(n ? n : 1, seq)); }
/* A program-specific allocator the carve shows handed F the target block (allocmodel.program_alloc_site):
 * the seq-th call returns the engine's object, the whole block, offset by head (the header before the pointer
 * the callee returns, sds's 16 bytes) at extent head + size + tail, tail the terminator constant from
 * the carve. An arena allocator is bound alike: its object is the request. */
void *vp_target_sized(size_t size, int head, int tail, int seq) {
    size_t n = (size_t)head + size + (size_t)tail;
    unsigned char *p;
    if (!vp__target_now(seq)) { p = (unsigned char *)vp_malloc(n); return p ? p + head : 0; }
#ifdef VP_SYMALLOC
    if (klee_is_symbolic((uintptr_t)n) && vp__sym_fails(n)) return 0;
#endif
    p = (unsigned char *)vp__sink_bind(n);
    return p ? p + head : 0;
}
void *vp_target_xcalloc(size_t nmemb, size_t sz, int seq) {
    if (!nmemb || !sz) nmemb = sz = 1;
    return vp__xgot(vp_target_calloc(nmemb, sz, seq));
}
void *vp_target_xrealloc(void *old, size_t n, int seq) {
    if (!n) n = 1;
    return vp__xgot(vp_target_realloc(old, n, seq));
}
#endif
#ifndef VP_UNDER_KLEE
int vp__placed_block(const void *p) __attribute__((weak));   /* vp_probes.c */
#endif
#ifdef VP_UNDER_KLEE
void klee_check_memory_access(const void *address, size_t size);
#endif
void vp_free(void *p) {
    if (!p) return;
#ifdef VP_SYMALLOC
    vp__symblk_del(p);
#endif
#ifndef VP_UNDER_KLEE
    if (vp__placed_block && vp__placed_block(p)) return;      /* the replay's own placement */
#endif
#ifdef VP_SINK_OBJECT
    /* the engine's object (F frees the buffer it was handed): the engine's to keep, under KLEE
       as natively, where its placement is not libc's either */
    if (vp__engine_block(p)) return;
#endif
    if (vp__armed) {
        int i = vp__eph_find(p);
        if (i >= 0) {                                                        /* ephemeral: free now */
            free(p); --vp__neph;
            vp__eph[i] = vp__eph[vp__neph]; vp__eph_ord[i] = vp__eph_ord[vp__neph];
            return;
        }
#ifdef VP_UNDER_KLEE
        /* a value that points to no object (the bytes an overflowing read returned) is F's own
           invalid free: raised here, in F's frame, not later in vp_restore's */
        klee_check_memory_access(p, 1);
#endif
        if (vp__ndefer >= VP_DEFER_CAP) { vp__mark_unsound("deferred-free overflow"); return; }
        vp__defer[vp__ndefer++] = p;                                        /* pre-existing: defer */
        return;
    }
    free(p);
}

/* ---- the cut (common/cut.py): where a candidate's impact ends, decided per path.
 * At a cut point the code that follows is the same in both versions, so its behaviour is a
 * function of the state there. The candidate's run takes a snapshot of that state at the first
 * cut points it reaches; the vulnerable version's run compares its own state at the same point.
 * Equal: the two remainders are the same code from the same state, so the vulnerable version
 * stops, its outputs equal the candidate's and its later violations are the candidate's.
 * Different: a candidate for nonequivalence, recorded, and the path runs on to F's return. */
#define VP_CUT_SNAP_CAP (1u << 16)
#define VP_CUT_LOC_CAP  256
#define VP_CUT_LOC_MAX  (1u << 16)
#define VP_CUT_MAX      2          /* cut points the candidate keeps a snapshot at, first reached */
typedef struct { uintptr_t a; uint8_t v; } vp_cutbyte_t;
typedef struct { uintptr_t p; uint64_t n; } vp_cutrange_t;
typedef struct {
    int id;
    uint32_t s0, s1;               /* its bytes in vp__cut_snap */
    uint32_t ncalls;
    uint32_t viol_seq;             /* the candidate's violations so far */
    uintptr_t limit;               /* the candidate's bound on the object (vp_sink_request) */
    unsigned char *loc[VP_CUT_LOC_CAP];
} vp_cutsnap_t;
static vp_cutbyte_t  vp__cut_snap[VP_CUT_SNAP_CAP];
static uint32_t      vp__cut_nsnap;
static vp_cutrange_t vp__cut_loc[2][VP_CUT_LOC_CAP];
static vp_cutsnap_t  vp__cut_s[VP_CUT_MAX];
static int           vp__cut_ns;
static int vp__cut_bad, vp__cut_on, vp__cut_taken, vp__cut_eq, vp__cut_viol, vp__cut_differ;
static int vp__cut_held = -1;          /* the cut point that held, for the record */
static uint32_t vp__cut_viol_seq;      /* the candidate's violations, counted */
uintptr_t vp__cut_limit(int variant) __attribute__((weak));   /* vp_probes.c */

void vp_cut_reset(void) {
    for (int i = 0; i < vp__cut_ns; i++)
        for (int k = 0; k < VP_CUT_LOC_CAP; k++)
            if (vp__cut_s[i].loc[k]) { free(vp__cut_s[i].loc[k]); vp__cut_s[i].loc[k] = 0; }
    vp__cut_ns = 0;
    vp__cut_held = -1;
    vp__cut_bad = vp__cut_on = vp__cut_taken = vp__cut_eq = vp__cut_viol = vp__cut_differ = 0;
    vp__cut_viol_seq = 0;
    vp__cut_nsnap = 0;
    for (int k = 0; k < VP_CUT_LOC_CAP; k++) vp__cut_loc[0][k].p = vp__cut_loc[1][k].p = 0;
}

/* A local of F at a cut point, paired by source name (k). */
void vp_cut_local(int variant, int k, const void *p, uint64_t n) {
    if (k < 0) return;
    if (k >= VP_CUT_LOC_CAP || variant < 0 || variant > 1) { vp__cut_bad = 1; return; }
    vp__cut_loc[variant][k].p = (uintptr_t)p; vp__cut_loc[variant][k].n = n;
}

void vp_cut_p(int id) {
    if (vp__snap_on) vp__cut_bad = 1;      /* the log no longer holds the kept objects' writes */
    if (!vp__armed || vp__cut_bad) return;
    for (int i = 0; i < vp__cut_ns; i++) if (vp__cut_s[i].id == id) return;   /* reached before */
    if (vp__cut_ns >= VP_CUT_MAX || vp__neph) return;      /* window-allocated blocks: no cut */
    vp_cutsnap_t *c = &vp__cut_s[vp__cut_ns];
    c->id = id; c->s0 = vp__cut_nsnap; c->ncalls = vp__ncalls; c->viol_seq = vp__cut_viol_seq;
    c->limit = vp__cut_limit ? vp__cut_limit(1) : 0;
    for (uint32_t i = 0; i < vp__nlog; i++) {
        uintptr_t base = (uintptr_t)vp__log[i].addr;
        for (uint8_t j = 0; j < vp__log[i].size; j++) {
            if (vp__cut_nsnap >= VP_CUT_SNAP_CAP) return;  /* not kept; earlier ones stand */
            vp__cut_snap[vp__cut_nsnap].a = base + j;
            vp__cut_snap[vp__cut_nsnap].v = *(const uint8_t *)(base + j);
            vp__cut_nsnap++;
        }
    }
    c->s1 = vp__cut_nsnap;
    for (int k = 0; k < VP_CUT_LOC_CAP; k++) {
        vp_cutrange_t r = vp__cut_loc[1][k];
        c->loc[k] = 0;
        if (!r.p) continue;
        if (r.n > VP_CUT_LOC_MAX) { vp__cut_bad = 1; return; }
        c->loc[k] = (unsigned char *)malloc(r.n ? r.n : 1);
        if (!c->loc[k]) { vp__cut_bad = 1; return; }
        memcpy(c->loc[k], (const void *)r.p, r.n);
    }
    vp__cut_ns++;
    vp__cut_on = 1;
}

/* Unused: the cut compares the state at the cut. Kept so builds that call it link. */
void vp__cut_access(uintptr_t a, uint64_t n) { (void)a; (void)n; }
/* A violation of M in the candidate's run, counted, so the vulnerable version can take those
   after a cut that holds. */
void vp__cut_violation(void) { vp__cut_viol_seq++; }
/* The candidate's run is over. */
void vp_cut_off(void) { vp__cut_on = 0; }

static int vp__cut_in_snap(const vp_cutsnap_t *c, uintptr_t a) {
    for (uint32_t i = c->s0; i < c->s1; i++) if (vp__cut_snap[i].a == a) return 1;
    return 0;
}

/* vp__same_block_word, the candidate's word read off the snapshot at its cut */
static int vp__cut_same_word(const vp_cutsnap_t *c, uintptr_t w, uintptr_t w2) {
    uint64_t v1 = 0, v2;
    for (int j = 0; j < 8; j++) {
        int got = 0;
        for (uint32_t i = c->s0; i < c->s1; i++)
            if (vp__cut_snap[i].a == w + j) { v1 |= (uint64_t)vp__cut_snap[i].v << (8 * j); got = 1; }
        if (!got) return 0;
    }
    memcpy(&v2, (const void *)w2, 8);
    if (vp__same_sym(v1, v2)) return 1;
    memset(vp__iso_seen, 0, (size_t)vp__nephc);
    return vp__same_ptr(v1, v2);
}

int vp_cut_v(int id) {
    if (vp__snap_on || vp__snap_post) vp__cut_bad = 1;
    if (vp__cut_bad || vp__neph || !vp__armed || vp__cut_taken) return 0;
    const vp_cutsnap_t *c = 0;
    for (int i = 0; i < vp__cut_ns; i++) if (vp__cut_s[i].id == id) c = &vp__cut_s[i];
    if (!c) return 0;
    /* the calls that left the module so far, and the bound, must agree outright */
    if (vp__ncalls != c->ncalls) { vp__cut_differ = 1; return 0; }
    for (uint32_t i = 0; i < vp__ncalls; i++)
        if (vp__calls[i] != vp__calls_cap[i]) { vp__cut_differ = 1; return 0; }
    if ((vp__cut_limit ? vp__cut_limit(0) : 0) != c->limit) { vp__cut_differ = 1; return 0; }
    /* every byte either version has written, and F's locals, accumulated without a branch so a
       symbolic byte forks the path once */
    uint8_t diff = 0;
    for (uint32_t i = c->s0; i < c->s1; i++) {
        uintptr_t a = vp__cut_snap[i].a, b = a;
        if (vp__sink_dead && vp__sink_dead(a)) continue;
        if (vp__is_module_global(a, 1)) { b = vp__mg_counterpart(a); if (!b) return 0; }
        uint8_t d = (uint8_t)(*(const uint8_t *)b ^ vp__cut_snap[i].v);
        if (!VP_SYM(d) && (!d || vp__cut_same_word(c, a & ~(uintptr_t)7, b & ~(uintptr_t)7)))
            continue;
        diff |= d;
    }
    for (uint32_t i = 0; i < vp__nlog; i++) {
        uintptr_t base = (uintptr_t)vp__log[i].addr;
        for (uint8_t j = 0; j < vp__log[i].size; j++) {
            uintptr_t a = base + j, x = a;
            if (vp__sink_dead && vp__sink_dead(a)) continue;
            if (vp__is_module_global(a, 1)) { x = vp__mg_counterpart(a); if (!x) return 0; }
            if (vp__cut_in_snap(c, x)) continue;
            diff |= (uint8_t)(*(const uint8_t *)a ^ vp__pre_byte(a, i, vp__log[i].old[j]));
        }
    }
    for (int k = 0; k < VP_CUT_LOC_CAP; k++) {
        vp_cutrange_t rv = vp__cut_loc[0][k], rp = vp__cut_loc[1][k];
        if (!rv.p && !rp.p) continue;
        if (!rv.p || !rp.p || !c->loc[k] || rv.n != rp.n) return 0;
        for (uint64_t o = 0; o < rv.n; o++)
            diff |= (uint8_t)(*(const uint8_t *)(rv.p + o) ^ c->loc[k][o]);
    }
    if (diff) { vp__cut_differ = 1; return 0; }   /* a candidate for nonequivalence: run on */
    vp__cut_taken = 1;
    vp__cut_held = id;
    vp__cut_eq = 1;
    vp__cut_viol = vp__cut_viol_seq > c->viol_seq;
    return 1;
}
int vp_cut_differ(void) { return vp__cut_differ; }
int vp_cut_taken(void) { return vp__cut_taken; }
int vp_cut_held(void)  { return vp__cut_held; }
int vp_cut_eq(void)    { return vp__cut_eq; }
int vp_cut_viol(void)  { return vp__cut_viol; }
