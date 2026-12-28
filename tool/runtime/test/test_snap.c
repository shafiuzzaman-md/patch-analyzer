/* test_snap.c -- the native twin's object snapshot (vp_undolog.c, vp__twin_snapshot): every address symbolic, as the
   twin's taint makes a store through a stride the input sets, so the log merges nothing and overflows;
   with the hook the window keeps the tracked object whole instead. Built with -DNO_TWIN: the log overflows as
   before (KLEE's runtime has no hook). Compiled WITHOUT coverage. */
#include "vp_undolog.h"
#include <stdio.h>
#include <string.h>
#include <stdint.h>

unsigned klee_is_symbolic(uintptr_t n) { (void)n; return 1; }
void klee_check_memory_access(const void *a, size_t n) { (void)a; (void)n; }
#ifndef NO_TWIN
extern int vp__twin_snapshot;               /* as vp_native_klee.c sets it */
__attribute__((constructor)) static void twin_on(void) { vp__twin_snapshot = 1; }
#endif
const char *vp_unsound_reason(void);
void mut_rows(unsigned char *, int, int, int);
void mut_one(unsigned char *, int, unsigned char);
void mut_copy(unsigned char *, const unsigned char *, int);

static int fails = 0;
#define CHECK(cond, msg) do { if (!(cond)) { printf("  FAIL: %s\n", msg); fails++; } \
                              else printf("  ok:   %s\n", msg); } while (0)
static unsigned char pix[8192], orig[8192];

typedef void (*win_t)(void);
static int pair(win_t w1, win_t w2, int *unsound) {
    vp_reset(); vp_obs_reset(); vp_arm(); w1(); vp_disarm(); vp_obs_capture();
    int u = vp_unsound(); vp_restore();
    int ok1 = memcmp(pix, orig, sizeof pix) == 0;
    vp_reset(); vp_arm(); w2(); vp_disarm();
    int eq = vp_obs_equal(); u |= vp_unsound(); vp_restore();
    int ok2 = memcmp(pix, orig, sizeof pix) == 0;
    *unsound = u;
#ifndef NO_TWIN                            /* without the hook an overflowing window is not restored (unsound) */
    CHECK(ok1 && ok2, "  the object is restored after each window");
#else
    (void)ok1; (void)ok2;
#endif
    return eq;
}
static void rows(void)      { mut_rows(pix, 100, 57, 8); }
static void rows_more(void) { mut_rows(pix, 100, 57, 8); mut_one(pix, 5000, 0xEE); }
static void small(void)     { mut_one(pix, 10, 0x55); }
static void large_back(void){ mut_rows(pix, 100, 57, 8); mut_copy(pix, orig, sizeof pix); mut_one(pix, 10, 0x55); }
static void large_no(void)  { mut_rows(pix, 100, 57, 8); mut_copy(pix, orig, sizeof pix); }
static void nothing(void)   { }

int main(void) {
    for (int k = 0; k < (int)sizeof pix; k++) pix[k] = (unsigned char)(k * 7);
    memcpy(orig, pix, sizeof pix);
    vp_track(pix, sizeof pix);
    int u, eq;
#ifdef NO_TWIN
    printf("[no hook: the log overflows, as under KLEE]\n");
    eq = pair(rows, rows, &u);
    const char *why = vp_unsound_reason();
    CHECK(u && why && strstr(why, "undo log overflow"), "unsound: undo log overflow");
#else
    printf("[5700 byte stores, the same in both windows]\n");
    eq = pair(rows, rows, &u);
    CHECK(!u, "sound"); CHECK(eq == 1, "equal");
    printf("[the second window writes one byte more]\n");
    eq = pair(rows, rows_more, &u);
    CHECK(!u, "sound"); CHECK(eq == 0, "not equal");
    printf("[a logged first window, a kept second ending in the same state]\n");
    eq = pair(small, large_back, &u);
    CHECK(!u, "sound"); CHECK(eq == 1, "equal");
    printf("[the same, the second window not ending where the first did]\n");
    eq = pair(small, large_no, &u);
    CHECK(!u, "sound"); CHECK(eq == 0, "not equal");
    printf("[a kept first window, a second that writes nothing]\n");
    eq = pair(rows, nothing, &u);
    CHECK(!u, "sound"); CHECK(eq == 0, "not equal");
    printf("[small windows stay on the log]\n");
    eq = pair(small, small, &u);
    CHECK(!u, "sound"); CHECK(eq == 1, "equal");
#endif
    printf(fails ? "\n%d FAILED\n" : "\nALL TESTS PASSED\n", fails);
    return fails != 0;
}
