/* A returned pointer the pairing does not cover is compared by its pointee in a block the run knows
   (vp_ret_pointee). Native. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "vp_undolog.h"
#ifndef VP_RET_PTR_CAP
#define VP_RET_PTR_CAP 4096
#endif
void *vp_malloc(size_t n);

static int fails;
static void check(const char *what, int ok) { printf("  %s %s\n", ok ? "ok:  " : "FAIL:", what); if (!ok) fails++; }

/* a window that allocates one block of n bytes holding s; returns it. first: the captured (candidate's) window */
static char *window(const char *s, size_t n, int first) {
    if (first) { vp_reset(); vp_obs_reset(); } else vp_reset();
    vp_arm();
    char *a = vp_malloc(n);
    memcpy(a, s, n);
    vp_disarm();
    return a;
}

int main(void) {
    static char pre[16] = "abcdefghijklmnop";      /* registered pre-state */
    static char other[16] = "abcdefghijklmnop";    /* memory the run does not know */
    static char tail[8] = "xxxxxxxx";              /* a short pre-state object */
    static char mg[16] = "abcdefghijklmnop";       /* a module global */
    static char big1[8192], big2[8192];            /* the cap */
    int kind = -9;
    char *rp;

    vp_track(pre, sizeof pre);
    vp_track(tail, sizeof tail);
    vp_module_global(mg, sizeof mg, 11, 0);

    check("the same pointer: the same, kind 1", vp_ret_pointee(pre, pre, &kind) == 1 && kind == 1);

    rp = window("abcdefghijklmnop", 16, 1); vp_obs_capture(); vp_restore();
    vp_reset(); vp_arm(); vp_disarm();                         /* the second window allocates nothing */
    check("the pairing does not cover a window block beside pre-state", vp_ret_pair(rp, pre) == -1);
    check("the same bytes in a window block and a pre-state object: the same", vp_ret_pointee(rp, pre, &kind) == 1 && kind == 1);
    check("the same bytes in a window block and a module global: the same", vp_ret_pointee(rp, mg, &kind) == 1 && kind == 1);
    check("NULL beside a window block: differing, kind 3", vp_ret_pointee(rp, NULL, &kind) == 0 && kind == 3);
    check("NULL beside a pre-state object: differing, kind 3", vp_ret_pointee(NULL, pre, &kind) == 0 && kind == 3);
    check("memory the run does not know: not comparable, kind 4", vp_ret_pointee(rp, other, &kind) == -1 && kind == 4);
    check("NULL beside memory the run does not know: not comparable", vp_ret_pointee(NULL, other, &kind) == -1 && kind == 4);
    vp_restore();

    rp = window("abcdefghijklmnoQ", 16, 1); vp_obs_capture(); vp_restore();
    vp_reset(); vp_arm(); vp_disarm();
    check("a differing byte: differing, kind 2", vp_ret_pointee(rp, pre, &kind) == 0 && kind == 2);
    check("the shorter block bounds the comparison", vp_ret_pointee(tail, pre, &kind) == 0 && kind == 2);
    vp_restore();

    memset(big1, 'x', sizeof big1); memset(big2, 'x', sizeof big2);
    vp_track(big1, sizeof big1); vp_track(big2, sizeof big2);
    check("over the shorter remainder, from each pointer: the same", vp_ret_pointee(tail, big1, &kind) == 1 && kind == 1);
    big2[VP_RET_PTR_CAP] = 'y';
    check("a difference past the cap is not seen: the same", vp_ret_pointee(big1, big2, &kind) == 1 && kind == 1);
    big2[VP_RET_PTR_CAP - 1] = 'y';
    check("a difference at the cap's last byte is: differing", vp_ret_pointee(big1, big2, &kind) == 0 && kind == 2);
    check("compared from the pointers, not the blocks' starts: the byte at the pointer is seen", vp_ret_pointee(big1 + VP_RET_PTR_CAP, big2 + VP_RET_PTR_CAP, &kind) == 0 && kind == 2);
    check("and past it the remainders are the same", vp_ret_pointee(big1 + VP_RET_PTR_CAP + 1, big2 + VP_RET_PTR_CAP + 1, &kind) == 1 && kind == 1);

    printf(fails ? "\nFAILURES: %d\n" : "\nALL TESTS PASSED\n", fails);
    return fails != 0;
}
