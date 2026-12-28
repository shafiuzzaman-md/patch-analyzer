/* The two windows' return values paired as memory words are (vp_ret_pair). Native. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "vp_undolog.h"
void *vp_malloc(size_t n);

static int fails;
static void check(const char *what, int ok) { printf("  %s %s\n", ok ? "ok:  " : "FAIL:", what); if (!ok) fails++; }

/* each window allocates its blocks in order, the first holding `s`, the second a pointer to the first; returns the
   pointer the window would return: `off` bytes into block `which` */
static char *window(const char *s, int which, size_t off, int first) {
    if (first) { vp_reset(); vp_obs_reset(); } else vp_reset();
    vp_arm();
    char *a = vp_malloc(16), *b = vp_malloc(8);
    memcpy(a, s, 16);
    memcpy(b, &a, sizeof a);
    vp_disarm();
    return (which ? b : a) + off;
}

int main(void) {
    static char fixed[16];
    char *rp, *rv;

    rp = window("abcdefghijklmnop", 0, 4, 1); vp_obs_capture(); vp_restore();
    rv = window("abcdefghijklmnop", 0, 4, 0);
    check("same block, offset and content: the same value", vp_ret_pair(rp, rv) == 1);
    vp_restore();

    rp = window("abcdefghijklmnop", 1, 0, 1); vp_obs_capture(); vp_restore();
    rv = window("abcdefghijklmnop", 1, 0, 0);
    check("a block holding a pointer to a paired block: the same value, recursively", vp_ret_pair(rp, rv) == 1);
    vp_restore();

    rp = window("abcdefghijklmnop", 0, 4, 1); vp_obs_capture(); vp_restore();
    rv = window("abcdefghijklmnoQ", 0, 4, 0);
    check("other content: window blocks that do not pair", vp_ret_pair(rp, rv) == 0);
    vp_restore();

    rp = window("abcdefghijklmnop", 0, 4, 1); vp_obs_capture(); vp_restore();
    rv = window("abcdefghijklmnop", 0, 5, 0);
    check("another offset: they do not pair", vp_ret_pair(rp, rv) == 0);
    vp_restore();

    rp = window("abcdefghijklmnop", 0, 0, 1); vp_obs_capture(); vp_restore();
    rv = window("abcdefghijklmnop", 1, 0, 0);
    check("another allocation: they do not pair", vp_ret_pair(rp, rv) == 0);
    vp_restore();

    rp = window("abcdefghijklmnop", 0, 4, 1); vp_obs_capture(); vp_restore();
    (void)window("abcdefghijklmnop", 0, 4, 0);
    check("a pointer neither window allocated: not covered, so not compared", vp_ret_pair(rp, fixed) == -1);
    check("nor NULL beside a window block", vp_ret_pair(rp, NULL) == -1);
    vp_restore();

    printf(fails ? "\nFAILURES: %d\n" : "\nALL TESTS PASSED\n", fails);
    return fails != 0;
}
