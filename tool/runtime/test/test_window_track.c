/* Memory the window made, registered by a stub as if it were pre-state (vp_track inside the window). Native. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "vp_undolog.h"
void *vp_malloc(size_t n);
void __sanitizer_cov_store1(uint8_t *a);
void __sanitizer_cov_store8(uint64_t *a);

static int fails;
static void check(const char *what, int ok) { printf("  %s %s\n", ok ? "ok:  " : "FAIL:", what); if (!ok) fails++; }

static char *slot;               /* pre-state the setup registers: a pointer the window may set */
static char fixed[4];            /* pre-state a stub registers inside the window */

/* an nl_langinfo stub: a fresh 2-byte block per call, registered, then written */
static char *stub(char c) {
    char *b = vp_malloc(2);
    vp_track(b, 2);
    __sanitizer_cov_store1((uint8_t *)b); b[0] = c;
    __sanitizer_cov_store1((uint8_t *)b + 1); b[1] = 0;
    return b;
}

/* one window: `calls` stub calls writing `c`; `publish` stores the last block's pointer in the slot; `pre` writes c into
   `fixed` after registering it */
static void window(int first, char c, int calls, int publish, int pre) {
    if (first) { vp_reset(); vp_obs_reset(); } else vp_reset();
    vp_arm();
    char *b = 0;
    for (int i = 0; i < calls; i++) b = stub(c);
    if (publish) { __sanitizer_cov_store8((uint64_t *)&slot); slot = b; }
    if (pre) { vp_track(fixed, sizeof fixed); __sanitizer_cov_store1((uint8_t *)fixed); fixed[0] = c; }
    vp_disarm();
}

/* vp_obs_equal over the two windows, -1 where the run is unsound */
static int compare(char c1, char c2, int calls, int publish, int pre) {
    window(1, c1, calls, publish, pre); vp_obs_capture(); vp_restore();
    window(0, c2, calls, publish, pre);
    int eq = vp_obs_equal(), u = vp_unsound();
    vp_restore();
    return u ? -1 : eq;
}

int main(void) {
    vp_untrack_all();
    vp_track(&slot, sizeof slot);
    printf("[a block the window made, registered by a stub]\n");
    check("the same bytes in each window's own block: equal", compare('x', 'x', 1, 0, 0) == 1);
    check("other bytes no pointer reaches: not an effect", compare('x', 'y', 1, 0, 0) == 1);
    check("published, the same bytes: the blocks pair", compare('x', 'x', 1, 1, 0) == 1);
    check("published, other bytes: a difference", compare('x', 'y', 1, 1, 0) == 0);
    printf("\n[pre-existing memory registered inside the window]\n");
    check("the same bytes: equal", compare('x', 'x', 0, 0, 1) == 1);
    check("other bytes: a difference", compare('x', 'y', 0, 0, 1) == 0);
    check("and the restore put its byte back", fixed[0] == 0);
    printf("\n[the tracked table]\n");
    check("a registration per call does not fill it", compare('x', 'x', 300, 0, 0) == 1);
    printf(fails ? "\nFAILURES: %d\n" : "\nALL TESTS PASSED\n", fails);
    return fails != 0;
}
