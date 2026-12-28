/* A pre-existing block F frees in one version's window, which the next version's window reads again from the
   restored pre-state. Native, built with AddressSanitizer: a freed block read or written is a report. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include "vp_undolog.h"
void vp_free(void *p);
void __sanitizer_cov_store1(uint8_t *a);

static int fails;
static void check(const char *what, int ok) { printf("  %s %s\n", ok ? "ok:  " : "FAIL:", what); if (!ok) fails++; }

static unsigned char *buf;       /* pre-state the setup made and handed to F (a lookup buffer) */

/* F: writes the block, then frees it, as idn2_to_ascii_4i frees output_u8 */
static void f(unsigned char c) {
    __sanitizer_cov_store1(buf); buf[0] = c;
    vp_free(buf);
}

static void window(unsigned char c) { vp_reset(); vp_arm(); f(c); vp_disarm(); vp_restore(); }

int main(void) {
    vp_untrack_all();
    buf = malloc(16);
    vp_track(buf, 16);
    buf[0] = 'p';
    printf("[a pre-existing block F frees, in the candidate's window and then in the vulnerable version's]\n");
    window('x');
    check("after the first window the block holds its pre-state byte", buf[0] == 'p');
    window('y');
    check("the second window wrote and freed it again, and the restore put the byte back", buf[0] == 'p');
    window('z');
    check("and so on for a further window", buf[0] == 'p');
    printf(fails ? "\nFAILURES: %d\n" : "\nALL TESTS PASSED\n", fails);
    return fails != 0;
}
