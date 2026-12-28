/* test_frame_dedup.c: a frame-local range registered again (a callee in a loop) does not fill the table (vp_undolog.c);
 * distinct ranges past the cap still mark the run unsound. Ends with ALL TESTS PASSED. */
#include <stdio.h>
#include <stdlib.h>
#include "vp_undolog.h"
void vp_arm(void);
void vp_reset(void);
void vp_frame_local(const void *p, size_t n);
const char *vp_unsound_reason(void);
int main(void)
{
    int fails = 0;
    static char frame[64], many[20000];
    vp_reset(); vp_arm();
    for (int i = 0; i < 40000; i++)
        vp_frame_local(frame, sizeof frame);            /* one callee's frame, 40,000 calls */
    if (vp_unsound_reason()) { printf("  FAIL: a repeated range filled the table: %s\n", vp_unsound_reason()); fails++; }
    else printf("  ok:   40,000 registrations of one range leave the run sound\n");
    vp_reset(); vp_arm();
    for (int r = 0; r < 200; r++)
        for (int i = 0; i < 300; i++)
            vp_frame_local(many + 64 * i, 48);          /* 300 frames in a loop: each repeat is 300 entries back */
    if (vp_unsound_reason()) { printf("  FAIL: a cycle of 300 ranges filled the table: %s\n", vp_unsound_reason()); fails++; }
    else printf("  ok:   200 rounds over 300 ranges leave the run sound\n");
    vp_reset(); vp_arm();
    for (int i = 0; i < 20000; i++)
        vp_frame_local(many + i, 1);                    /* 20,000 distinct ranges */
    if (!vp_unsound_reason()) { printf("  FAIL: 20,000 distinct ranges did not reach the cap\n"); fails++; }
    else printf("  ok:   distinct ranges past the cap still mark it unsound (%s)\n", vp_unsound_reason());
    printf(fails ? "\n%d FAILED\n" : "\nALL TESTS PASSED\n", fails);
    return fails != 0;
}
