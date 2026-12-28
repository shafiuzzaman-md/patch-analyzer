/* test_obs.c -- the observation must be a statement about memory, not about how
 * the compiler happened to write it.
 *
 * Two versions of a function can leave a location in exactly the same state while
 * reaching it differently: one stores eight bytes, the other stores one. Keying
 * the comparison on the (address, size) pair the instrumentation reports makes
 * those two look different, so a behaviour-preserving patch is accused of changing
 * behaviour. Keying it on bytes is what makes the answer depend on the memory.
 */
#include "vp_undolog.h"
#include <stdio.h>
#include <string.h>
#include <stdint.h>

static uint8_t target[8];
static int fails;

static void check(const char *what, int ok) {
    printf("  %s %s\n", ok ? "ok:  " : "FAIL:", what);
    if (!ok) fails++;
}

static void reset_pre(void) {
    for (int i = 0; i < 8; i++) target[i] = (uint8_t)(0x10 + i);
}

int main(void) {
    printf("[the same memory, written at different widths]\n");
    reset_pre();
    vp_untrack_all();
    vp_track(target, sizeof target);

    /* window A: an eight-byte store that changes only the first byte */
    vp_reset(); vp_obs_reset(); vp_arm();
    __sanitizer_cov_store8((uint64_t *)target);
    target[0] = 0xAA;
    vp_disarm();
    vp_obs_capture();
    uint8_t left_a[8];
    memcpy(left_a, target, 8);
    vp_restore();
    check("the pre-state came back", memcmp(target, "\x10\x11\x12\x13\x14\x15\x16\x17", 8) == 0);

    /* window B: a one-byte store making exactly the same change */
    vp_reset(); vp_arm();
    __sanitizer_cov_store1(target);
    target[0] = 0xAA;
    vp_disarm();
    int eq = vp_obs_equal();
    uint8_t left_b[8];
    memcpy(left_b, target, 8);
    vp_restore();

    check("the two windows left identical memory", memcmp(left_a, left_b, 8) == 0);
    check("and the comparison agrees they are equal", eq == 1);

    printf("\n[memory that really does differ]\n");
    reset_pre();
    vp_reset(); vp_obs_reset(); vp_arm();
    __sanitizer_cov_store8((uint64_t *)target);
    target[0] = 0xAA;
    vp_disarm(); vp_obs_capture(); vp_restore();

    vp_reset(); vp_arm();
    __sanitizer_cov_store1(target);
    target[0] = 0xBB;                  /* a different value */
    vp_disarm();
    int neq = vp_obs_equal();
    vp_restore();
    check("a genuine difference is still reported", neq == 0);

    printf("\n[a location the second window writes and the first does not]\n");
    reset_pre();
    vp_reset(); vp_obs_reset(); vp_arm();
    vp_disarm(); vp_obs_capture(); vp_restore();     /* first window writes nothing */

    vp_reset(); vp_arm();
    __sanitizer_cov_store1(target + 3);
    target[3] = 0x99;
    vp_disarm();
    int only_b = vp_obs_equal();
    vp_restore();
    check("writing where the other side did not is a difference", only_b == 0);

    reset_pre();
    vp_reset(); vp_obs_reset(); vp_arm();
    vp_disarm(); vp_obs_capture(); vp_restore();

    vp_reset(); vp_arm();
    __sanitizer_cov_store1(target + 3);
    target[3] = 0x13;                  /* writes it back to what it already was */
    vp_disarm();
    int same_val = vp_obs_equal();
    vp_restore();
    check("writing back the value it already held is not a difference", same_val == 1);

    printf("\n[a pointer to a block the window allocated]\n");
    /* Each run's block is at its own address, so the stored pointer differs byte for
       byte even when both versions did the same thing. It is the same value when it
       names the same allocation, at the same offset, of a block holding the same
       bytes; every other case is still a difference. */
    static void *slot;
    struct { int second, off, size; const char *text; } alt[] = {
        { 0, 0, 16, "hello" },           /* the same: equal */
        { 0, 0, 16, "HELLO" },           /* different content */
        { 0, 1, 16, "hello" },           /* a different offset into the block */
        { 0, 0, 24, "hello" },           /* a block of another size */
        { 1, 0, 16, "hello" },           /* the second allocation, not the first */
    };
    int got[5];
    for (int c = 0; c < 5; c++) {
        slot = 0;
        vp_untrack_all();
        vp_track(&slot, sizeof slot);
        vp_reset(); vp_obs_reset(); vp_arm();
        char *a = vp_malloc(16); vp_malloc(16);
        memset(a, 0, 16); strcpy(a, "hello");
        __sanitizer_cov_store8((uint64_t *)&slot);
        slot = a;
        vp_disarm(); vp_obs_capture(); vp_restore();

        vp_reset(); vp_arm();
        char *b1 = vp_malloc(alt[c].size), *b2 = vp_malloc(16);
        char *b = alt[c].second ? b2 : b1;
        memset(b1, 0, alt[c].size); memset(b2, 0, 16);
        strcpy(b, alt[c].text);
        __sanitizer_cov_store8((uint64_t *)&slot);
        slot = b + alt[c].off;
        vp_disarm();
        got[c] = vp_obs_equal();
        vp_restore();
    }
    check("the same allocation holding the same bytes is the same value", got[0] == 1);
    check("different bytes in it are a difference", got[1] == 0);
    check("another offset into it is a difference", got[2] == 0);
    check("a block of another size is a difference", got[3] == 0);
    check("another allocation of the window is a difference", got[4] == 0);

    printf("\n[pointers inside a block the window allocated]\n");
    /* A heap array of pointers to records, the array's address stored into the pre-state:
       the words inside the array differ byte for byte too, and are compared the same way.
       A record that points back at the array is a cycle, which must end. */
    int got2[4];
    for (int c = 0; c < 4; c++) {
        slot = 0;
        vp_untrack_all();
        vp_track(&slot, sizeof slot);
        vp_reset(); vp_obs_reset(); vp_arm();
        void **arr = vp_malloc(16);
        char *r0 = vp_malloc(16), *r1 = vp_malloc(16);
        memset(r0, 0, 16); memset(r1, 0, 16);
        strcpy(r0, "zero"); strcpy(r1, "one");
        arr[0] = r0; arr[1] = (c == 3) ? (void *)arr : (void *)r1;
        __sanitizer_cov_store8((uint64_t *)&slot);
        slot = arr;
        vp_disarm(); vp_obs_capture(); vp_restore();

        vp_reset(); vp_arm();
        void **brr = vp_malloc(16);
        char *s0 = vp_malloc(16), *s1 = vp_malloc(16);
        memset(s0, 0, 16); memset(s1, 0, 16);
        strcpy(s0, c == 1 ? "ZERO" : "zero"); strcpy(s1, "one");
        brr[0] = (c == 2) ? s1 : s0;
        brr[1] = (c == 3) ? (void *)brr : (c == 2) ? (void *)s0 : (void *)s1;
        __sanitizer_cov_store8((uint64_t *)&slot);
        slot = brr;
        vp_disarm();
        got2[c] = vp_obs_equal();
        vp_restore();
    }
    check("an array of pointers to equal records is the same value", got2[0] == 1);
    check("a record that differs, two levels down, is a difference", got2[1] == 0);
    check("the array naming the records in another order is a difference", got2[2] == 0);
    check("a block that points back at itself is compared, and the comparison ends", got2[3] == 1);

    printf("\n[a pointer to the module's own constant, one copy per version]\n");
    /* Each version has its own copy of an ops table. A field the call points at its own
       copy holds a different address in each run, and is the same value when the second
       names the first's counterpart at the same offset. */
    static const int tbl_v[4] = { 1, 2, 3, 4 }, tbl_p[4] = { 1, 2, 3, 4 }, other_p[4] = { 1, 2, 3, 4 };
    vp_module_symbol(tbl_v, sizeof tbl_v, 77, 0);
    vp_module_symbol(tbl_p, sizeof tbl_p, 77, 1);
    vp_module_symbol(other_p, sizeof other_p, 78, 1);
    int got3[3];
    for (int c = 0; c < 3; c++) {
        slot = 0;
        vp_untrack_all();
        vp_track(&slot, sizeof slot);
        vp_reset(); vp_obs_reset(); vp_arm();             /* the candidate */
        __sanitizer_cov_store8((uint64_t *)&slot);
        slot = (void *)(c == 2 ? other_p : tbl_p);
        vp_disarm(); vp_obs_capture(); vp_restore();
        vp_reset(); vp_arm();                             /* the vulnerable version */
        __sanitizer_cov_store8((uint64_t *)&slot);
        slot = (void *)(c == 1 ? tbl_v + 1 : tbl_v);
        vp_disarm();
        got3[c] = vp_obs_equal();
        vp_restore();
    }
    check("each version pointing at its own copy is the same value", got3[0] == 1);
    check("another offset into the copy is a difference", got3[1] == 0);
    check("a different constant is a difference", got3[2] == 0);

    printf("\n[a large write, and a pointer to a zero-byte block]\n");
    /* A window that writes 20000 bytes is observed and compared whole, and a block of zero bytes is found by its start. */
    static unsigned char big[20000];
    int bigeq[2];
    for (int c = 0; c < 2; c++) {
        vp_untrack_all();
        vp_track(big, sizeof big);
        memset(big, 0, sizeof big);
        vp_reset(); vp_obs_reset(); vp_arm();
        vp_cov_memset(big, 7, sizeof big);          /* one bulk write, as a memmove is */
        vp_disarm(); vp_obs_capture();
        int unsound1 = vp_unsound();
        vp_restore();
        vp_reset(); vp_arm();
        vp_cov_memset(big, 7, sizeof big);
        if (c == 1) { __sanitizer_cov_store1(big + 19999); big[19999] = 8; }
        vp_disarm();
        bigeq[c] = !unsound1 && vp_obs_equal();
        vp_restore();
    }
    check("20000 written bytes are observed and compared equal", bigeq[0] == 1);
    check("one byte different among them is a difference", bigeq[1] == 0);
    slot = 0;
    vp_untrack_all();
    vp_track(&slot, sizeof slot);
    vp_reset(); vp_obs_reset(); vp_arm();
    void *z1 = vp_malloc(0);
    __sanitizer_cov_store8((uint64_t *)&slot);
    slot = z1;
    vp_disarm(); vp_obs_capture(); vp_restore();
    vp_reset(); vp_arm();
    void *z2 = vp_malloc(0);
    __sanitizer_cov_store8((uint64_t *)&slot);
    slot = z2;
    vp_disarm();
    int zeq = vp_obs_equal();
    vp_restore();
    check("each version pointing at its own zero-byte block is the same value", zeq == 1 || z1 == 0);

    printf("\n[the module's own globals, one copy per version]\n");
    /* Each version has its own copy of a static, under its own name. A store to one is
       pre-state to undo, not a store outside it; the two versions agree when they leave
       the same bytes in their own copies; and a later run starts from the initial ones. */
    static int g_v, g_p, g_only;
    int eqs[3];
    for (int c = 0; c < 3; c++) {
        g_v = g_p = 7; g_only = 0;
        vp_untrack_all();
        vp_track(target, sizeof target);          /* the whitelist is on, as in sink mode */
        vp_module_global(&g_v, sizeof g_v, 42, 0);
        vp_module_global(&g_p, sizeof g_p, 42, 1);
        vp_module_global(&g_only, sizeof g_only, 43, 1);
        vp_reset(); vp_obs_reset(); vp_arm();          /* the candidate */
        __sanitizer_cov_store4((uint32_t *)&g_p); g_p = 8;
        if (c == 2) { __sanitizer_cov_store4((uint32_t *)&g_only); g_only = 1; }
        vp_disarm(); vp_obs_capture();
        int unsound_p = vp_unsound();
        vp_restore();
        vp_reset(); vp_arm();                          /* the vulnerable version */
        __sanitizer_cov_store4((uint32_t *)&g_v); g_v = (c == 1) ? 9 : 8;
        vp_disarm();
        eqs[c] = vp_obs_equal();
        vp_restore();
        if (c == 0) {
            check("a store to a registered global is not outside the pre-state", unsound_p == 0);
            check("and the restore puts it back", g_v == 7 && g_p == 7);
        }
    }
    check("both versions leaving the same value in their own copy is equal", eqs[0] == 1);
    check("different values in their copies are a difference", eqs[1] == 0);
    check("a global only one version writes, with no copy in the other, is a difference", eqs[2] == 0);
    g_v = 123;
    vp_module_global(&g_v, sizeof g_v, 42, 0);         /* registered again: its initial bytes */
    check("registering again restores what the program started with", g_v == 7);

    printf("\n%s (%d failures)\n", fails ? "FAILURES" : "ALL TESTS PASSED", fails);
    return fails ? 1 : 0;
}
