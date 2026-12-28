/* test_undolog.c -- native harness. Compiled WITHOUT coverage. */
#include "vp_undolog.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct { char a; int b; long c; char buf[16]; } obj_t;
void mut_fields(obj_t *);
void mut_overlap(int *);
void mut_memcpy(obj_t *, const char *);
long mut_stack_heavy(obj_t *);
void mut_ephemeral(obj_t *);
int  mut_defer_free(char *);
void mut_overflow(char *, int);

static int fails = 0;
#define CHECK(cond, msg) do { if (!(cond)) { printf("  FAIL: %s\n", msg); fails++; } \
                              else printf("  ok:   %s\n", msg); } while (0)

/* run one window: snapshot obj, arm, mutate, disarm, restore, compare */
static void round_trip(const char *name, obj_t *o, void (*mut)(obj_t *)) {
    obj_t snap; memcpy(&snap, o, sizeof snap);
    vp_reset(); vp_arm();
    mut(o);
    vp_disarm(); vp_restore();
    printf("[%s]\n", name);
    CHECK(memcmp(&snap, o, sizeof snap) == 0, "memory restored bit-for-bit");
    CHECK(vp_unsound() == 0, "sound");
}

static void w_overlap(obj_t *o) { mut_overlap(&o->b); }
static void w_stack(obj_t *o)   { (void)mut_stack_heavy(o); }
static void w_eph(obj_t *o)     { mut_ephemeral(o); }
static void w_memcpy(obj_t *o)  { mut_memcpy(o, "ABCDEFGHIJKLMNOP"); }

int main(void) {
    obj_t *o = malloc(sizeof *o);
    memset(o, 0, sizeof *o); o->a = 1; o->b = 2; o->c = 3;
    memcpy(o->buf, "................", 16);

    round_trip("direct field stores", o, mut_fields);
    round_trip("overlapping stores",  o, w_overlap);
    round_trip("bulk memcpy hole",    o, w_memcpy);
    round_trip("heavy window stack",  o, w_stack);
    round_trip("ephemeral allocation",o, w_eph);

    /* deferred free: pre-existing block survives the window, freed at restore */
    printf("[deferred free]\n");
    char *pre = malloc(8); pre[0] = 42;
    vp_reset(); vp_arm();
    int r = mut_defer_free(pre);
    vp_disarm();
    CHECK(r == 84, "pre-existing block still valid inside window (read twice)");
    vp_restore();  /* runs the deferred free; must not crash */
    CHECK(vp_unsound() == 0, "sound after deferred free");

    /* overflow: trip the soundness flag (runtime built with small VP_LOG_CAP) */
    printf("[log overflow -> unsound]\n");
    char *big = malloc(4096);
    vp_reset(); vp_arm();
    mut_overflow(big, 4096);
    vp_disarm();
    CHECK(vp_unsound() == 1, "overflow set the unsound flag");

    /* Bulk writes are logged eight bytes an entry. 768 bytes copied byte by byte
       would need 768 of the 512 entries this build has; in runs they need 96. */
    printf("[bulk memory logged in runs]\n");
    static unsigned char bulk[768], src[256];
    for (int i = 0; i < 768; i++) bulk[i] = (unsigned char)i;
    memset(src, 0xAB, sizeof src);
    unsigned char snap[768]; memcpy(snap, bulk, sizeof bulk);
    vp_reset(); vp_arm();
    vp_memcpy(bulk, src, 256); vp_memmove(bulk + 256, src, 256); vp_memset(bulk + 512, 0xCD, 256);
    vp_disarm();
    CHECK(vp_unsound() == 0, "three 256-byte writes fit a 512-entry log");
    vp_restore();
    CHECK(memcmp(snap, bulk, sizeof bulk) == 0, "and restore bit-for-bit");

    /* The calls a window makes that leave the module are compared in sequence. */
    printf("[calls leaving the module are part of the observation]\n");
    vp_reset(); vp_obs_reset(); vp_arm(); vp_call_event(7); vp_call_event(9); vp_disarm(); vp_obs_capture(); vp_restore();
    CHECK(vp_obs_calls() == 2, "two calls captured");
    vp_reset(); vp_arm(); vp_call_event(7); vp_call_event(9); vp_disarm();
    CHECK(vp_obs_equal() == 1, "the same calls in the same order compare equal");
    vp_restore();
    vp_reset(); vp_arm(); vp_call_event(9); vp_call_event(7); vp_disarm();
    CHECK(vp_obs_equal() == 0, "the same calls in another order differ");
    vp_restore();
    vp_reset(); vp_arm(); vp_call_event(7); vp_disarm();
    CHECK(vp_obs_equal() == 0, "a dropped call differs");
    vp_restore();
    vp_reset(); vp_arm();
    { int i; for (i = 0; i < (1 << 21) && !vp_unsound(); i++) vp_call_event(1);   /* the log grows to its cap first */
      CHECK(vp_unsound() == 1 && strstr(vp_unsound_reason(), "call log") != NULL,
            "a full call log marks the run unsound"); }
    vp_disarm(); vp_restore();

    /* A frame-local table that fills is a refusal, not a silent gap. */
    printf("[frame-local table overflow]\n");
    vp_reset(); vp_arm();
    { static char fl[1 << 15]; int i;                       /* distinct ranges: a repeated one is registered once */
      for (i = 0; i < (1 << 15) && !vp_unsound(); i++) vp_frame_local(fl + i, 1);
      CHECK(vp_unsound() == 1 && strstr(vp_unsound_reason(), "frame") != NULL,
            "a full frame-local table marks the run unsound"); }
    vp_disarm(); vp_restore();
    CHECK(vp_unsound_reason() != NULL, "unsound reason recorded");
    vp_restore(); free(big); free(o);

    printf("\n%s (%d failure%s)\n", fails ? "TESTS FAILED" : "ALL TESTS PASSED",
           fails, fails == 1 ? "" : "s");
    return fails ? 1 : 0;
}
