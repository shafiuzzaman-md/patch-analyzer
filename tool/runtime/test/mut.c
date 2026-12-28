/* mut.c -- code-under-test. Compiled WITH -fsanitize-coverage so its stores are logged.
   Mutates pre-existing heap objects several ways, plus uses window-local stack and
   ephemeral allocation, which the runtime must NOT restore. */
#include "vp_undolog.h"
#include <stddef.h>
#include <stdint.h>

typedef struct { char a; int b; long c; char buf[16]; } obj_t;

/* direct scalar/struct stores into a pre-existing object */
void mut_fields(obj_t *o) { o->a = 0x7f; o->b = 12345; o->c = 987654321L; }

/* overlapping stores to the same address (write twice) */
void mut_overlap(int *p) { *p = 111; *p = 222; *p = 333; }

/* bulk copy into a pre-existing buffer (via the interposed hook) */
void mut_memcpy(obj_t *o, const char *src) { vp_memcpy(o->buf, src, 16); }

/* heavy window-local stack use + a pre-existing store: exercises the stack filter.
   If window stack were logged and restored, restore() would clobber its own frame. */
long mut_stack_heavy(obj_t *o) {
    volatile long scratch[64];
    for (int i = 0; i < 64; i++) scratch[i] = (long)i * 3 + 1;
    long s = 0; for (int i = 0; i < 64; i++) s += scratch[i];
    o->c = s;                 /* the one pre-existing store that must be undone */
    return s;
}

/* ephemeral allocation inside the window: its stores must not be logged/restored,
   while the pre-existing store must be. */
void mut_ephemeral(obj_t *o) {
    int *tmp = (int *)vp_malloc(64 * sizeof(int));
    for (int i = 0; i < 64; i++) tmp[i] = i;   /* ephemeral writes: skipped */
    o->b = tmp[10] + tmp[20];                  /* pre-existing store: logged */
    /* tmp intentionally leaked; discarded at restore */
}

/* deferred free of a pre-existing block: still valid during the window */
int mut_defer_free(char *preexisting) {
    int v = preexisting[0];      /* read it */
    vp_free(preexisting);        /* pre-existing => deferred, still valid */
    int w = preexisting[0];      /* still readable */
    return v + w;
}

/* trip the log-overflow soundness flag: many distinct pre-existing stores */
void mut_overflow(char *big, int n) { for (int i = 0; i < n; i++) big[i] = (char)(i & 0x7f); }
