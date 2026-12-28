/* Environment models linked into every SymRadar run (klee_flags --link-llvm-lib).
   memalign: used by uclibc's posix_memalign, served by KLEE's malloc (alignment not modeled).
   pthread synchronization and thread-local keys, single-threaded: KLEE's uclibc has no pthreads, and the PoC runs in one thread.
   pthread_create is not modeled, so a program that starts a thread still fails visibly. */
#include <stddef.h>
void *malloc(size_t size);
void *memalign(size_t alignment, size_t size) { (void)alignment; return malloc(size); }

typedef unsigned int uk_key_t;
static void *uk_tls[256];
static unsigned int uk_nkeys;

int pthread_mutex_init(void *m, const void *a) { (void)m; (void)a; return 0; }
int pthread_mutex_destroy(void *m) { (void)m; return 0; }
int pthread_mutex_lock(void *m) { (void)m; return 0; }
int pthread_mutex_trylock(void *m) { (void)m; return 0; }
int pthread_mutex_unlock(void *m) { (void)m; return 0; }
int pthread_mutexattr_init(void *a) { (void)a; return 0; }
int pthread_mutexattr_destroy(void *a) { (void)a; return 0; }
int pthread_mutexattr_settype(void *a, int t) { (void)a; (void)t; return 0; }
int pthread_mutexattr_setpshared(void *a, int p) { (void)a; (void)p; return 0; }
int pthread_cond_init(void *c, const void *a) { (void)c; (void)a; return 0; }
int pthread_cond_destroy(void *c) { (void)c; return 0; }
int pthread_cond_signal(void *c) { (void)c; return 0; }
int pthread_cond_broadcast(void *c) { (void)c; return 0; }
int pthread_cond_wait(void *c, void *m) { (void)c; (void)m; return 0; }
int pthread_cond_timedwait(void *c, void *m, const void *t) { (void)c; (void)m; (void)t; return 0; }
int pthread_condattr_init(void *a) { (void)a; return 0; }
int pthread_condattr_destroy(void *a) { (void)a; return 0; }
int pthread_rwlock_init(void *l, const void *a) { (void)l; (void)a; return 0; }
int pthread_rwlock_destroy(void *l) { (void)l; return 0; }
int pthread_rwlock_rdlock(void *l) { (void)l; return 0; }
int pthread_rwlock_wrlock(void *l) { (void)l; return 0; }
int pthread_rwlock_unlock(void *l) { (void)l; return 0; }
int pthread_rwlockattr_init(void *a) { (void)a; return 0; }
int pthread_rwlockattr_destroy(void *a) { (void)a; return 0; }
int pthread_rwlockattr_setpshared(void *a, int p) { (void)a; (void)p; return 0; }
int pthread_once(int *once, void (*init)(void)) { if (*once == 0) { *once = 1; init(); } return 0; }
unsigned long pthread_self(void) { return 1; }
int pthread_equal(unsigned long a, unsigned long b) { return a == b; }
int pthread_key_create(uk_key_t *key, void (*destructor)(void *)) {
  (void)destructor;
  if (uk_nkeys >= 256) return 11;
  *key = uk_nkeys++; uk_tls[*key] = 0; return 0;
}
int pthread_key_delete(uk_key_t key) { (void)key; return 0; }
void *pthread_getspecific(uk_key_t key) { return key < 256 ? uk_tls[key] : 0; }
int pthread_setspecific(uk_key_t key, const void *v) { if (key >= 256) return 22; uk_tls[key] = (void *)v; return 0; }
int sem_init(void *s, int pshared, unsigned int v) { (void)s; (void)pshared; (void)v; return 0; }
int sem_destroy(void *s) { (void)s; return 0; }
int sem_wait(void *s) { (void)s; return 0; }
int sem_trywait(void *s) { (void)s; return 0; }
int sem_post(void *s) { (void)s; return 0; }
