/* Version 8 environment models, added to models.c. Concrete, single-threaded.
   socketpair: each direction is a file, so the engine's own file model serves read(); data sent before shutdown(SHUT_WR)
   is followed by end of file, as on a real pair. What the program sends back is accepted and dropped. */
#include <fcntl.h>
#include <poll.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
#include <errno.h>
char etext[1], edata[1];   /* linker symbols; mruby tests whether a pointer lies between them */
static int uk_rd = -1, uk_wr = -1;
int uk_socketpair(int d, int t, int p, int fds[2]) {
  (void)d; (void)t; (void)p;
  uk_wr = open("/tmp/uk_sock", O_WRONLY | O_CREAT | O_TRUNC, 0600);
  uk_rd = open("/tmp/uk_sock", O_RDONLY);
  if (uk_wr < 0 || uk_rd < 0) return -1;
  fds[0] = uk_rd; fds[1] = uk_wr; return 0;
}
ssize_t uk_send(int fd, const void *b, size_t n, int fl) { (void)fl; return fd == uk_wr ? write(fd, b, n) : (ssize_t)n; }
ssize_t uk_recv(int fd, void *b, size_t n, int fl) {
  ssize_t r = read(fd, b, n);
  if ((fl & MSG_PEEK) && r > 0) lseek(fd, -r, SEEK_CUR);
  return r;
}
int uk_shutdown(int fd, int how) { (void)fd; (void)how; return 0; }
int uk_getsockopt(int fd, int l, int o, void *v, socklen_t *n) { (void)fd; (void)l; (void)o; if (v && n && *n >= sizeof(int)) *(int *)v = 0; return 0; }
int uk_setsockopt(int fd, int l, int o, const void *v, socklen_t n) { (void)fd; (void)l; (void)o; (void)v; (void)n; return 0; }
int uk_poll(struct pollfd *f, nfds_t n, int t) {
  int r = 0; (void)t;
  for (nfds_t i = 0; i < n; i++) { f[i].revents = f[i].fd < 0 ? 0 : (f[i].events & (POLLIN | POLLOUT)); r += f[i].revents != 0; }
  return r;
}
int setrlimit(__rlimit_resource_t r, const struct rlimit *l) { (void)r; (void)l; return 0; }
/* The engine's malloc returns blocks of exactly the requested size. */
size_t klee_get_obj_size(void *);
size_t malloc_usable_size(void *p) { return p ? klee_get_obj_size(p) : 0; }
/* libcurl is present only as a binary, and its results are structures in memory the engine cannot read. Initialization fails,
   so htslib disables its network backend, which a local input does not use. */
int curl_global_init(long flags) { (void)flags; return 2; }
const char *curl_easy_strerror(int e) { (void)e; return "libcurl not modeled"; }
/* Used only for tasks whose reported run reads heap memory it never wrote: AddressSanitizer fills the first 4096 bytes of a
   new block with 0xbe and leaves the rest of a large fresh block zero, and the reported execution depends on these values. */
#include <stdlib.h>
void *uk_malloc(size_t n) {
  unsigned char *p = calloc(1, n);
  if (p) for (size_t i = 0; i < n && i < 4096; i++) p[i] = 0xbe;
  return p;
}
/* The three GDAL helpers that mapserver's fuzz harness calls itself; GDAL is present only as a binary. */
#include <stdarg.h>
#include <stdio.h>
const char *CPLGenerateTempFilename(const char *s) { (void)s; return "/tmp/uk_map"; }
const char *CPLSPrintf(const char *f, ...) {
  static char b[8000]; va_list a;
  va_start(a, f); vsnprintf(b, sizeof b, f, a); va_end(a);
  return b;
}
int VSIUnlink(const char *f) { return unlink(f); }
const char *CPLGetConfigOption(const char *k, const char *d) { (void)k; return d; }
/* libjpeg-turbo's processor test is an assembly file; no processor feature, so the C routines run. */
unsigned int jpeg_simd_cpu_support(void) { return 0; }
unsigned int jsimd_cpu_support(void) { return 0; }

/* CUPS printer descriptions: the PPD variable is unset, so Ghostscript passes a null name and the library returns null (cups/ppd.c, ppd-attr.c). */
void *ppdOpenFile(const char *name) { if (name) abort(); return 0; }
void *ppdFindAttr(void *ppd, const char *name, const char *spec) { if (ppd) abort(); return 0; }
