/* Standalone driver for SymRadar runs: reads the PoC file into a buffer of exactly its size and calls the harness once, as libFuzzer does. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
__attribute__((weak)) int LLVMFuzzerInitialize(int *argc, char ***argv) { (void)argc; (void)argv; return 0; }
#ifdef UK_LOG_STDERR
extern int log_stderr; /* kamailio: log to stderr, as its -E option does (KLEE has no socket model for syslog) */
#endif
int main(int argc, char **argv) {
#ifdef UK_LOG_STDERR
  log_stderr = 1;
#endif
  if (argc < 2) return 2;
  FILE *f = fopen(argv[1], "rb");
  if (!f) return 2;
  fseek(f, 0, SEEK_END);
  long n = ftell(f);
  fseek(f, 0, SEEK_SET);
  uint8_t *buf = (uint8_t *)malloc((size_t)n);
  if (!buf || fread(buf, 1, (size_t)n, f) != (size_t)n) return 2;
  fclose(f);
  LLVMFuzzerInitialize(&argc, &argv);
  LLVMFuzzerTestOneInput(buf, (size_t)n);
  free(buf);
  return 0;
}
