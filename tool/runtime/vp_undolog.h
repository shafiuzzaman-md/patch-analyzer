/* Checkpoint and restore around one measured call.
 *
 *   vp_reset(); vp_arm();  run the variant;  vp_disarm();  read;  vp_restore();
 *
 * Build this without -fsanitize-coverage, or its own stores recurse into the
 * callbacks; build the code under test with it.
 */
#ifndef VP_UNDOLOG_H
#define VP_UNDOLOG_H
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Registering a pre-state switches from the stack watermark to a whitelist: only
 * registered bytes are logged, anything else sets the soundness flag. Symbolic
 * execution needs this, since KLEE's addresses make the watermark meaningless. */
void vp_track(const void *p, size_t n);
/* the module's own globals, registered by the engine (probes.register_module_globals) */
void vp_module_global(const void *p, size_t n, uint32_t key, int variant);
void vp_module_symbol(const void *p, size_t n, uint32_t key, int variant);
/* The module's own storage of a registered global, by its key (probes.global_key), for a variant or the running
 * one; the carved pre-state of such a global written into each variant's storage (the harness, materialize.py) */
void *vp_module_storage(uint32_t key, int variant, size_t n, int ro_ok);
void *vp_module_storage_cur(uint32_t key, size_t n, int ro_ok);
int   vp_bind_global(uint32_t key, const void *bytes, size_t n);
void vp_module_globals_vul(void);
void vp_module_globals_patched(void);
void vp_untrack_all(void);
int  vp_tracked(const void *p);
int  vp_ret_pair(const void *rp, const void *rv);   /* the return values by the memory words' block pairing */       /* nonzero if p is NULL or lies in the registered pre-state */
int  vp_ret_pointee(const void *rp, const void *rv, int *kind);   /* Pointers the pairing does not cover, by their pointees in known blocks; kind 1 same, 2 differ, 3 NULL beside a block, 4 unknown */
#ifdef VP_SINK_OBJECT
/* Engine only. A range that survives vp_untrack_all, so the harness cannot
 * unregister the engine's own object and turn its overruns into unsound stores. */
void vp__pin(const void *p, size_t n);
void vp__pin_clear(void);
/* Engine only. F's call of a program allocator, rewritten before the escape analysis reads the module
 * (probes.bind_target_sized): the seq-th call returns the engine's object, head bytes in. */
void *vp_target_sized(size_t size, int head, int tail, int seq);
#endif

/* ENGINE ONLY. Memory a frame inside the window owns: placed after every alloca
 * of the instrumented module (and of the harness) by probes.splice_frame_locals,
 * so a store the log sees through a harness callback's pointer to such memory is
 * recognised as window-born and neither logged nor reported. Inert outside a
 * window. */
void vp_frame_local(const void *p, size_t n);

/* Window control. */
void vp_arm(void);      /* start logging pre-existing-memory stores; capture stack watermark */
void vp_disarm(void);   /* stop logging */
void vp_restore(void);  /* replay the log backwards; run deferred frees */
void vp_reset(void);    /* clear log, ephemeral set, deferred frees, soundness flag */

/* The window's whole write set, read off the log. Capture after vp_disarm and
 * before vp_restore. */
void     vp_obs_reset(void);
void     vp_obs_capture(void);
int      vp_obs_equal(void);
uint32_t vp_obs_size(void);
void     vp_call_event(int id);     /* a call leaving the module, placed by the IR rewrite */
uint32_t vp_obs_calls(void);        /* how many the captured window made */

/* The cut (common/cut.py): a snapshot at the candidate's first cut point, compared at the
 * vulnerable version's; see vp_undolog.c. */
void vp_cut_reset(void);
void vp_cut_local(int variant, int k, const void *p, uint64_t n);
void vp_cut_p(int id);
int  vp_cut_v(int id);
void vp_cut_off(void);
int  vp_cut_taken(void);
int  vp_cut_held(void);
int  vp_cut_differ(void);
int  vp_cut_eq(void);
int  vp_cut_viol(void);
void vp__cut_access(uintptr_t a, uint64_t n);
void vp__cut_violation(void);

/* How many entries the undo log holds: one per concrete address written, one per store through a
 * symbolic address. */
uint32_t vp_log_size(void);

/* Nonzero when the window did something the log cannot undo, so no verdict. */
int         vp_unsound(void);
const char *vp_unsound_reason(void);

/* Bulk memory, reached through the vp_cov_* wrappers the IR rewrite points the
 * intrinsics at; a direct libc call is an external call, reported as one. */
void *vp_memcpy(void *dst, const void *src, size_t n);
void *vp_memmove(void *dst, const void *src, size_t n);
void *vp_memset(void *dst, int c, size_t n);
void *vp_malloc(size_t n);            /* allocation inside a window => ephemeral */
void *vp_calloc(size_t nmemb, size_t sz);
void *vp_realloc(void *p, size_t n);
void  vp_free(void *p);               /* pre-existing block => deferred; ephemeral => freed now */

/* Where the IR rewrite points llvm.memcpy and friends. */
void vp_cov_memcpy(void *d, const void *s, size_t n);
void vp_cov_memmove(void *d, const void *s, size_t n);
void vp_cov_memset(void *d, unsigned char c, size_t n);

/* The sanitizer-coverage callbacks the instrumented variant TU calls. */
void __sanitizer_cov_trace_pc(void);
void __sanitizer_cov_store1(uint8_t  *addr);
void __sanitizer_cov_store2(uint16_t *addr);
void __sanitizer_cov_store4(uint32_t *addr);
void __sanitizer_cov_store8(uint64_t *addr);
void __sanitizer_cov_store16(void *addr);

#ifdef __cplusplus
}
#endif
#endif /* VP_UNDOLOG_H */
