/* vp_harness.h -- everything the harness is allowed to use, and nothing else.
 *
 * The harness is written by the agent or by hand. It says what the function under test is
 * called with, which memory exists before the call, and where the object it reads
 * is supposed to end. It calls the function ONCE, by its ordinary name.
 *
 * It does not run the patch, compare anything, or decide anything. The name it
 * calls is defined by the engine, for both the specification and the differential run.
 *
 * The harness must define exactly these two functions:
 *
 *   void vp_harness_setup(void)
 *       Create the symbolic pre-state. Register every pre-existing object the
 *       call may write with vp_track. Declare the bound with vp_bound_set. Called
 *       once, before anything else.
 *
 *   int vp_harness_call(void)
 *       Call the function under test exactly once, with the arguments prepared by
 *       setup, and return what it returned.
 *
 * Anything else in the file is the harness's own business: globals, stubs for
 * externals, helper functions.
 */
#ifndef VP_HARNESS_H
#define VP_HARNESS_H

#include <stddef.h>
#include <stdint.h>
#include <klee/klee.h>

/* What the harness must define. */
void vp_harness_setup(void);
int  vp_harness_call(void);

/* Register a pre-existing object, so a write into it can be undone between the
 * two calls. Anything written that was never registered stops the run rather
 * than being quietly ignored. */
void vp_track(const void *p, size_t n);
void vp_untrack_all(void);

/* Declare where the object the function reads is supposed to end. The first
 * argument is its base and the second is one past its last valid byte, which is
 * the bound expression itself, written out. A read at or past it is a violation
 * whether or not the allocation happens to continue.
 *
 * Under VP_SINK_OBJECT=1 the engine declares this itself, on the object and at the
 * size the report gives, so a harness need not call it. One that does must declare
 * the same thing; a different base or a longer span is refused. */
void vp_bound_set(const void *base, const void *end);

/* The object the report says the access went past, when the engine runs with
 * VP_SINK_OBJECT=1. The engine owns this memory, sizes it as the report sizes it,
 * gives it live bytes before and past it, and declares the bound on it itself. Call
 * it exactly once in setup and wire the pointer into the pre-state exactly as the
 * function expects to find the object (an argument, a struct field, whatever the
 * real program does). Nothing else may live inside it. Without the flag it is not
 * available. */
void *vp_sink_object(void);

/* The end of the object p points into (one past its last byte), or 0 where no object is known: the engine's
 * object or a tracked region. The bound beside a pointer and its length (vp_pair_bound) reads it. */
__attribute__((weak)) unsigned long vp_object_end(const void *p);

/* The size the running version asked for the object, from a harness stand-in for the
 * allocator that returns vp_sink_object(): the bound is then that version's own, so a
 * fix that allocates more is judged against what it allocated. At most the object's
 * size plus its redzone. Optional; without it the bound is the report's size. */
void vp_sink_request(size_t n);

/* ENGINE-WRITTEN harnesses only (differential_analysis/own_harness.py): the candidate's own
 * object size, from its own PoC run, called before vp_sink_object(). The allocation holds the
 * larger of the two sizes; the vulnerable version's accesses are checked against the object's
 * size and the candidate's against its own. */
void vp_sink_own_extent(size_t n);
/* ENGINE-WRITTEN harnesses only (contract_synthesis/materialize.py replay): a replayed reallocation of the object
 * p, kept in place and bounded at its new size n. Returns 1 done, 0 when p is not the object, -1 for a size it
 * cannot hold there (natively anything past its size: a guard page may follow it), where the replay moves it.
 * Weak, so a native build without the runtime moves it too. */
int vp_sink_resize(void *p, size_t n) __attribute__((weak));
/* ENGINE-WRITTEN harnesses only: the candidate's own view differs from the shared pre-state or call
 * results, which counts as the candidate's change being reached on the path. */
void vp_own_view_differs(void);

/* The object's extent is n bytes, n possibly symbolic (a function of the input), for both
 * versions: M is checked against the object plus n. The allocation backs the configured size
 * (the cap); an access inside the extent but past it is not explored. Call after
 * vp_sink_object() and vp_input(). Optional; without it the extent is the configured size. */
void vp_sink_extent(size_t n);

/* The bytes the function reads: the input, and the object a count is a count of.
 * Symbolic already, vp_input_size() of them, guarded either side. Where the object
 * the report named is also what the function reads, this is that object and the two
 * calls return the same pointer; where it is not, this is memory of its own and the
 * sink object starts out as the caller left it, zeroed. Wire it in the way the
 * program feeds the function its bytes, which may be through a callee the harness
 * stands in for. Call vp_sink_object() first: the object takes the guarded place,
 * and a setup that asks for the input first is refused rather than measured. */
void  *vp_input(void);
size_t vp_input_size(void);
/* The domain is bounded at the access: an access past the sink object's redzone excludes the
 * input from the domain (counted), rather than reading memory no object holds. */
void vp_dynamic_bound(void);

/* Where the declared input lives, stated by the harness and read by the engine:
 *
 *   #define VP_INPUT_LAYOUT VP_INPUT_PREFIX    the object's first VP_N bytes (the default)
 *   #define VP_INPUT_LAYOUT VP_INPUT_OWN       memory of its own, apart from the object
 *
 * vp_input() returns the input in either layout. An input longer than the object is
 * always its own memory, and a harness that declares VP_INPUT_PREFIX then is refused. */
#define VP_INPUT_PREFIX 0
#define VP_INPUT_OWN    1

/* The program's own function `name`, for a function pointer in the pre-state: the module's
 * definition, never a stand-in, or null where the module does not define it. `key` is the
 * CRC-32 of the name. */
void *vp_program_function(unsigned key, const char *name);

/* A size the PoC run computed (a carved value) that is too large for the solver, bounded. One
 * scalar t per contract: the harness defines VP_BOUND_REAL, the t at which every bounded size has
 * its PoC value, and declares each size with that value and its growth per unit of t,
 *     value(t) = real - per_t * (VP_BOUND_REAL - t),
 * using the result wherever it writes or replays that size. Built without VP_BOUND_T (every
 * native validation, the real-size model) it returns real; the engine builds at a bound t with
 * -DVP_BOUND_T=t. The name "target" is the target object's size, which the engine allocates
 * (VP_S at t). The arguments are integer literals. Optionally `vp_bound_t: <t>` in a comment
 * names the t to explore at. */
size_t vp_bounded_at(const char *name, size_t real, size_t per_t, size_t value);
#ifdef VP_BOUND_T
#define vp_bounded(name, real, per_t) vp_bounded_at((name), (real), (per_t), \
        (size_t)(real) - (size_t)(per_t) * (size_t)((VP_BOUND_REAL) - (VP_BOUND_T)))
#else
#define vp_bounded(name, real, per_t) vp_bounded_at((name), (real), (per_t), (size_t)(real))
#endif

/* The engine's own record of what the harness made symbolic: under the zero-slack
 * domain everything in the input's object outside [base, end) is pinned to zero,
 * so a harness need not do it. Write klee_make_symbolic as usual. */
void vp_make_symbolic(void *p, size_t n, const char *name);
#define klee_make_symbolic(p, n, name) vp_make_symbolic((p), (n), (name))

/* ENGINE-CHECKED stubs on the candidate side (differential_analysis/own_edit.py): the havoc runtime
 * (runtime/vp_havoc.c under KLEE; runtime/vp_g2_native.c natively, the candidate's recorded results) and
 * a narrowing assumed under KLEE only after it held on every recorded result. */
void vp_hv_begin(int key);
uint64_t vp_hv_word(int slot);
void vp_hv_out(int slot, void *p, uint64_t size, const uint64_t *ptrs, int nptrs);
int vp_g2_symbolic(void);
void vp_g2_assume(uintptr_t c);
void vp_g2_native(unsigned long long v);

#endif /* VP_HARNESS_H */
