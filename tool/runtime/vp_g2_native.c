/* vp_g2_native.c -- the havoc stubs of a candidate's agent-edited own harness (own_edit.py), natively.
 * Under KLEE their outputs are symbolic values (vp_havoc.c); in the native PoC replay (C4) the k-th
 * call of a stub returns the k-th result the candidate's own PoC run recorded (the harness's tool text,
 * vp_g2_native_rec), zero past them, and writes nothing through its pointers. Linked into the native
 * replay only when the harness calls vp_hv_ (contract._build_replay_sink). */
#include <stdint.h>
#include <stddef.h>

int vp_g2_native_rec(int key, unsigned h, unsigned long long *v);

#define VP_G2_KEYS 4096
static unsigned vp__g2_count[VP_G2_KEYS];
static int vp__g2_key = -1;
static unsigned vp__g2_h;
unsigned vp_g2_past_native;                 /* stub calls with no recorded result */
static int vp__g2_wit_set;
static unsigned long long vp__g2_wit;

/* the agent's value for this call where the candidate's run recorded none: the native replay's only */
void vp_g2_native(unsigned long long v) { vp__g2_wit = v; vp__g2_wit_set = 1; }

void vp_hv_begin(int key) {
    vp__g2_key = key;
    vp__g2_wit_set = 0;
    vp__g2_h = (key >= 0 && key < VP_G2_KEYS) ? vp__g2_count[key]++ : 0;
}

uint64_t vp_hv_word(int slot) {
    unsigned long long v = 0;
    if (slot == 0 && vp_g2_native_rec(vp__g2_key, vp__g2_h, &v)) return v;
    vp_g2_past_native++;
    if (slot == 0 && vp__g2_wit_set) { vp__g2_wit_set = 0; return vp__g2_wit; }
    return 0;
}

void vp_hv_out(int slot, void *p, uint64_t size, const uint64_t *ptrs, int nptrs) {
    (void)slot; (void)p; (void)size; (void)ptrs; (void)nptrs;
}
