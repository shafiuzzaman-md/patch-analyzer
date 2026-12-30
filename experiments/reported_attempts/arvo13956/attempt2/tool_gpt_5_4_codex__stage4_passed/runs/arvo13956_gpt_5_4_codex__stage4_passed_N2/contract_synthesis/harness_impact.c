/* harness.c */
#include "vp_harness.h"
#include <string.h>
#include <stdlib.h>
#include <stdint.h>

const char * str_table_entry(const char * a_str_table_base, const char * a_str_table_limit, int a_index);

#ifndef VP_N
#define VP_N 2
#endif
#define VP_INPUT_LAYOUT VP_INPUT_OWN

static const unsigned char vp_obj_bytes[130] = {
    0x7f, 0x45, 0x4c, 0x46, 0x02, 0x02, 0x00, 0x00, 0x00, 0x03, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
    0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x82, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
    0x20, 0xff, 0xff, 0xff, 0x20, 0xff, 0xff, 0x20, 0x20, 0x20, 0x20, 0x20, 0x00, 0x02, 0x00, 0x00,
    0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x00, 0x00, 0x00, 0x02, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
    0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x20, 0x20,
    0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
    0x20, 0x20,
};

static void *vp_a0;
static void *vp_a1;
static void *vp_a2;

/* vp_poc: 8200 */

/* VP_RANGE_PLAN
 * index (argument 2): values=any; source=elf.c:316, elf.c:318, elf.c:320 (elf.c:316 binds `sym` to sym_table,
 *   elf.c:318 advances it through the symbol array with `sym++`, and elf.c:320 passes `sym->name` -- a 32-bit
 *   field read directly out of the mapped elf64_sym_t with nothing bounding it before the call into
 *   str_table_entry -- as the index argument; on the PoC's own raw value (quotient 0) this harness keeps the
 *   carved 8519680 exactly (C1); for the other raw values of the same 2-byte input it lets index vary small, so
 *   KLEE can reach the lines that only run when str_entry stays inside the string table)
 */

void vp_harness_setup(void)
{
    /* the engine's object (vp_sink_object), filled with the carve */
    unsigned char *vp_obj = (unsigned char *)vp_sink_object();
    memcpy(vp_obj, vp_obj_bytes, 130);
    /* the deciding bytes: symbolic, copied where F reads them */
    unsigned char *vp_in = (unsigned char *)vp_input();
    /* leaves: input byte k is the k-th deciding byte, dealt low-order first */
    unsigned long vp_raw = 0;
    if (vp_input_size() > 0) ((unsigned char *)&vp_raw)[0] = vp_in[0];
    if (vp_input_size() > 1) ((unsigned char *)&vp_raw)[1] = vp_in[1];
    /* the arguments the call reads */
    { long vp_po = (long)(vp_raw % 131UL);
      vp_a0 = (void *)((char *)vp_obj + vp_po); }
    vp_a1 = (void *)((char *)vp_obj + 130);
    { unsigned long vp_q = vp_raw / 131UL;
      int32_t vp_idx = (vp_q == 0UL) ? 8519680 : (int32_t)(vp_q % 8UL);
      vp_a2 = (void *)(intptr_t)vp_idx; }
    /* vp_impact_begin: contract C_p, the candidate's own symbolic locations */
    {
    static unsigned char vp_imp[1];
    vp_make_symbolic(vp_imp, sizeof vp_imp, "vp_impact");
    { unsigned char vp_z = vp_imp[0]; klee_assume(vp_z <= 1); /* vp_domain_rule: null or captured */
      if (vp_z) vp_a1 = (void *)0; }
    }
    /* vp_impact_end */
}

int vp_harness_call(void)
{
    return (int)(intptr_t)(str_table_entry((const char *)vp_a0, (const char *)vp_a1, (int)(uintptr_t)vp_a2));
}
