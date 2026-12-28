/* closure.h */
#include <stdlib.h>
#include <stdint.h>
#include "plist.h"

/* VP_STUB_PLAN
 * plist_new_plist_data: influences=functionality; preserves=alloc; constraint=none; writes=nothing parse_primitive reads later; how=callocs a fresh struct plist_data_s, zero-filled.
 * plist_new_node: influences=functionality; preserves=alloc; constraint=none; writes=nothing parse_primitive reads later; how=callocs a fresh object of the size a plist_t node needs.
 * plist_new_bool: influences=functionality; preserves=alloc; constraint=none; writes=nothing parse_primitive reads later; how=callocs a fresh plist_t node.
 * plist_new_uint: influences=functionality; preserves=alloc; constraint=none; writes=nothing parse_primitive reads later; how=callocs a fresh plist_t node.
 * plist_new_real: influences=functionality; preserves=alloc; constraint=none; writes=nothing parse_primitive reads later; how=callocs a fresh plist_t node.
 */
plist_data_t plist_new_plist_data(void)
{
    return (plist_data_t)calloc(1, sizeof(struct plist_data_s));
}

plist_t plist_new_node(plist_data_t data)
{
    (void)data;
    return (plist_t)calloc(1, sizeof(struct plist_data_s));
}

plist_t plist_new_bool(uint8_t val)
{
    (void)val;
    return (plist_t)calloc(1, sizeof(struct plist_data_s));
}

plist_t plist_new_uint(uint64_t val)
{
    (void)val;
    return (plist_t)calloc(1, sizeof(struct plist_data_s));
}

plist_t plist_new_real(double val)
{
    (void)val;
    return (plist_t)calloc(1, sizeof(struct plist_data_s));
}
