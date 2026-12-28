/* closure.h */
#include <stdint.h>
#include <stdlib.h>
#include "plist.h"

plist_data_t plist_new_plist_data(void)
{
    return (plist_data_t)calloc(1, sizeof(struct plist_data_s));
}

plist_t plist_new_node(plist_data_t data)
{
    (void)data;
    return malloc(1);
}

plist_t plist_new_bool(uint8_t val)
{
    (void)val;
    return malloc(1);
}

plist_t plist_new_uint(uint64_t val)
{
    (void)val;
    return malloc(1);
}

plist_t plist_new_real(double val)
{
    (void)val;
    return malloc(1);
}
