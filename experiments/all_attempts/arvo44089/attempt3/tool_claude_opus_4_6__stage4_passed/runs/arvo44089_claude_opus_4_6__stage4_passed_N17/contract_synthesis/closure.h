/* closure.h */
#include <stdint.h>
#include <stdlib.h>

struct plist_data_s;
typedef struct plist_data_s *plist_data_t;

static plist_data_t plist_new_plist_data(void)
{
    return (plist_data_t)calloc(1, 64);
}

static void *plist_new_node(plist_data_t data)
{
    (void)data;
    return malloc(1);
}

static void *plist_new_bool(uint8_t val)
{
    (void)val;
    return malloc(1);
}

static void *plist_new_uint(uint64_t val)
{
    (void)val;
    return malloc(1);
}

static void *plist_new_real(double val)
{
    (void)val;
    return malloc(1);
}
