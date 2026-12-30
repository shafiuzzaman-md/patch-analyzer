/* closure.h */
/* closure.h: what the module needs from the program, the agent's to supply */
#include <stdlib.h>
#include "plist.h"

plist_data_t plist_new_plist_data(void)
{
    return (plist_data_t)calloc(sizeof(struct plist_data_s), 1);
}
