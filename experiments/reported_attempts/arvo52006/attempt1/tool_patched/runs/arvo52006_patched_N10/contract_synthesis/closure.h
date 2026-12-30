/* closure.h */
/* the project's build passes -DHAVE_CONFIG_H, so lldpd.h includes config.h first
   (ENABLE_CDP, ENABLE_FDP, ENABLE_DOT1, ENABLE_DOT3); the derived build has neither the
   define nor stubs/ on its include path, so the closure includes it by path */
#include "stubs/config.h"
