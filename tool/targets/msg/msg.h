#include <stdint.h>
#include <stddef.h>
struct msg { unsigned char len; unsigned char body[4]; unsigned char crc; };
