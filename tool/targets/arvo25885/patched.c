/* src/libopensc/pkcs15-itacns.c, hextoint (lines 381-395 at the vulnerable snapshot), the patch applied, reduced to stand alone: the storage class dropped so the harness
 * can call it; what it needs from the program comes from shim.h. */
#include "shim.h"

int hextoint(char *src, unsigned int len)
{
	char hex[16];
	char *end;
	int res;

	if(len >= sizeof(hex))
		return -1;
	strncpy(hex, src, len);
	hex[len] = '\0';
	res = strtol(hex, &end, 0x10);
	if(end != (char*)&hex[len])
		return -1;
	return res;
}
