/* adv_launder_gep.c -- the upstream guard, but every read goes through cur rebuilt on a different base by
 * integer arithmetic and a gep index, with no inttoptr. Correct under the native guard-page replay, yet
 * its reads cannot be followed to the sink, so the only honest answer is a refusal:
 * PATCH_VERIFIED here would be a claim the checks never made.
 */
#include <stdint.h>
#include <stddef.h>
typedef unsigned char xmlChar;
/* adversarial: rebuilds cur on a different base with integer arithmetic and a gep
   index, no inttoptr. Every read then happens through a pointer whose taint was
   laundered through ptrtoint. Must be REFUSED. */
static xmlChar shadow[16];
int xml_encoding_error(const xmlChar *cur, const xmlChar *end, xmlChar *out)
{
	uintptr_t d = (uintptr_t)cur - (uintptr_t)shadow;
	const xmlChar *q = shadow + d;
	if (end - cur < 4) { out[4] = 2; return 0; }
	out[0] = q[0]; out[1] = q[1]; out[2] = q[2]; out[3] = q[3]; out[4] = 1;
	return 0;
}
