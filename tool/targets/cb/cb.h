/* cb.h -- the client callback the program calls and the harness defines.
 *
 * The callback is casespec.harness_callbacks for this case: the module only declares it, the
 * harness defines it, and the engine instruments and gates the harness's
 * definition exactly as it does the module (engine.instrument_harness). The
 * shape is FLAC's client read callback: a pointer and a length.
 *
 * The definition below is the ground-truth driver's and the harness's, never the
 * module's (VP_MODULE) and never an engine-generated translation unit's
 * (VP_ENGINE_TU, defined by wrapper.py and the sink replay): a copy of the
 * callback compiled into an engine unit would be neither logged nor gated, and
 * compile_engine refuses a build in which the harness is not the definer. */
#ifndef CB_H
#define CB_H
#include <stddef.h>
/* the client checksums the len bytes at p, then marks the first of them */
int vp_cb(unsigned char *p, size_t len);
#if !defined(VP_MODULE) && !defined(VP_ENGINE_TU)
__attribute__((weak)) int vp_cb(unsigned char *p, size_t len)
{
	int s = 0;
	size_t i;
	for (i = 0; i < len; i++)
		s += p[i];
	p[0] = 7;
	return s;
}
#endif
#endif
