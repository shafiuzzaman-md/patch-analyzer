/* xmlenc harness on the VP_SINK_OBJECT=1 API: the engine's object is the input, end is the declared E, and out is tracked. */
#include "vp_harness.h"
typedef unsigned char xmlChar;
int xml_encoding_error(const xmlChar *cur, const xmlChar *end, xmlChar *out);
#ifndef VP_N
#define VP_N 3
#endif
static xmlChar *h_buf;
static xmlChar h_out[8];
/* A complete 4-byte chunk of the harness's own, which no version reads past. */
static const xmlChar h_chunk[4] = { 0xC3, 0x28, 0xA0, 0xA1 };
void vp_harness_setup(void)
{
	h_buf = vp_sink_object();
	for (unsigned i = 0; i < sizeof h_out; i++) h_out[i] = 0;
	vp_untrack_all();
	vp_track(h_out, sizeof h_out);
	vp_bound_set(h_buf, h_buf + VP_N);
}
int vp_harness_call(void)
{
	/* The first byte selects the parse position, an offset into the object or the chunk. */
	const xmlChar *cur = h_buf + (h_buf[0] & 3u), *end = h_buf + VP_N;
	/* A first byte with the top bit set gives the clean inputs of the domain. */
	if (h_buf[0] & 0x80u) {
		cur = h_chunk;
		end = h_chunk + sizeof h_chunk;
	}
	return xml_encoding_error(cur, end, h_out);
}
