/* Harness for arvo:17069, FLAC__bitreader_read_rice_signed_block.
 *
 * The reported read is  br->buffer[cwords]  with cwords == br->capacity, i.e.
 * one word past the end of the buffer FLAC__bitreader_init malloc'd. The bound
 * is therefore the end of that buffer.
 *
 * The bitreader is placed in the state the decoder is in when the frame's
 * residual is read: a buffer whose whole capacity is symbolic input, no bytes
 * consumed yet, and a client that has one further chunk to hand over, which is
 * what lets a refill fill the buffer to words == capacity with bytes == 0.
 */
#include "vp_harness.h"

typedef uint32_t brword;
typedef int FLAC__bool;
struct FLAC__BitReader {
	brword *buffer;
	uint32_t capacity, words, bytes, consumed_words, consumed_bits;
	uint32_t read_crc16, crc16_offset, crc16_align;
};
typedef struct FLAC__BitReader FLAC__BitReader;

FLAC__bool FLAC__bitreader_read_rice_signed_block(FLAC__BitReader *br, int vals[],
                                                  uint32_t nvals, uint32_t parameter);

#ifndef VP_N
#define VP_N 4                     /* declared input: VP_N symbolic bytes */
#endif
#define VP_CAP    1                /* buffer capacity, in words */
#define VP_SLACK  8                /* live bytes past the declared end */

static brword h_buf[VP_CAP + 2];   /* VP_CAP words + slack, one object */
static int    h_vals[2];
static FLAC__BitReader h_br;
static int    h_refills;

/* One further chunk of input, then end of stream. */
int vp_client_read(unsigned char *buffer, size_t *bytes, void *client_data)
{
	(void)client_data;
	if (h_refills == 0) { h_refills = 1; *bytes = *bytes; return 1; }
	*bytes = 0;
	return 0;
}

void vp_harness_setup(void)
{
	klee_make_symbolic(h_buf, sizeof h_buf, "nptr");
#ifdef VP_ZERO_SLACK
	{ unsigned char *p = (unsigned char *)h_buf;
	  for (unsigned i = VP_N; i < sizeof h_buf; i++) klee_assume(p[i] == 0); }
#endif
	h_vals[0] = h_vals[1] = 0;
	h_refills = 0;

	h_br.buffer         = h_buf;
	h_br.capacity       = VP_CAP;
	h_br.words          = VP_CAP;
	h_br.bytes          = 0;
	h_br.consumed_words = 0;
	h_br.consumed_bits  = 0;
	h_br.read_crc16     = 0;
	h_br.crc16_offset   = 0;
	h_br.crc16_align    = 0;

	vp_untrack_all();
	vp_track(&h_br,   sizeof h_br);
	vp_track(h_vals,  sizeof h_vals);
	vp_track(&h_refills, sizeof h_refills);
	vp_track(h_buf,   sizeof h_buf);

	/* E = br->buffer + br->capacity, the end of the malloc'd buffer */
	vp_bound_set(h_buf, (const char *)h_buf + VP_CAP * 4);
}

int vp_harness_call(void)
{
	return FLAC__bitreader_read_rice_signed_block(&h_br, h_vals, 2, 1);
}
