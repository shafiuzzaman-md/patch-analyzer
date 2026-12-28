/* cdma2k.h -- the shims packet-cdma2k.c's active-set record region needs.
 *
 * Lifted from the artifact's harness.h (arvo-11633). Only what the region under
 * test touches is here: the byte-buffer model of a tvbuff, the opaque tree and
 * item handles, and the four dissector calls the region makes. Every stub is
 * inert, so nothing outside the region can hide or invent the fault.
 */
#ifndef CDMA2K_H
#define CDMA2K_H

#include <stdint.h>

typedef uint8_t  guint8;
typedef uint16_t guint16;
typedef uint32_t guint32;

/* Minimal tvb model: fixed-capacity byte buffer */
#define TVB_CAP 32

typedef struct {
    uint8_t buf[TVB_CAP];
    guint32 len;                    /* byte length */
} tvbuff_t;

/* Opaque Wireshark tree/item stubs */
typedef struct { int _d; } proto_tree;
typedef struct { int _d; } proto_item;

static inline void proto_tree_add_bits_item(proto_tree *t, int hf, tvbuff_t *tvb,
                                            guint32 bit_off, guint32 bit_len, int enc)
{ (void)t; (void)hf; (void)tvb; (void)bit_off; (void)bit_len; (void)enc; }

static inline proto_item *proto_tree_add_item(proto_tree *t, int hf, tvbuff_t *tvb,
                                              guint32 byte_off, guint32 blen, int enc)
{ (void)t; (void)hf; (void)tvb; (void)byte_off; (void)blen; (void)enc;
  return (proto_item *)0; }

static inline void proto_item_append_text(proto_item *it, const char *fmt, ...)
{ (void)it; (void)fmt; }

static inline guint8 tvb_get_bits8(tvbuff_t *tvb, guint32 bit_off, guint32 bit_len)
{ (void)bit_len;
  guint32 b = bit_off / 8;
  return (b < tvb->len) ? tvb->buf[b] : (guint8)0; }

/* Stub field-handle IDs */
enum {
    hf_cdma2k_Pilot_Rec_Type = 1,
    hf_cdma2k_Record_Len,
    hf_cdma2k_Type_Specific_Fields
};

#define ENC_BIG_ENDIAN 0
#define ENC_NA         0

int region_table(proto_tree *subtree1, tvbuff_t *tvb,
                 guint16 *l_offset, guint8 pilotInfoIncl);

#endif /* CDMA2K_H */
