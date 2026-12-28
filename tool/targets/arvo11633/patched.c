#include "cdma2k.h"

/* The pilot-record branch of cdma2k_message_ACTIVE_SET_RECORD_FIELDS
 * (packet-cdma2k.c:3854-3868, ARVO 11633).
 *
 * Fixed in place: the two increments advance the offset the caller's variable
 * holds, not the pointer to it, so every dereference stays inside that variable.
 *
 * Returns the record length it decoded, so the call has an observable result.
 */
int region_table(proto_tree *subtree1, tvbuff_t *tvb,
                 guint16 *l_offset, guint8 pilotInfoIncl)
{
	proto_item *item2;
	guint8      recLen = 0;

	if (pilotInfoIncl == 1)
	{
		proto_tree_add_bits_item(subtree1, hf_cdma2k_Pilot_Rec_Type, tvb, *l_offset, 3, ENC_BIG_ENDIAN);
		*l_offset += 3;
		proto_tree_add_bits_item(subtree1, hf_cdma2k_Record_Len, tvb, *l_offset, 3, ENC_BIG_ENDIAN);
		recLen = tvb_get_bits8(tvb, *l_offset, 3);
		*l_offset += 3;
		item2 = proto_tree_add_item(subtree1, hf_cdma2k_Type_Specific_Fields, tvb, (*l_offset / 8), recLen + 1, ENC_NA);
		while (recLen > 0)
		{
			proto_item_append_text(item2, " 0x%02x", tvb_get_bits8(tvb, *l_offset, 8));
			*l_offset += 8;
			recLen -= 1;
		}
	}
	return (int)recLen;
}
