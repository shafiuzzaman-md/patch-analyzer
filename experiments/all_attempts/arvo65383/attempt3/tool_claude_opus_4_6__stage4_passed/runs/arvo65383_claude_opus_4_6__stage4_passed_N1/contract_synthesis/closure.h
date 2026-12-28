/* closure.h */
/* VP_STUB_PLAN
 * cram_new_block: influences=vulnerability; preserves=alloc; constraint=definition; writes=the fresh cram_block cram_encode_aux reads later (tm->blk); how=an allocator returning a fresh, zeroed object sized exactly as cram_structs.h:312-332 lays it out (matching cram_new_block's own code, cram_io.c:1387-1406): the real struct's name is not yet visible this early in the module's includes (cram.h is included later), so the object is an 80-byte zeroed block -- that layout's own size (8 four-byte enums/ints + crc32 + idx = 32, data ptr = 40, alloc/byte size_t = 56, bit+pad = 64, m ptr = 72, crc32_checked+crc_part = 80), never guessed.
 *
 * The remaining missing slice lines (2801 2803 2815 2817 2828 2829 2830 2831 2837 3062 3066
 * 3071 3073 3074 3109 3128 3131 3142 3144) are unreachable from this carved entry state, not skipped:
 * - cram_encode.c:2801,2803 (RG found): sam_hrecs_find_rg's own return type (sam_hrec_rg_t,
 *   header.h:135-140) is an ANONYMOUS struct typedef with no tag name, so no conforming prototype
 *   for it can be forward-declared here (unlike cram_block, cram_io.h:117, which has the named tag
 *   "struct cram_block" closure.h uses above); it stays the framework's generic null-returning stub
 *   and the "if (brg)" branch at cram_encode.c:2800 can never open.
 * - cram_encode.c:2815,2817 (MD match): MD is NULL on every call (carve: "8 MD=None"), so
 *   "if (MD && MD->s && ...)" at cram_encode.c:2812 is always false regardless of aux's bytes.
 * - cram_encode.c:2828-2837 (NM inner switch): reached only if bam_aux2i_end(aux+2,aux_end) (the
 *   real code, cram_encode.c:2155-2186, run unstubbed) equals NM(=0, carve arg 7). The bytes it reads
 *   are cram_encode_aux's own appended literals 'c','F','C',cf_tag (cram_encode.c:2780-2783), never
 *   zero for any type code, so NM_ != NM always, independent of aux[2].
 * - cram_encode.c:3062,3066,3071,3073,3074 (case 'd' value write): the tag-setup switch above it
 *   (cram_encode.c:2895-2995) has no case 'd', so a first-seen tag of type 'd' always takes that
 *   switch's default (goto_err) before any tag_map/codec exists for it; case 'd' here is reachable
 *   only from a second tag sharing the same 2-byte code with an earlier different type, which this
 *   7-byte, single-tag buffer (malloc(aux_size+4), aux_size=3 recorded at cram_encode.c:2775) cannot
 *   build.
 * - cram_encode.c:3109,3128,3131,3142,3144 (case 'B' past the reported line): aux_end-aux is pinned
 *   at exactly 7 by that same recorded malloc, so the read this contract reports at cram_encode.c:3104
 *   is always out of bounds before any later statement of case 'B' can run; the object can never be
 *   big enough to pass line 3104 and still be a 'B' tag.
 */
struct cram_block;
struct cram_block *cram_new_block(int content_type, int content_id)
{
    extern void *calloc(unsigned long, unsigned long);
    return (struct cram_block *)calloc(1, 80);
}
