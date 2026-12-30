/* harness.c */
#include "vp_harness.h"
#include <string.h>
#include <stdlib.h>
#include <stdint.h>

struct fz_context;
struct pdf_run_processor;
void nest_layer_clip(struct fz_context * a_ctx, struct pdf_run_processor * a_proc);

#ifndef VP_N
#define VP_N 2
#endif
#define VP_INPUT_LAYOUT VP_INPUT_OWN

/* 80 unresolved pointer word(s) left null (cut by the capture's budget or depth) */
/* vp_region_blob vp_obj_bytes /opt/vp/work/synth_ossfuzz42537168/agent/region_1.bin */
__asm__(
    ".pushsection .rodata,\"a\",@progbits\n"
    ".globl vp_obj_bytes\n.balign 8\nvp_obj_bytes:\n"
    ".incbin \"/opt/vp/work/synth_ossfuzz42537168/agent/region_1.bin\"\n"
    ".popsection\n");
extern const unsigned char vp_obj_bytes[];
/* vp_region_blob vp_r0_bytes /opt/vp/work/synth_ossfuzz42537168/agent/region_0.bin */
__asm__(
    ".pushsection .rodata,\"a\",@progbits\n"
    ".globl vp_r0_bytes\n.balign 8\nvp_r0_bytes:\n"
    ".incbin \"/opt/vp/work/synth_ossfuzz42537168/agent/region_0.bin\"\n"
    ".popsection\n");
extern const unsigned char vp_r0_bytes[];

static void *vp_a0;
static void *vp_a1;

void vp_harness_setup(void)
{
    /* the engine's object (vp_sink_object), filled with the carve */
    unsigned char *vp_obj = (unsigned char *)vp_sink_object();
    memcpy(vp_obj, vp_obj_bytes, 2040);
    /* the other carved regions: allocated before vp_arm (pre-state), tracked */
    unsigned char *vp_r0 = (unsigned char *)malloc(60400);
    vp_track(vp_r0, 60400);
    memcpy(vp_r0, vp_r0_bytes, 60400);
    /* relocate the carved pointer words */
    *(void **)((char *)vp_r0 + 80) = (char *)vp_r0 + 3344;
    *(void **)((char *)vp_r0 + 328) = (char *)vp_r0 + 16;
    *(void **)((char *)vp_r0 + 368) = (char *)vp_r0 + 16;
    *(void **)((char *)vp_r0 + 560) = (char *)vp_r0 + 16;
    *(void **)((char *)vp_r0 + 792) = (char *)vp_r0 + 16;
    *(void **)((char *)vp_r0 + 1024) = (char *)vp_r0 + 16;
    *(void **)((char *)vp_r0 + 1256) = (char *)vp_r0 + 16;
    *(void **)((char *)vp_r0 + 1488) = (char *)vp_r0 + 16;
    *(void **)((char *)vp_r0 + 1720) = (char *)vp_r0 + 16;
    *(void **)((char *)vp_r0 + 1752) = (char *)vp_obj + 0;
    *(void **)((char *)vp_r0 + 1952) = (char *)vp_r0 + 16;
    *(void **)((char *)vp_r0 + 2184) = (char *)vp_r0 + 16;
    *(void **)((char *)vp_r0 + 2416) = (char *)vp_obj + 940;
    *(void **)((char *)vp_r0 + 2440) = (char *)vp_r0 + 16;
    *(void **)((char *)vp_r0 + 2448) = (char *)vp_obj + 0;
    *(void **)((char *)vp_r0 + 2648) = (char *)vp_r0 + 16;
    *(void **)((char *)vp_r0 + 2680) = (char *)vp_obj + 0;
    *(void **)((char *)vp_r0 + 2880) = (char *)vp_r0 + 16;
    *(void **)((char *)vp_r0 + 3112) = (char *)vp_r0 + 16;
    *(void **)((char *)vp_r0 + 3360) = (char *)vp_obj + 776;
    *(void **)((char *)vp_r0 + 3376) = (char *)vp_obj + 0;
    *(void **)((char *)vp_r0 + 3384) = (char *)vp_r0 + 16;
    *(void **)((char *)vp_r0 + 3592) = (char *)vp_r0 + 16;
    *(void **)((char *)vp_r0 + 4064) = (char *)vp_r0 + 16;
    *(void **)((char *)vp_r0 + 4312) = (char *)vp_r0 + 16;
    *(void **)((char *)vp_r0 + 4504) = (char *)vp_r0 + 16;
    *(void **)((char *)vp_r0 + 4768) = (char *)vp_r0 + 16;
    *(void **)((char *)vp_r0 + 4984) = (char *)vp_r0 + 16;
    *(void **)((char *)vp_r0 + 5240) = (char *)vp_r0 + 16;
    *(void **)((char *)vp_r0 + 5432) = (char *)vp_r0 + 16;
    *(void **)((char *)vp_r0 + 5696) = (char *)vp_r0 + 16;
    *(void **)((char *)vp_r0 + 5936) = (char *)vp_r0 + 16;
    *(void **)((char *)vp_r0 + 6168) = (char *)vp_r0 + 16;
    *(void **)((char *)vp_r0 + 6376) = (char *)vp_r0 + 16;
    *(void **)((char *)vp_r0 + 6616) = (char *)vp_r0 + 16;
    *(void **)((char *)vp_r0 + 6864) = (char *)vp_r0 + 16;
    *(void **)((char *)vp_r0 + 7312) = (char *)vp_r0 + 16;
    *(void **)((char *)vp_r0 + 7560) = (char *)vp_r0 + 16;
    *(void **)((char *)vp_r0 + 7768) = (char *)vp_r0 + 16;
    *(void **)((char *)vp_r0 + 8008) = (char *)vp_r0 + 16;
    *(void **)((char *)vp_r0 + 8256) = (char *)vp_r0 + 16;
    *(void **)((char *)vp_r0 + 8704) = (char *)vp_r0 + 16;
    *(void **)((char *)vp_r0 + 8928) = (char *)vp_r0 + 16;
    *(void **)((char *)vp_r0 + 9160) = (char *)vp_r0 + 16;
    *(void **)((char *)vp_r0 + 59712) = (char *)vp_r0 + 96;
    *(void **)((char *)vp_obj + 1000) = (char *)vp_obj + 992;
    /* the program's functions the carved state points to */
    *(void **)((char *)vp_r0 + 32) = vp_program_function(0x50f236abu, "fz_malloc_ossfuzz(void*, unsigned long)");
    *(void **)((char *)vp_r0 + 40) = vp_program_function(0x5ca31ca7u, "fz_realloc_ossfuzz(void*, void*, unsigned long)");
    *(void **)((char *)vp_r0 + 48) = vp_program_function(0x42065d59u, "fz_free_ossfuzz(void*, void*)");
    *(void **)((char *)vp_r0 + 64) = vp_program_function(0x5913c4dau, "fz_lock_default");
    *(void **)((char *)vp_r0 + 72) = vp_program_function(0x8e85e951u, "fz_unlock_default");
    *(void **)((char *)vp_r0 + 1736) = vp_program_function(0xae5ef1cau, "pdf_run_push_resources");
    *(void **)((char *)vp_r0 + 2664) = vp_program_function(0xae5ef1cau, "pdf_run_push_resources");
    *(void **)((char *)vp_r0 + 8912) = vp_program_function(0x5913c4dau, "fz_lock_default");
    *(void **)((char *)vp_r0 + 9144) = vp_program_function(0x5913c4dau, "fz_lock_default");
    *(void **)((char *)vp_r0 + 59736) = vp_program_function(0x30e5f58du, "fz_default_error_callback");
    *(void **)((char *)vp_r0 + 60008) = vp_program_function(0xcbad277fu, "fz_default_warning_callback");
    /* the deciding bytes: symbolic. The draft's own 2 input bytes keep landing
     * at offset 0 (unchanged, kept following the input) and, widened, drive
     * proc->nest_depth's low 16 bits at offset 1012-1013 (pdf-op-run.c:162-163),
     * byte-swapped so the PoC input (0x01,0x00) reproduces the carve's own
     * nest_depth bytes there (0x00,0x01, i.e. 256); the high 16 bits at offset
     * 1014-1015 stay at the carve's own value (0x0000). nest_mark[256] (offset
     * 1016-2039, pdf-op-run.c:163) ends exactly at the object's own end, so any
     * nest_depth >= 256 makes the write at line 214 land past it. */
    unsigned char *vp_in = (unsigned char *)vp_input();
    size_t vp_n = vp_input_size();
    memcpy((char *)vp_obj + 0, vp_in, vp_n < 2 ? vp_n : 2);
    if (vp_n >= 2)
    {
        ((unsigned char *)vp_obj)[1012] = vp_in[1];
        ((unsigned char *)vp_obj)[1013] = vp_in[0];
    }
    /* the arguments the call reads */
    vp_a0 = (void *)((char *)vp_r0 + 16);
    vp_a1 = (void *)((char *)vp_obj + 0);
    { uint64_t vp_c = 0; memcpy(&vp_c, (char *)vp_obj + 1012, 4); klee_assume(vp_c <= 256ULL); } /* vp_domain_rule: count bound */
}

int vp_harness_call(void)
{
    nest_layer_clip((struct fz_context *)vp_a0, (struct pdf_run_processor *)vp_a1);
    return 0;
}
