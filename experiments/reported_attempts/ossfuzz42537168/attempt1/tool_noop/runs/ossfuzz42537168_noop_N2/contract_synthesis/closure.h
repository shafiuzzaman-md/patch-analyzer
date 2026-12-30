/* closure.h */
#ifndef VP_CLOSURE_H
#define VP_CLOSURE_H

/*
 * fz_throw unwinds to the caller's fz_try, which KLEE cannot do (no longjmp), and it is
 * noreturn. context.h is read here with the two names moved aside; each call then reports
 * to the harness and leaves the function, which is what the unwind does to this frame.
 * fz_warn only reports. Every version is compiled with the same macros.
 */
#if __has_include("mupdf/fitz/context.h")
#define fz_throw fz_throw_unwinding
#define fz_warn fz_warn_printing
#include "mupdf/fitz/context.h"
#undef fz_throw
#undef fz_warn
struct fz_context;
void h_fz_throw(struct fz_context *ctx, int errcode);
void h_fz_warn(struct fz_context *ctx);
#define fz_throw(ctx, code, ...) do { h_fz_throw((struct fz_context *)(ctx), (code)); return; } while (0)
#define fz_warn(ctx, ...) h_fz_warn((struct fz_context *)(ctx))
/* the throws in functions that return a value leave them without one; never run */
#pragma clang diagnostic ignored "-Wreturn-type"
#endif

#endif /* VP_CLOSURE_H */
