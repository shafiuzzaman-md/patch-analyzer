/* closure.h */
#ifndef VP_CLOSURE_H
#define VP_CLOSURE_H

/*
 * fz_throw unwinds to the caller's fz_try, which KLEE cannot do (no longjmp), and it is
 * declared noreturn, so a stand-in that returned would run into the `unreachable` clang
 * puts after the call. context.h is read here with the name moved aside; each call then
 * reports to the harness and leaves the function, which is what the unwind does to this
 * frame. Every version is compiled with the same macro.
 */
#if __has_include("mupdf/fitz/context.h")
#define fz_throw fz_throw_unwinding
#include "mupdf/fitz/context.h"
#undef fz_throw
struct fz_context;
void h_fz_throw(struct fz_context *ctx, int errcode);
#define fz_throw(ctx, code, ...) do { h_fz_throw((ctx), (code)); return; } while (0)
/* the throws in functions that return a value leave them without one; never run */
#pragma clang diagnostic ignored "-Wreturn-type"
#endif

#endif /* VP_CLOSURE_H */
