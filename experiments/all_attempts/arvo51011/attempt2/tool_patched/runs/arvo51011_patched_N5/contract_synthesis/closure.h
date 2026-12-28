/* closure.h */
#ifndef ARVO51011_CLOSURE_H
#define ARVO51011_CLOSURE_H
/* The module unit only: the engine units do not include the project headers. */
#ifndef VP_ENGINE_TU
/* the module's own headers, in its order, so the GC macros below replace theirs */
#include "math_.h"
#include "memory_.h"
#include "gx.h"
#include "gserrors.h"
#include "gsccode.h"
#include "gsline.h"
#include "gsstruct.h"
#include "gxarith.h"
#include "gxchrout.h"
#include "gxfixed.h"
#include "gxgstate.h"
#include "gxmatrix.h"
#include "gxcoord.h"
#include "gxfont.h"
#include "gxfont1.h"
#include "gxtype1.h"
#include "gzpath.h"
/* GC descriptors name the pruned enumerators and the program's base descriptor; the
   enumerator's body lines stay at file scope. None of it is reachable from the function. */
#undef public_st_gs_font_type1
#define public_st_gs_font_type1() extern int arvo51011_gc_unused
#undef public_st_gs_type1_state
#define public_st_gs_type1_state() extern int arvo51011_gc_unused
#undef ENUM_PTR
#define ENUM_PTR(i, typ, elt) extern int arvo51011_gc_unused
#undef ENUM_PTR3
#define ENUM_PTR3(i, typ, e1, e2, e3) extern int arvo51011_gc_unused
#endif
#endif
