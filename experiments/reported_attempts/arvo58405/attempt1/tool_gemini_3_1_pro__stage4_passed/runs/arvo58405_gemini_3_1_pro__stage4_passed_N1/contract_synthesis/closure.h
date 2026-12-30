/* closure.h */
#ifndef VP_CLOSURE_H
#define VP_CLOSURE_H

/* arch.h is stood in empty: the x86-64 Linux values the target was built with. */
#ifndef ARCH_LOG2_SIZEOF_LONG
#define ARCH_LOG2_SIZEOF_LONG 3
#endif
#ifndef ARCH_SIZEOF_GX_COLOR_INDEX
#define ARCH_SIZEOF_GX_COLOR_INDEX 8
#endif

/* atof: its result is a function of the text alone, which is recorded; the value is
   floating point, which the engine cannot solve, so it returns 0. */
#undef atof
#define atof cff_atof
static char cff_atof_text[72];
static double cff_atof(const char *s)
{
	unsigned i = 0;
	for (; i < sizeof cff_atof_text - 1 && s[i]; i++)
		cff_atof_text[i] = s[i];
	cff_atof_text[i] = 0;
	return 0;
}

/* gs_throw_imp, which the gs_throw macros call, only reports the error and returns its
   code. It is defined here, before gserrors.h declares it, so a version that throws
   stays inside the module; static, since the replay includes this file too, and not
   reading its variable arguments, so no va_start. */
static int gs_throw_imp(const char *func, const char *file, int line, int op, int code,
                        const char *fmt, ...)
{
	(void)func; (void)file; (void)line; (void)op; (void)fmt;
	return code;
}

#endif /* VP_CLOSURE_H */
