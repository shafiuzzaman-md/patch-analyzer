/* closure.h */
#ifndef VP_CLOSURE_H
#define VP_CLOSURE_H

/* the one name the tree's generated pcre2.h (10.43) lacks; value from
   src/pcre2.h.in:194 */
#ifndef PCRE2_DISABLE_RECURSELOOP_CHECK
#define PCRE2_DISABLE_RECURSELOOP_CHECK   0x00040000u
#endif

/* on in the faulting build; the scan holding line 302 is under it */
#ifndef SUPPORT_JIT
#define SUPPORT_JIT 1
#endif

/* the faulting binary is pcre2_fuzzer_32: 32-bit code units, which makes the
   access a 4-byte read at data + 12 */
#undef PCRE2_CODE_UNIT_WIDTH
#define PCRE2_CODE_UNIT_WIDTH 32

/* off, as in that build; they gate print_error, the module's only va_list
   function */
#undef SUPPORT_DIFF_FUZZ
#undef STANDALONE

#endif /* VP_CLOSURE_H */
