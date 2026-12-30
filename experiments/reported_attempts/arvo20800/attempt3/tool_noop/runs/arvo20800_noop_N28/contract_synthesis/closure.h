/* closure.h */
#ifndef VP_CLOSURE_H
#define VP_CLOSURE_H

/* What the module needs from the program and the tree does not give it. */

/* 1. The declaration block at the end of pe.c (begin_declarations ...
 *    end_declarations) names one module function per declared function of the
 *    pe module -- rich_version at pe.c:2714 is the first -- and the entry
 *    cannot reach any of them, so pe.c is left with those names undeclared.
 *    Each is a YR_MODULE_FUNC (yara/types.h:797), whose parameters are
 *    union YR_VALUE*, struct YR_SCAN_CONTEXT* and struct YR_OBJECT_FUNCTION*
 *    (yara/types.h:220-229); the tags are forward-declared here so the stubs
 *    have exactly that type and yr_object_function_create still type-checks.
 *    None of them runs on the way to pe.c:339, so returning zero is enough.
 *    imphash and valid_on are not declared: both sit behind HAVE_LIBCRYPTO. */

union YR_VALUE;
struct YR_SCAN_CONTEXT;
struct YR_OBJECT_FUNCTION;

#define VP_MODULE_FUNC_STUB(name)                            \
	static int name(                                     \
	    union YR_VALUE *__args,                          \
	    struct YR_SCAN_CONTEXT *__context,               \
	    struct YR_OBJECT_FUNCTION *__function_obj)       \
	{                                                    \
		(void) __args;                               \
		(void) __context;                            \
		(void) __function_obj;                       \
		return 0;                                    \
	}

VP_MODULE_FUNC_STUB(calculate_checksum)
VP_MODULE_FUNC_STUB(rich_version)
VP_MODULE_FUNC_STUB(rich_version_toolid)
VP_MODULE_FUNC_STUB(rich_toolid)
VP_MODULE_FUNC_STUB(rich_toolid_version)
VP_MODULE_FUNC_STUB(section_index_name)
VP_MODULE_FUNC_STUB(section_index_addr)
VP_MODULE_FUNC_STUB(exports)
VP_MODULE_FUNC_STUB(exports_regexp)
VP_MODULE_FUNC_STUB(exports_ordinal)
VP_MODULE_FUNC_STUB(imports)
VP_MODULE_FUNC_STUB(imports_ordinal)
VP_MODULE_FUNC_STUB(imports_dll)
VP_MODULE_FUNC_STUB(imports_regex)
VP_MODULE_FUNC_STUB(locale)
VP_MODULE_FUNC_STUB(language)
VP_MODULE_FUNC_STUB(is_dll)
VP_MODULE_FUNC_STUB(is_32bit)
VP_MODULE_FUNC_STUB(is_64bit)
VP_MODULE_FUNC_STUB(rva_to_offset)

#endif /* VP_CLOSURE_H */
