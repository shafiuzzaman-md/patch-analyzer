/* closure.h */
#ifndef VP_CLOSURE_H
#define VP_CLOSURE_H

/* The eighteen module functions whose definitions the blanking removed. pe.c's
 * declarations block takes the address of each one, so each needs a
 * declaration here for that block to compile; the definitions come from the
 * tool's own stub, so this file only declares them. `exports`, `imports` and
 * the two rich_* names are declared as functions so they stop being read as
 * type names in the declarations block. */

union _YR_VALUE;
struct _YR_SCAN_CONTEXT;
struct _YR_OBJECT_FUNCTION;

#define VP_MODULE_FUNC(name)                                     \
	int name(union _YR_VALUE *,                              \
	         struct _YR_SCAN_CONTEXT *,                      \
	         struct _YR_OBJECT_FUNCTION *);

VP_MODULE_FUNC(calculate_checksum)
VP_MODULE_FUNC(rich_version)
VP_MODULE_FUNC(rich_version_toolid)
VP_MODULE_FUNC(rich_toolid)
VP_MODULE_FUNC(rich_toolid_version)
VP_MODULE_FUNC(section_index_name)
VP_MODULE_FUNC(section_index_addr)
VP_MODULE_FUNC(exports)
VP_MODULE_FUNC(exports_ordinal)
VP_MODULE_FUNC(imports)
VP_MODULE_FUNC(imports_ordinal)
VP_MODULE_FUNC(imports_dll)
VP_MODULE_FUNC(locale)
VP_MODULE_FUNC(language)
VP_MODULE_FUNC(is_dll)
VP_MODULE_FUNC(is_32bit)
VP_MODULE_FUNC(is_64bit)
VP_MODULE_FUNC(rva_to_offset)

#endif /* VP_CLOSURE_H */
