/* closure.h */
#ifndef VP_CLOSURE_H
#define VP_CLOSURE_H

#include <stddef.h>

/* What the module needs from the program and the tree does not give it. */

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

/* yr_object_set_string (yara/object.h:148) is called at pe.c:361 via the
 * set_sized_string macro; the facts' stub plan marks it "yr_object_set_string
 * (line(s) 361): none". It is outside the analysis boundary (object.c is not
 * compiled here), so it is given a trivial, weak definition: a strong one
 * from the real object.c, if linked, overrides it without conflict. */

struct YR_OBJECT;

__attribute__((weak)) int yr_object_set_string(
    const char *value,
    size_t len,
    struct YR_OBJECT *object,
    const char *field,
    ...)
{
	(void) value;
	(void) len;
	(void) object;
	(void) field;
	return 0;
}

#endif /* VP_CLOSURE_H */
