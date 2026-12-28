/* closure.h */
#ifndef VP_CLOSURE_H
#define VP_CLOSURE_H

union  _YR_VALUE;
struct _YR_SCAN_CONTEXT;
struct _YR_OBJECT_FUNCTION;

#define VP_PE_MODULE_FUNC(name) \
    int name(union _YR_VALUE*, struct _YR_SCAN_CONTEXT*, struct _YR_OBJECT_FUNCTION*)

VP_PE_MODULE_FUNC(calculate_checksum);
VP_PE_MODULE_FUNC(rich_version);
VP_PE_MODULE_FUNC(rich_version_toolid);
VP_PE_MODULE_FUNC(rich_toolid);
VP_PE_MODULE_FUNC(rich_toolid_version);
VP_PE_MODULE_FUNC(imphash);
VP_PE_MODULE_FUNC(section_index_name);
VP_PE_MODULE_FUNC(section_index_addr);
VP_PE_MODULE_FUNC(exports);
VP_PE_MODULE_FUNC(exports_ordinal);
VP_PE_MODULE_FUNC(imports);
VP_PE_MODULE_FUNC(imports_ordinal);
VP_PE_MODULE_FUNC(imports_dll);
VP_PE_MODULE_FUNC(locale);
VP_PE_MODULE_FUNC(language);
VP_PE_MODULE_FUNC(is_dll);
VP_PE_MODULE_FUNC(is_32bit);
VP_PE_MODULE_FUNC(is_64bit);
VP_PE_MODULE_FUNC(valid_on);
VP_PE_MODULE_FUNC(rva_to_offset);

#endif /* VP_CLOSURE_H */
