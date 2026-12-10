// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include "dotnet.h"
#include <rz_util/rz_utf16.h>

#define DOTNET_MAX_NESTED_DEPTH     32
#define DOTNET_MAX_TYPEREF_DEPTH    16
#define DOTNET_VERSION_STR_LEN      32
#define DOTNET_US_LITERAL_MAX_BYTES 128
#define DOTNET_UTF8_CONT_MASK       0xc0u
#define DOTNET_UTF8_CONT_TAG        0x80u
#define DOTNET_ASCII_CONTROL_LIMIT  0x20u
#define DOTNET_ASCII_DEL            0x7fu

typedef enum {
	COL_NONE = 0,
	COL_U8,
	COL_U16,
	COL_U32,
	COL_STR,
	COL_GUID,
	COL_BLOB,
	COL_TABLE,
	COL_CODED,
} DotnetColKind;

typedef struct {
	DotnetColKind kind;
	ut8 param; ///< Target table ID (COL_TABLE) or coded index kind (COL_CODED)
} DotnetColSpec;

typedef struct {
	const char *name;
	DotnetColSpec cols[DOTNET_MAX_TABLE_COLS];
} DotnetTableSchema;

typedef struct {
	ut8 tag_bits;
	ut8 count;
	const RzBinDotnetTableId *tables;
} DotnetCodedIndexDesc;

#define C_U8         { COL_U8, 0 }
#define C_U16        { COL_U16, 0 }
#define C_U32        { COL_U32, 0 }
#define C_STR        { COL_STR, 0 }
#define C_GUID       { COL_GUID, 0 }
#define C_BLOB       { COL_BLOB, 0 }
#define C_TBL(t)     { COL_TABLE, (ut8)(t) }
#define C_CODED(c)   { COL_CODED, (ut8)(c) }
#define UNUSED_TABLE DOTNET_TABLE_COUNT

// ECMA-335 II.24.2.6 Coded index table lists (+ Portable PDB v1.0)
static const RzBinDotnetTableId coded_typedef_or_ref_tables[] = {
	DOTNET_TABLE_TYPE_DEF,
	DOTNET_TABLE_TYPE_REF,
	DOTNET_TABLE_TYPE_SPEC,
};

static const RzBinDotnetTableId coded_has_constant_tables[] = {
	DOTNET_TABLE_FIELD,
	DOTNET_TABLE_PARAM,
	DOTNET_TABLE_PROPERTY,
};

static const RzBinDotnetTableId coded_has_custom_attribute_tables[] = {
	DOTNET_TABLE_METHOD_DEF,
	DOTNET_TABLE_FIELD,
	DOTNET_TABLE_TYPE_REF,
	DOTNET_TABLE_TYPE_DEF,
	DOTNET_TABLE_PARAM,
	DOTNET_TABLE_INTERFACE_IMPL,
	DOTNET_TABLE_MEMBER_REF,
	DOTNET_TABLE_MODULE,
	DOTNET_TABLE_DECL_SECURITY,
	DOTNET_TABLE_PROPERTY,
	DOTNET_TABLE_EVENT,
	DOTNET_TABLE_STAND_ALONE_SIG,
	DOTNET_TABLE_MODULE_REF,
	DOTNET_TABLE_TYPE_SPEC,
	DOTNET_TABLE_ASSEMBLY,
	DOTNET_TABLE_ASSEMBLY_REF,
	DOTNET_TABLE_FILE,
	DOTNET_TABLE_EXPORTED_TYPE,
	DOTNET_TABLE_MANIFEST_RESOURCE,
	DOTNET_TABLE_GENERIC_PARAM,
	DOTNET_TABLE_GENERIC_PARAM_CONSTRAINT,
	DOTNET_TABLE_METHOD_SPEC,
};

static const RzBinDotnetTableId coded_has_field_marshal_tables[] = {
	DOTNET_TABLE_FIELD,
	DOTNET_TABLE_PARAM,
};

static const RzBinDotnetTableId coded_has_decl_security_tables[] = {
	DOTNET_TABLE_TYPE_DEF,
	DOTNET_TABLE_METHOD_DEF,
	DOTNET_TABLE_ASSEMBLY,
};

static const RzBinDotnetTableId coded_member_ref_parent_tables[] = {
	DOTNET_TABLE_TYPE_DEF,
	DOTNET_TABLE_TYPE_REF,
	DOTNET_TABLE_MODULE_REF,
	DOTNET_TABLE_METHOD_DEF,
	DOTNET_TABLE_TYPE_SPEC,
};

static const RzBinDotnetTableId coded_has_semantics_tables[] = {
	DOTNET_TABLE_EVENT,
	DOTNET_TABLE_PROPERTY,
};

static const RzBinDotnetTableId coded_method_def_or_ref_tables[] = {
	DOTNET_TABLE_METHOD_DEF,
	DOTNET_TABLE_MEMBER_REF,
};

static const RzBinDotnetTableId coded_member_forwarded_tables[] = {
	DOTNET_TABLE_FIELD,
	DOTNET_TABLE_METHOD_DEF,
};

static const RzBinDotnetTableId coded_implementation_tables[] = {
	DOTNET_TABLE_FILE,
	DOTNET_TABLE_ASSEMBLY_REF,
	DOTNET_TABLE_EXPORTED_TYPE,
};

static const RzBinDotnetTableId coded_custom_attribute_type_tables[] = {
	UNUSED_TABLE,
	UNUSED_TABLE,
	DOTNET_TABLE_METHOD_DEF,
	DOTNET_TABLE_MEMBER_REF,
	UNUSED_TABLE,
};

static const RzBinDotnetTableId coded_resolution_scope_tables[] = {
	DOTNET_TABLE_MODULE,
	DOTNET_TABLE_MODULE_REF,
	DOTNET_TABLE_ASSEMBLY_REF,
	DOTNET_TABLE_TYPE_REF,
};

static const RzBinDotnetTableId coded_type_or_method_def_tables[] = {
	DOTNET_TABLE_TYPE_DEF,
	DOTNET_TABLE_METHOD_DEF,
};

static const RzBinDotnetTableId coded_has_custom_debug_info_tables[] = {
	DOTNET_TABLE_METHOD_DEF,
	DOTNET_TABLE_FIELD,
	DOTNET_TABLE_TYPE_REF,
	DOTNET_TABLE_TYPE_DEF,
	DOTNET_TABLE_PARAM,
	DOTNET_TABLE_INTERFACE_IMPL,
	DOTNET_TABLE_MEMBER_REF,
	DOTNET_TABLE_MODULE,
	DOTNET_TABLE_DECL_SECURITY,
	DOTNET_TABLE_PROPERTY,
	DOTNET_TABLE_EVENT,
	DOTNET_TABLE_STAND_ALONE_SIG,
	DOTNET_TABLE_MODULE_REF,
	DOTNET_TABLE_TYPE_SPEC,
	DOTNET_TABLE_ASSEMBLY,
	DOTNET_TABLE_ASSEMBLY_REF,
	DOTNET_TABLE_FILE,
	DOTNET_TABLE_EXPORTED_TYPE,
	DOTNET_TABLE_MANIFEST_RESOURCE,
	DOTNET_TABLE_GENERIC_PARAM,
	DOTNET_TABLE_GENERIC_PARAM_CONSTRAINT,
	DOTNET_TABLE_METHOD_SPEC,
	DOTNET_TABLE_DOCUMENT,
	DOTNET_TABLE_LOCAL_SCOPE,
	DOTNET_TABLE_LOCAL_VARIABLE,
	DOTNET_TABLE_LOCAL_CONSTANT,
	DOTNET_TABLE_IMPORT_SCOPE,
};

// ECMA-335 II.24.2.6 Coded index definitions (+ Portable PDB v1.0)
static const DotnetCodedIndexDesc coded_index_descs[DOTNET_CODED_COUNT] = {
	[DOTNET_CODED_TYPEDEF_OR_REF] = {
		.tag_bits = 2,
		.count = RZ_ARRAY_SIZE(coded_typedef_or_ref_tables),
		.tables = coded_typedef_or_ref_tables,
	},
	[DOTNET_CODED_HAS_CONSTANT] = {
		.tag_bits = 2,
		.count = RZ_ARRAY_SIZE(coded_has_constant_tables),
		.tables = coded_has_constant_tables,
	},
	[DOTNET_CODED_HAS_CUSTOM_ATTRIBUTE] = {
		.tag_bits = 5,
		.count = RZ_ARRAY_SIZE(coded_has_custom_attribute_tables),
		.tables = coded_has_custom_attribute_tables,
	},
	[DOTNET_CODED_HAS_FIELD_MARSHAL] = {
		.tag_bits = 1,
		.count = RZ_ARRAY_SIZE(coded_has_field_marshal_tables),
		.tables = coded_has_field_marshal_tables,
	},
	[DOTNET_CODED_HAS_DECL_SECURITY] = {
		.tag_bits = 2,
		.count = RZ_ARRAY_SIZE(coded_has_decl_security_tables),
		.tables = coded_has_decl_security_tables,
	},
	[DOTNET_CODED_MEMBER_REF_PARENT] = {
		.tag_bits = 3,
		.count = RZ_ARRAY_SIZE(coded_member_ref_parent_tables),
		.tables = coded_member_ref_parent_tables,
	},
	[DOTNET_CODED_HAS_SEMANTICS] = {
		.tag_bits = 1,
		.count = RZ_ARRAY_SIZE(coded_has_semantics_tables),
		.tables = coded_has_semantics_tables,
	},
	[DOTNET_CODED_METHOD_DEF_OR_REF] = {
		.tag_bits = 1,
		.count = RZ_ARRAY_SIZE(coded_method_def_or_ref_tables),
		.tables = coded_method_def_or_ref_tables,
	},
	[DOTNET_CODED_MEMBER_FORWARDED] = {
		.tag_bits = 1,
		.count = RZ_ARRAY_SIZE(coded_member_forwarded_tables),
		.tables = coded_member_forwarded_tables,
	},
	[DOTNET_CODED_IMPLEMENTATION] = {
		.tag_bits = 2,
		.count = RZ_ARRAY_SIZE(coded_implementation_tables),
		.tables = coded_implementation_tables,
	},
	[DOTNET_CODED_CUSTOM_ATTRIBUTE_TYPE] = {
		.tag_bits = 3,
		.count = RZ_ARRAY_SIZE(coded_custom_attribute_type_tables),
		.tables = coded_custom_attribute_type_tables,
	},
	[DOTNET_CODED_RESOLUTION_SCOPE] = {
		.tag_bits = 2,
		.count = RZ_ARRAY_SIZE(coded_resolution_scope_tables),
		.tables = coded_resolution_scope_tables,
	},
	[DOTNET_CODED_TYPE_OR_METHOD_DEF] = {
		.tag_bits = 1,
		.count = RZ_ARRAY_SIZE(coded_type_or_method_def_tables),
		.tables = coded_type_or_method_def_tables,
	},
	[DOTNET_CODED_HAS_CUSTOM_DEBUG_INFO] = {
		.tag_bits = 5,
		.count = RZ_ARRAY_SIZE(coded_has_custom_debug_info_tables),
		.tables = coded_has_custom_debug_info_tables,
	},
};

// ECMA-335 II.22 Metadata table column layouts (+ uncompressed #- & Portable PDB v1.0)
static const DotnetTableSchema table_schemas[DOTNET_TABLE_COUNT] = {
	[DOTNET_TABLE_MODULE] = {
		"Module",
		{ C_U16, C_STR, C_GUID, C_GUID, C_GUID },
	},
	[DOTNET_TABLE_TYPE_REF] = {
		"TypeRef",
		{ C_CODED(DOTNET_CODED_RESOLUTION_SCOPE), C_STR, C_STR },
	},
	[DOTNET_TABLE_TYPE_DEF] = {
		"TypeDef",
		{ C_U32, C_STR, C_STR, C_CODED(DOTNET_CODED_TYPEDEF_OR_REF), C_TBL(DOTNET_TABLE_FIELD), C_TBL(DOTNET_TABLE_METHOD_DEF) },
	},
	[DOTNET_TABLE_FIELD_PTR] = {
		"FieldPtr",
		{ C_TBL(DOTNET_TABLE_FIELD) },
	},
	[DOTNET_TABLE_FIELD] = {
		"Field",
		{ C_U16, C_STR, C_BLOB },
	},
	[DOTNET_TABLE_METHOD_PTR] = {
		"MethodPtr",
		{ C_TBL(DOTNET_TABLE_METHOD_DEF) },
	},
	[DOTNET_TABLE_METHOD_DEF] = {
		"MethodDef",
		{ C_U32, C_U16, C_U16, C_STR, C_BLOB, C_TBL(DOTNET_TABLE_PARAM) },
	},
	[DOTNET_TABLE_PARAM_PTR] = {
		"ParamPtr",
		{ C_TBL(DOTNET_TABLE_PARAM) },
	},
	[DOTNET_TABLE_PARAM] = {
		"Param",
		{ C_U16, C_U16, C_STR },
	},
	[DOTNET_TABLE_INTERFACE_IMPL] = {
		"InterfaceImpl",
		{ C_TBL(DOTNET_TABLE_TYPE_DEF), C_CODED(DOTNET_CODED_TYPEDEF_OR_REF) },
	},
	[DOTNET_TABLE_MEMBER_REF] = {
		"MemberRef",
		{ C_CODED(DOTNET_CODED_MEMBER_REF_PARENT), C_STR, C_BLOB },
	},
	[DOTNET_TABLE_CONSTANT] = {
		"Constant",
		{ C_U8, C_U8, C_CODED(DOTNET_CODED_HAS_CONSTANT), C_BLOB },
	},
	[DOTNET_TABLE_CUSTOM_ATTRIBUTE] = {
		"CustomAttribute",
		{ C_CODED(DOTNET_CODED_HAS_CUSTOM_ATTRIBUTE), C_CODED(DOTNET_CODED_CUSTOM_ATTRIBUTE_TYPE), C_BLOB },
	},
	[DOTNET_TABLE_FIELD_MARSHAL] = {
		"FieldMarshal",
		{ C_CODED(DOTNET_CODED_HAS_FIELD_MARSHAL), C_BLOB },
	},
	[DOTNET_TABLE_DECL_SECURITY] = {
		"DeclSecurity",
		{ C_U16, C_CODED(DOTNET_CODED_HAS_DECL_SECURITY), C_BLOB },
	},
	[DOTNET_TABLE_CLASS_LAYOUT] = {
		"ClassLayout",
		{ C_U16, C_U32, C_TBL(DOTNET_TABLE_TYPE_DEF) },
	},
	[DOTNET_TABLE_FIELD_LAYOUT] = {
		"FieldLayout",
		{ C_U32, C_TBL(DOTNET_TABLE_FIELD) },
	},
	[DOTNET_TABLE_STAND_ALONE_SIG] = {
		"StandAloneSig",
		{ C_BLOB },
	},
	[DOTNET_TABLE_EVENT_MAP] = {
		"EventMap",
		{ C_TBL(DOTNET_TABLE_TYPE_DEF), C_TBL(DOTNET_TABLE_EVENT) },
	},
	[DOTNET_TABLE_EVENT_PTR] = {
		"EventPtr",
		{ C_TBL(DOTNET_TABLE_EVENT) },
	},
	[DOTNET_TABLE_EVENT] = {
		"Event",
		{ C_U16, C_STR, C_CODED(DOTNET_CODED_TYPEDEF_OR_REF) },
	},
	[DOTNET_TABLE_PROPERTY_MAP] = {
		"PropertyMap",
		{ C_TBL(DOTNET_TABLE_TYPE_DEF), C_TBL(DOTNET_TABLE_PROPERTY) },
	},
	[DOTNET_TABLE_PROPERTY_PTR] = {
		"PropertyPtr",
		{ C_TBL(DOTNET_TABLE_PROPERTY) },
	},
	[DOTNET_TABLE_PROPERTY] = {
		"Property",
		{ C_U16, C_STR, C_BLOB },
	},
	[DOTNET_TABLE_METHOD_SEMANTICS] = {
		"MethodSemantics",
		{ C_U16, C_TBL(DOTNET_TABLE_METHOD_DEF), C_CODED(DOTNET_CODED_HAS_SEMANTICS) },
	},
	[DOTNET_TABLE_METHOD_IMPL] = {
		"MethodImpl",
		{ C_TBL(DOTNET_TABLE_TYPE_DEF), C_CODED(DOTNET_CODED_METHOD_DEF_OR_REF), C_CODED(DOTNET_CODED_METHOD_DEF_OR_REF) },
	},
	[DOTNET_TABLE_MODULE_REF] = {
		"ModuleRef",
		{ C_STR },
	},
	[DOTNET_TABLE_TYPE_SPEC] = {
		"TypeSpec",
		{ C_BLOB },
	},
	[DOTNET_TABLE_IMPL_MAP] = {
		"ImplMap",
		{ C_U16, C_CODED(DOTNET_CODED_MEMBER_FORWARDED), C_STR, C_TBL(DOTNET_TABLE_MODULE_REF) },
	},
	[DOTNET_TABLE_FIELD_RVA] = {
		"FieldRVA",
		{ C_U32, C_TBL(DOTNET_TABLE_FIELD) },
	},
	[DOTNET_TABLE_ENC_LOG] = {
		"EncLog",
		{ C_U32, C_U32 },
	},
	[DOTNET_TABLE_ENC_MAP] = {
		"EncMap",
		{ C_U32 },
	},
	[DOTNET_TABLE_ASSEMBLY] = {
		"Assembly",
		{ C_U32, C_U16, C_U16, C_U16, C_U16, C_U32, C_BLOB, C_STR, C_STR },
	},
	[DOTNET_TABLE_ASSEMBLY_PROCESSOR] = {
		"AssemblyProcessor",
		{ C_U32 },
	},
	[DOTNET_TABLE_ASSEMBLY_OS] = {
		"AssemblyOS",
		{ C_U32, C_U32, C_U32 },
	},
	[DOTNET_TABLE_ASSEMBLY_REF] = {
		"AssemblyRef",
		{ C_U16, C_U16, C_U16, C_U16, C_U32, C_BLOB, C_STR, C_STR, C_BLOB },
	},
	[DOTNET_TABLE_ASSEMBLY_REF_PROCESSOR] = {
		"AssemblyRefProcessor",
		{ C_U32, C_TBL(DOTNET_TABLE_ASSEMBLY_REF) },
	},
	[DOTNET_TABLE_ASSEMBLY_REF_OS] = {
		"AssemblyRefOS",
		{ C_U32, C_U32, C_U32, C_TBL(DOTNET_TABLE_ASSEMBLY_REF) },
	},
	[DOTNET_TABLE_FILE] = {
		"File",
		{ C_U32, C_STR, C_BLOB },
	},
	[DOTNET_TABLE_EXPORTED_TYPE] = {
		"ExportedType",
		{ C_U32, C_U32, C_STR, C_STR, C_CODED(DOTNET_CODED_IMPLEMENTATION) },
	},
	[DOTNET_TABLE_MANIFEST_RESOURCE] = {
		"ManifestResource",
		{ C_U32, C_U32, C_STR, C_CODED(DOTNET_CODED_IMPLEMENTATION) },
	},
	[DOTNET_TABLE_NESTED_CLASS] = {
		"NestedClass",
		{ C_TBL(DOTNET_TABLE_TYPE_DEF), C_TBL(DOTNET_TABLE_TYPE_DEF) },
	},
	[DOTNET_TABLE_GENERIC_PARAM] = {
		"GenericParam",
		{ C_U16, C_U16, C_CODED(DOTNET_CODED_TYPE_OR_METHOD_DEF), C_STR },
	},
	[DOTNET_TABLE_METHOD_SPEC] = {
		"MethodSpec",
		{ C_CODED(DOTNET_CODED_METHOD_DEF_OR_REF), C_BLOB },
	},
	[DOTNET_TABLE_GENERIC_PARAM_CONSTRAINT] = {
		"GenericParamConstraint",
		{ C_TBL(DOTNET_TABLE_GENERIC_PARAM), C_CODED(DOTNET_CODED_TYPEDEF_OR_REF) },
	},
	// Portable PDB v1.0 tables
	[DOTNET_TABLE_DOCUMENT] = {
		"Document",
		{ C_BLOB, C_GUID, C_BLOB, C_GUID },
	},
	[DOTNET_TABLE_METHOD_DEBUG_INFO] = {
		"MethodDebugInformation",
		{ C_TBL(DOTNET_TABLE_DOCUMENT), C_BLOB },
	},
	[DOTNET_TABLE_LOCAL_SCOPE] = {
		"LocalScope",
		{ C_TBL(DOTNET_TABLE_METHOD_DEF), C_TBL(DOTNET_TABLE_IMPORT_SCOPE), C_TBL(DOTNET_TABLE_LOCAL_VARIABLE), C_TBL(DOTNET_TABLE_LOCAL_CONSTANT), C_U32, C_U32 },
	},
	[DOTNET_TABLE_LOCAL_VARIABLE] = {
		"LocalVariable",
		{ C_U16, C_U16, C_STR },
	},
	[DOTNET_TABLE_LOCAL_CONSTANT] = {
		"LocalConstant",
		{ C_STR, C_BLOB },
	},
	[DOTNET_TABLE_IMPORT_SCOPE] = {
		"ImportScope",
		{ C_TBL(DOTNET_TABLE_IMPORT_SCOPE), C_BLOB },
	},
	[DOTNET_TABLE_STATE_MACHINE_METHOD] = {
		"StateMachineMethod",
		{ C_TBL(DOTNET_TABLE_METHOD_DEF), C_TBL(DOTNET_TABLE_METHOD_DEF) },
	},
	[DOTNET_TABLE_CUSTOM_DEBUG_INFO] = {
		"CustomDebugInformation",
		{ C_CODED(DOTNET_CODED_HAS_CUSTOM_DEBUG_INFO), C_GUID, C_BLOB },
	},
};

static void dotnet_stream_free(RzBinDotnetStream *stream) {
	if (!stream) {
		return;
	}
	free(stream->name);
	free(stream);
}

static bool dotnet_read_clr_header(RzBuffer *buf, ut64 paddr, RzBinDotnetClrHeader *h) {
	ut64 off = paddr;
	return rz_buf_read_le32_offset(buf, &off, &h->cb) &&
		h->cb >= DOTNET_CLR_HEADER_MIN_SIZE &&
		rz_buf_read_le16_offset(buf, &off, &h->major_runtime_version) &&
		rz_buf_read_le16_offset(buf, &off, &h->minor_runtime_version) &&
		rz_buf_read_le32_offset(buf, &off, &h->metadata_rva) &&
		rz_buf_read_le32_offset(buf, &off, &h->metadata_size) &&
		rz_buf_read_le32_offset(buf, &off, &h->flags) &&
		rz_buf_read_le32_offset(buf, &off, &h->entry_point_token) &&
		rz_buf_read_le32_offset(buf, &off, &h->resources_rva) &&
		rz_buf_read_le32_offset(buf, &off, &h->resources_size) &&
		rz_buf_read_le32_offset(buf, &off, &h->strong_name_rva) &&
		rz_buf_read_le32_offset(buf, &off, &h->strong_name_size) &&
		rz_buf_read_le32_offset(buf, &off, &h->code_manager_rva) &&
		rz_buf_read_le32_offset(buf, &off, &h->code_manager_size) &&
		rz_buf_read_le32_offset(buf, &off, &h->vtable_fixups_rva) &&
		rz_buf_read_le32_offset(buf, &off, &h->vtable_fixups_size) &&
		rz_buf_read_le32_offset(buf, &off, &h->export_addr_table_jumps_rva) &&
		rz_buf_read_le32_offset(buf, &off, &h->export_addr_table_jumps_size) &&
		rz_buf_read_le32_offset(buf, &off, &h->managed_native_header_rva) &&
		rz_buf_read_le32_offset(buf, &off, &h->managed_native_header_size);
}

static bool dotnet_read_stream_name(RzBuffer *buf, ut64 *off, ut64 limit, char **name_out) {
	if (*off >= limit) {
		return false;
	}
	char tmp[DOTNET_MAX_STREAM_NAME_LEN + 1] = { 0 };
	ut32 len = 0;
	bool found_nul = false;
	while (len < DOTNET_MAX_STREAM_NAME_LEN && *off + len < limit) {
		ut8 ch = 0;
		if (!rz_buf_read8_at(buf, *off + len, &ch)) {
			return false;
		}
		tmp[len++] = (char)ch;
		if (ch == '\0') {
			found_nul = true;
			break;
		}
	}
	if (!found_nul) {
		return false;
	}
	ut32 padded = (len + (DOTNET_STREAM_NAME_ALIGN - 1u)) & ~(DOTNET_STREAM_NAME_ALIGN - 1u);
	if (padded > limit - *off) {
		return false;
	}
	*off += padded;
	*name_out = rz_str_dup(tmp);
	return *name_out != NULL;
}

static RzBuffer *dotnet_slice_stream(RzBuffer *buf, ut64 md_paddr, ut64 buf_size, const RzBinDotnetStream *s) {
	if (!s || !s->size || UT64_ADD_OVFCHK(md_paddr, s->offset)) {
		return NULL;
	}
	ut64 start = md_paddr + s->offset;
	if (start >= buf_size) {
		return NULL;
	}
	ut64 size = RZ_MIN((ut64)s->size, buf_size - start);
	return rz_buf_new_slice(buf, start, size);
}

static ut8 dotnet_col_width(const RzBinDotnetObj *clr, RzBinDotnetTableId owner, const DotnetColSpec *col) {
	switch (col->kind) {
	case COL_NONE:
		return 0;
	case COL_U8:
		return sizeof(ut8);
	case COL_U16:
		return sizeof(ut16);
	case COL_U32:
		return sizeof(ut32);
	case COL_STR:
		return clr->string_idx_size;
	case COL_GUID:
		return clr->guid_idx_size;
	case COL_BLOB:
		return clr->blob_idx_size;
	case COL_TABLE: {
		RzBinDotnetTableId target = (RzBinDotnetTableId)col->param;
		// In uncompressed #- streams, list columns index the corresponding *Ptr table when present.
		if (owner == DOTNET_TABLE_TYPE_DEF && target == DOTNET_TABLE_FIELD && clr->tables[DOTNET_TABLE_FIELD_PTR].present) {
			target = DOTNET_TABLE_FIELD_PTR;
		} else if (owner == DOTNET_TABLE_TYPE_DEF && target == DOTNET_TABLE_METHOD_DEF && clr->tables[DOTNET_TABLE_METHOD_PTR].present) {
			target = DOTNET_TABLE_METHOD_PTR;
		} else if (owner == DOTNET_TABLE_METHOD_DEF && target == DOTNET_TABLE_PARAM && clr->tables[DOTNET_TABLE_PARAM_PTR].present) {
			target = DOTNET_TABLE_PARAM_PTR;
		} else if (owner == DOTNET_TABLE_EVENT_MAP && target == DOTNET_TABLE_EVENT && clr->tables[DOTNET_TABLE_EVENT_PTR].present) {
			target = DOTNET_TABLE_EVENT_PTR;
		} else if (owner == DOTNET_TABLE_PROPERTY_MAP && target == DOTNET_TABLE_PROPERTY && clr->tables[DOTNET_TABLE_PROPERTY_PTR].present) {
			target = DOTNET_TABLE_PROPERTY_PTR;
		}
		return clr->tables[target].row_count > DOTNET_SMALL_TABLE_MAX_ROWS ? DOTNET_INDEX_SIZE_WIDE : DOTNET_INDEX_SIZE_SMALL;
	}
	case COL_CODED:
		return clr->coded_index_sizes[col->param];
	}
	return 0;
}

static bool dotnet_parse_tables(RzBinDotnetObj *clr) {
	if (!clr->tables_buf) {
		return false;
	}
	RzBuffer *tb = clr->tables_buf;
	ut64 tb_size = rz_buf_size(tb);
	ut64 off = 0;

	RzBinDotnetTablesHeader *th = &clr->tables_header;
	if (!rz_buf_read_le32_offset(tb, &off, &th->reserved1) ||
		!rz_buf_read8_offset(tb, &off, &th->major_version) ||
		!rz_buf_read8_offset(tb, &off, &th->minor_version) ||
		!rz_buf_read8_offset(tb, &off, &th->heap_sizes) ||
		!rz_buf_read8_offset(tb, &off, &th->reserved2) ||
		!rz_buf_read_le64_offset(tb, &off, &th->valid) ||
		!rz_buf_read_le64_offset(tb, &off, &th->sorted)) {
		return false;
	}

	clr->string_idx_size = (th->heap_sizes & DOTNET_HEAP_STRINGS_WIDE) ? DOTNET_INDEX_SIZE_WIDE : DOTNET_INDEX_SIZE_SMALL;
	clr->guid_idx_size = (th->heap_sizes & DOTNET_HEAP_GUID_WIDE) ? DOTNET_INDEX_SIZE_WIDE : DOTNET_INDEX_SIZE_SMALL;
	clr->blob_idx_size = (th->heap_sizes & DOTNET_HEAP_BLOB_WIDE) ? DOTNET_INDEX_SIZE_WIDE : DOTNET_INDEX_SIZE_SMALL;

	for (ut32 i = 0; i < DOTNET_TABLE_COUNT; i++) {
		if (!((th->valid >> i) & 1ull)) {
			continue;
		}
		if (!table_schemas[i].name) {
			RZ_LOG_WARN("dotnet: unknown metadata table bit 0x%02x\n", i);
			return false;
		}
		ut32 rows = 0;
		if (!rz_buf_read_le32_offset(tb, &off, &rows)) {
			return false;
		}
		clr->tables[i].present = true;
		clr->tables[i].sorted = ((th->sorted >> i) & 1ull) != 0;
		clr->tables[i].row_count = rows;
	}

	// Undocumented ExtraData uint32 emitted when HeapSizes bit 0x40 is set.
	if (th->heap_sizes & DOTNET_HEAP_EXTRA_DATA) {
		if (!rz_buf_read_le32_offset(tb, &off, &th->extra_data)) {
			return false;
		}
		th->has_extra_data = true;
	}

	for (ut32 c = 0; c < DOTNET_CODED_COUNT; c++) {
		const DotnetCodedIndexDesc *desc = &coded_index_descs[c];
		ut32 max_rows = 0;
		for (ut8 k = 0; k < desc->count; k++) {
			RzBinDotnetTableId tid = desc->tables[k];
			if (tid < DOTNET_TABLE_COUNT && clr->tables[tid].row_count > max_rows) {
				max_rows = clr->tables[tid].row_count;
			}
		}
		ut32 limit = 1u << (DOTNET_SMALL_INDEX_BITS - desc->tag_bits);
		clr->coded_index_sizes[c] = (max_rows >= limit) ? DOTNET_INDEX_SIZE_WIDE : DOTNET_INDEX_SIZE_SMALL;
	}

	for (ut32 i = 0; i < DOTNET_TABLE_COUNT; i++) {
		if (!clr->tables[i].present) {
			continue;
		}
		const DotnetTableSchema *schema = &table_schemas[i];
		ut32 row_size = 0;
		for (ut8 col = 0; col < DOTNET_MAX_TABLE_COLS && schema->cols[col].kind != COL_NONE; col++) {
			row_size += dotnet_col_width(clr, (RzBinDotnetTableId)i, &schema->cols[col]);
		}
		clr->tables[i].offset = off;
		clr->tables[i].row_size = row_size;
		if (UT64_MUL_OVFCHK((ut64)clr->tables[i].row_count, (ut64)row_size)) {
			return false;
		}
		ut64 total_bytes = (ut64)clr->tables[i].row_count * (ut64)row_size;
		if (total_bytes > tb_size - off) {
			RZ_LOG_WARN("dotnet: table %s exceeds #%c stream bounds\n",
				schema->name, th->compressed ? '~' : '-');
			return false;
		}
		off += total_bytes;
	}

	clr->has_tables = true;
	ut32 nested_count = clr->tables[DOTNET_TABLE_NESTED_CLASS].present
		? clr->tables[DOTNET_TABLE_NESTED_CLASS].row_count
		: 0;
	if (nested_count > 0) {
		clr->nested_enclosing = ht_uu_new();
		if (clr->nested_enclosing) {
			for (ut32 i = 1; i <= nested_count; i++) {
				RzBinDotnetNestedClassRow row;
				if (rz_bin_dotnet_read_nested_class(clr, i, &row) && row.nested_class != 0) {
					ht_uu_insert(clr->nested_enclosing, row.nested_class, row.enclosing_class);
				}
			}
		}
	}
	return true;
}

static bool dotnet_parse_metadata(RzBinDotnetObj *clr, RzBuffer *buf, ut64 md_paddr) {
	ut64 buf_size = rz_buf_size(buf);
	if (!md_paddr || md_paddr >= buf_size) {
		return false;
	}
	ut64 md_limit = buf_size;
	if (clr->header.metadata_size && !UT64_ADD_OVFCHK(md_paddr, clr->header.metadata_size)) {
		md_limit = RZ_MIN(buf_size, md_paddr + clr->header.metadata_size);
	}

	ut64 off = md_paddr;
	ut32 ver_len = 0;
	RzBinDotnetMetadataHeader *mh = &clr->metadata_header;
	if (!rz_buf_read_le32_offset(buf, &off, &mh->signature) ||
		mh->signature != DOTNET_METADATA_SIGNATURE ||
		!rz_buf_read_le16_offset(buf, &off, &mh->major_version) ||
		!rz_buf_read_le16_offset(buf, &off, &mh->minor_version) ||
		!rz_buf_read_le32_offset(buf, &off, &mh->reserved) ||
		!rz_buf_read_le32_offset(buf, &off, &ver_len)) {
		return false;
	}

	if (ver_len > DOTNET_MAX_VERSION_LEN || ver_len > md_limit - off) {
		return false;
	}
	if (ver_len > 0) {
		mh->version = calloc(1, (size_t)ver_len + 1);
		if (!mh->version) {
			return false;
		}
		if (!rz_buf_read_offset(buf, &off, (ut8 *)mh->version, ver_len)) {
			RZ_FREE(mh->version);
			return false;
		}
	}

	if (!rz_buf_read_le16_offset(buf, &off, &mh->flags) ||
		!rz_buf_read_le16_offset(buf, &off, &mh->stream_count)) {
		RZ_FREE(mh->version);
		return false;
	}

	ut16 n_streams = RZ_MIN(mh->stream_count, (ut16)DOTNET_MAX_STREAMS);
	clr->streams = rz_pvector_new((RzPVectorFree)dotnet_stream_free);
	if (!clr->streams) {
		RZ_FREE(mh->version);
		return false;
	}

	for (ut16 i = 0; i < n_streams; i++) {
		ut32 s_off = 0;
		ut32 s_size = 0;
		char *s_name = NULL;
		if (off > md_limit || md_limit - off < DOTNET_STREAM_HEADER_FIXED_SIZE ||
			!rz_buf_read_le32_offset(buf, &off, &s_off) ||
			!rz_buf_read_le32_offset(buf, &off, &s_size) ||
			!dotnet_read_stream_name(buf, &off, md_limit, &s_name)) {
			break;
		}
		RzBinDotnetStream *s = RZ_NEW0(RzBinDotnetStream);
		if (!s) {
			free(s_name);
			break;
		}
		s->offset = s_off;
		s->size = s_size;
		s->name = s_name;
		rz_pvector_push(clr->streams, s);

		if ((RZ_STR_EQ(s_name, "#~") || RZ_STR_EQ(s_name, "#-")) && !clr->tables_stream) {
			clr->tables_stream = s;
			clr->tables_header.compressed = RZ_STR_EQ(s_name, "#~");
		} else if (RZ_STR_EQ(s_name, "#Strings") && !clr->strings_stream) {
			clr->strings_stream = s;
		} else if (RZ_STR_EQ(s_name, "#US") && !clr->us_stream) {
			clr->us_stream = s;
		} else if (RZ_STR_EQ(s_name, "#Blob") && !clr->blob_stream) {
			clr->blob_stream = s;
		} else if (RZ_STR_EQ(s_name, "#GUID") && !clr->guid_stream) {
			clr->guid_stream = s;
		}
	}

	clr->metadata_paddr = md_paddr;
	clr->has_metadata = true;

	clr->strings_buf = dotnet_slice_stream(buf, md_paddr, buf_size, clr->strings_stream);
	clr->us_buf = dotnet_slice_stream(buf, md_paddr, buf_size, clr->us_stream);
	clr->blob_buf = dotnet_slice_stream(buf, md_paddr, buf_size, clr->blob_stream);
	clr->guid_buf = dotnet_slice_stream(buf, md_paddr, buf_size, clr->guid_stream);
	clr->tables_buf = dotnet_slice_stream(buf, md_paddr, buf_size, clr->tables_stream);

	if (clr->tables_buf) {
		dotnet_parse_tables(clr);
	}
	return true;
}

/**
 * \brief Parse a .NET CLR header and ECMA-335 metadata root from \p buf.
 *
 * \param buf Binary buffer containing the PE image.
 * \param clr_hdr_paddr Physical file offset of the IMAGE_COR20_HEADER.
 * \param rva_to_paddr Callback translating an RVA to a physical offset in \p buf.
 * \param rva_ctx Opaque context passed to \p rva_to_paddr.
 * \return Newly allocated RzBinDotnetObj, or NULL if no valid CLR header is present.
 */
RZ_IPI RZ_OWN RzBinDotnetObj *rz_bin_dotnet_new(RZ_NONNULL RzBuffer *buf, ut64 clr_hdr_paddr,
	RZ_NONNULL RzBinDotnetRvaToPaddr rva_to_paddr, void *rva_ctx) {
	rz_return_val_if_fail(buf && rva_to_paddr, NULL);

	RzBinDotnetObj *clr = RZ_NEW0(RzBinDotnetObj);
	if (!clr) {
		return NULL;
	}
	if (!dotnet_read_clr_header(buf, clr_hdr_paddr, &clr->header)) {
		free(clr);
		return NULL;
	}
	if (clr->header.metadata_rva) {
		ut64 md_paddr = rva_to_paddr(rva_ctx, clr->header.metadata_rva);
		dotnet_parse_metadata(clr, buf, md_paddr);
	}
	return clr;
}

/**
 * \brief Free a parsed RzBinDotnetObj and all owned metadata buffers.
 */
RZ_IPI void rz_bin_dotnet_free(RZ_NULLABLE RzBinDotnetObj *clr) {
	if (!clr) {
		return;
	}
	free(clr->metadata_header.version);
	ht_uu_free(clr->nested_enclosing);
	rz_pvector_free(clr->streams);
	rz_buf_free(clr->tables_buf);
	rz_buf_free(clr->strings_buf);
	rz_buf_free(clr->us_buf);
	rz_buf_free(clr->blob_buf);
	rz_buf_free(clr->guid_buf);
	free(clr);
}

/**
 * \brief Decode an ECMA-335 II.23.2 compressed unsigned integer at \p *off.
 *
 * Advances \p *off on success.
 */
RZ_IPI bool rz_bin_dotnet_read_compressed_u32(RZ_NONNULL RzBuffer *buf, RZ_NONNULL ut64 *off, RZ_NONNULL ut32 *val_out) {
	rz_return_val_if_fail(buf && off && val_out, false);
	ut8 b[DOTNET_COMPRESSED_MAX_BYTES] = { 0 };
	st64 n = rz_buf_read_at(buf, *off, b, sizeof(b));
	if (n < 1) {
		return false;
	}
	if ((b[0] & DOTNET_COMPRESSED_1B_MASK) == 0) {
		*val_out = b[0];
		*off += 1;
		return true;
	}
	if ((b[0] & DOTNET_COMPRESSED_2B_MASK) == DOTNET_COMPRESSED_2B_TAG && n >= DOTNET_COMPRESSED_2B_LEN) {
		*val_out = rz_read_be16(b) & DOTNET_COMPRESSED_2B_VAL_MASK;
		*off += DOTNET_COMPRESSED_2B_LEN;
		return true;
	}
	if ((b[0] & DOTNET_COMPRESSED_4B_MASK) == DOTNET_COMPRESSED_4B_TAG && n >= DOTNET_COMPRESSED_4B_LEN) {
		*val_out = rz_read_be32(b) & DOTNET_COMPRESSED_4B_VAL_MASK;
		*off += DOTNET_COMPRESSED_4B_LEN;
		return true;
	}
	return false;
}

/**
 * \brief Parse a Tiny or Fat CIL method header at \p paddr (ECMA-335 II.25.4).
 */
RZ_IPI bool rz_bin_dotnet_read_method_header(RZ_NONNULL RzBuffer *buf, ut64 paddr, RZ_NONNULL RzBinDotnetMethodHeader *out) {
	rz_return_val_if_fail(buf && out, false);
	ZERO_FILL(*out);

	ut8 first = 0;
	if (!rz_buf_read8_at(buf, paddr, &first)) {
		return false;
	}

	ut8 fmt = first & DOTNET_METHOD_HEADER_FORMAT_MASK;
	if (fmt == DOTNET_METHOD_HEADER_TINY) {
		out->flags = first & DOTNET_METHOD_HEADER_FORMAT_MASK;
		out->max_stack = DOTNET_METHOD_TINY_MAX_STACK;
		out->code_size = first >> DOTNET_METHOD_TINY_SIZE_SHIFT;
		out->header_size = DOTNET_METHOD_TINY_HEADER_SIZE;
		out->is_fat = false;
		return true;
	}
	if (fmt == DOTNET_METHOD_HEADER_FAT) {
		ut64 off = paddr;
		ut16 flags_and_size = 0;
		if (!rz_buf_read_le16_offset(buf, &off, &flags_and_size) ||
			!rz_buf_read_le16_offset(buf, &off, &out->max_stack) ||
			!rz_buf_read_le32_offset(buf, &off, &out->code_size) ||
			!rz_buf_read_le32_offset(buf, &off, &out->local_var_sig_tok)) {
			return false;
		}
		ut32 hdr_dwords = flags_and_size >> DOTNET_METHOD_FAT_SIZE_SHIFT;
		if (hdr_dwords < DOTNET_METHOD_FAT_MIN_DWORDS) {
			return false;
		}
		out->flags = flags_and_size & DOTNET_METHOD_FAT_FLAGS_MASK;
		out->header_size = hdr_dwords * DOTNET_METHOD_FAT_DWORD_SIZE;
		out->is_fat = true;
		out->has_more_sects = (out->flags & DOTNET_METHOD_HEADER_MORE_SECTS) != 0;
		return true;
	}
	return false;
}

/**
 * \brief Parse Fat CIL method exception-handling data sections (ECMA-335 II.25.4.5).
 */
RZ_IPI bool rz_bin_dotnet_read_method_eh(RZ_NONNULL RzBuffer *buf, ut64 method_paddr,
	RZ_NONNULL const RzBinDotnetMethodHeader *hdr, RZ_NONNULL RzVector /*<RzBinDotnetEhClause>*/ *out) {
	rz_return_val_if_fail(buf && hdr && out, false);
	if (!hdr->is_fat || !hdr->has_more_sects) {
		return false;
	}
	ut64 buf_size = rz_buf_size(buf);
	ut64 end_of_code = method_paddr;
	if (UT64_ADD_OVFCHK(end_of_code, hdr->header_size)) {
		return false;
	}
	end_of_code += hdr->header_size;
	if (UT64_ADD_OVFCHK(end_of_code, hdr->code_size)) {
		return false;
	}
	end_of_code += hdr->code_size;
	if (end_of_code >= buf_size) {
		return false;
	}
	ut64 sect_off = RZ_ROUND(end_of_code, DOTNET_METHOD_SECT_ALIGN);

	bool any = false;
	for (ut32 iter = 0; iter < DOTNET_METHOD_SECT_MAX_COUNT && sect_off + DOTNET_METHOD_SECT_HEADER_SIZE <= buf_size; iter++) {
		ut8 kind = 0;
		if (!rz_buf_read8_at(buf, sect_off, &kind)) {
			break;
		}
		bool is_fat_sect = (kind & DOTNET_METHOD_SECT_FAT_FORMAT) != 0;
		ut32 data_size = 0;
		if (is_fat_sect) {
			ut8 szb[DOTNET_METHOD_SECT_FAT_SIZE_BYTES] = { 0 };
			if (rz_buf_read_at(buf, sect_off + 1, szb, sizeof(szb)) != (st64)sizeof(szb)) {
				break;
			}
			data_size = rz_read_le24(szb);
		} else {
			ut8 sz1 = 0;
			if (!rz_buf_read8_at(buf, sect_off + 1, &sz1)) {
				break;
			}
			data_size = sz1;
		}
		if (data_size < DOTNET_METHOD_SECT_HEADER_SIZE || data_size > buf_size - sect_off) {
			break;
		}

		if ((kind & DOTNET_METHOD_SECT_KIND_MASK) == DOTNET_METHOD_SECT_EH_TABLE) {
			ut64 coff = sect_off + DOTNET_METHOD_SECT_HEADER_SIZE;
			ut32 clause_size = is_fat_sect ? DOTNET_EH_CLAUSE_FAT_SIZE : DOTNET_EH_CLAUSE_SMALL_SIZE;
			ut32 n_clauses = (data_size - DOTNET_METHOD_SECT_HEADER_SIZE) / clause_size;
			for (ut32 i = 0; i < n_clauses; i++) {
				RzBinDotnetEhClause cl = { 0 };
				if (is_fat_sect) {
					if (!rz_buf_read_le32_offset(buf, &coff, &cl.flags) ||
						!rz_buf_read_le32_offset(buf, &coff, &cl.try_offset) ||
						!rz_buf_read_le32_offset(buf, &coff, &cl.try_length) ||
						!rz_buf_read_le32_offset(buf, &coff, &cl.handler_offset) ||
						!rz_buf_read_le32_offset(buf, &coff, &cl.handler_length) ||
						!rz_buf_read_le32_offset(buf, &coff, &cl.class_token_or_filter)) {
						break;
					}
				} else {
					ut16 flags16 = 0, try_off16 = 0, hdl_off16 = 0;
					ut8 try_len8 = 0, hdl_len8 = 0;
					if (!rz_buf_read_le16_offset(buf, &coff, &flags16) ||
						!rz_buf_read_le16_offset(buf, &coff, &try_off16) ||
						!rz_buf_read8_offset(buf, &coff, &try_len8) ||
						!rz_buf_read_le16_offset(buf, &coff, &hdl_off16) ||
						!rz_buf_read8_offset(buf, &coff, &hdl_len8) ||
						!rz_buf_read_le32_offset(buf, &coff, &cl.class_token_or_filter)) {
						break;
					}
					cl.flags = flags16;
					cl.try_offset = try_off16;
					cl.try_length = try_len8;
					cl.handler_offset = hdl_off16;
					cl.handler_length = hdl_len8;
				}
				rz_vector_push(out, &cl);
				any = true;
			}
		}

		if (!(kind & DOTNET_METHOD_SECT_MORE_SECTS)) {
			break;
		}
		if (sect_off + data_size >= buf_size) {
			break;
		}
		ut64 next_off = RZ_ROUND(sect_off + data_size, DOTNET_METHOD_SECT_ALIGN);
		if (next_off <= sect_off) {
			break;
		}
		sect_off = next_off;
	}
	return any;
}

/**
 * \brief Read a NUL-terminated UTF-8 string from the `#Strings` heap at byte offset \p idx.
 */
RZ_IPI RZ_OWN char *rz_bin_dotnet_get_string(RZ_NONNULL const RzBinDotnetObj *clr, ut32 idx) {
	rz_return_val_if_fail(clr, NULL);
	if (!clr->strings_buf || idx >= rz_buf_size(clr->strings_buf)) {
		return NULL;
	}
	return rz_buf_get_string(clr->strings_buf, idx);
}

/**
 * \brief Decode a single UTF-16LE user string from `#US` at byte \p offset.
 */
RZ_IPI RZ_OWN char *rz_bin_dotnet_get_us_string(RZ_NONNULL const RzBinDotnetObj *clr, ut32 offset) {
	rz_return_val_if_fail(clr, NULL);
	if (!clr->us_buf || offset == 0) {
		return NULL;
	}
	ut64 us_size = rz_buf_size(clr->us_buf);
	if (offset >= us_size) {
		return NULL;
	}
	ut64 data_off = offset;
	ut32 blob_len = 0;
	if (!rz_bin_dotnet_read_compressed_u32(clr->us_buf, &data_off, &blob_len) ||
		blob_len > us_size - data_off) {
		return NULL;
	}
	ut32 str_bytes = blob_len & ~(DOTNET_UTF16_CHAR_SIZE - 1u);
	if (str_bytes < DOTNET_UTF16_CHAR_SIZE) {
		return rz_str_dup("");
	}
	ut8 *raw = malloc(str_bytes);
	if (!raw) {
		return NULL;
	}
	char *utf8 = NULL;
	if (rz_buf_read_at(clr->us_buf, data_off, raw, str_bytes) == (st64)str_bytes) {
		utf8 = (char *)rz_str_utf16_to_utf8(raw, str_bytes, false);
	}
	free(raw);
	return utf8;
}

/**
 * \brief Format a 1-based `#GUID` heap entry into a canonical UUID string.
 */
RZ_IPI bool rz_bin_dotnet_get_guid(RZ_NONNULL const RzBinDotnetObj *clr, ut32 idx, char out[DOTNET_GUID_STR_LEN]) {
	rz_return_val_if_fail(clr && out, false);
	if (!clr->guid_buf || idx == 0) {
		return false;
	}
	ut64 off = (ut64)(idx - 1u) * DOTNET_GUID_SIZE;
	ut8 g[DOTNET_GUID_SIZE] = { 0 };
	if (rz_buf_read_at(clr->guid_buf, off, g, sizeof(g)) != (st64)sizeof(g)) {
		return false;
	}
	ut32 d1 = rz_read_le32(g);
	ut16 d2 = rz_read_le16(g + DOTNET_GUID_DATA2_OFF);
	ut16 d3 = rz_read_le16(g + DOTNET_GUID_DATA3_OFF);
	snprintf(out, DOTNET_GUID_STR_LEN,
		"%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
		d1, d2, d3, g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]);
	return true;
}

/**
 * \brief Locate a compressed-length entry in the `#Blob` heap at offset \p idx.
 */
RZ_IPI bool rz_bin_dotnet_get_blob(RZ_NONNULL const RzBinDotnetObj *clr, ut32 idx, RZ_NONNULL ut64 *off_out, RZ_NONNULL ut32 *len_out) {
	rz_return_val_if_fail(clr && off_out && len_out, false);
	if (!clr->blob_buf || idx == 0) {
		return false;
	}
	ut64 blob_size = rz_buf_size(clr->blob_buf);
	if (idx >= blob_size) {
		return false;
	}
	ut64 off = idx;
	ut32 len = 0;
	if (!rz_bin_dotnet_read_compressed_u32(clr->blob_buf, &off, &len) || len > blob_size - off) {
		return false;
	}
	*off_out = off;
	*len_out = len;
	return true;
}

/**
 * \brief Return the number of rows in metadata table \p table_id, or 0 if absent.
 */
RZ_IPI ut32 rz_bin_dotnet_table_row_count(RZ_NONNULL const RzBinDotnetObj *clr, RzBinDotnetTableId table_id) {
	rz_return_val_if_fail(clr, 0);
	if (!clr->has_tables || table_id >= DOTNET_TABLE_COUNT) {
		return 0;
	}
	return clr->tables[table_id].row_count;
}

/**
 * \brief Decode a raw coded-index value into its target metadata table and 1-based RID.
 */
RZ_IPI bool rz_bin_dotnet_decode_coded_index(RzBinDotnetCodedIndex kind, ut32 raw,
	RZ_NONNULL RzBinDotnetTableId *table_out, RZ_NONNULL ut32 *rid_out) {
	rz_return_val_if_fail(table_out && rid_out, false);
	if (kind >= DOTNET_CODED_COUNT || raw == 0) {
		return false;
	}
	const DotnetCodedIndexDesc *desc = &coded_index_descs[kind];
	ut32 tag = raw & ((1u << desc->tag_bits) - 1u);
	ut32 rid = raw >> desc->tag_bits;
	if (tag >= desc->count || desc->tables[tag] == UNUSED_TABLE || rid == 0) {
		return false;
	}
	*table_out = desc->tables[tag];
	*rid_out = rid;
	return true;
}

/**
 * \brief Read all columns of 1-based row \p rid from metadata table \p table_id.
 */
RZ_IPI bool rz_bin_dotnet_table_read_row(RZ_NONNULL const RzBinDotnetObj *clr, RzBinDotnetTableId table_id,
	ut32 rid, ut32 out_cols[DOTNET_MAX_TABLE_COLS]) {
	rz_return_val_if_fail(clr && out_cols, false);
	if (!clr->has_tables || !clr->tables_buf || table_id >= DOTNET_TABLE_COUNT) {
		return false;
	}
	const RzBinDotnetTable *tbl = &clr->tables[table_id];
	if (!tbl->present || rid == 0 || rid > tbl->row_count) {
		return false;
	}
	const DotnetTableSchema *schema = &table_schemas[table_id];
	ut64 off = tbl->offset + (ut64)(rid - 1u) * (ut64)tbl->row_size;
	for (ut8 c = 0; c < DOTNET_MAX_TABLE_COLS && schema->cols[c].kind != COL_NONE; c++) {
		ut8 w = dotnet_col_width(clr, table_id, &schema->cols[c]);
		if (w == sizeof(ut8)) {
			ut8 v = 0;
			if (!rz_buf_read8_offset(clr->tables_buf, &off, &v)) {
				return false;
			}
			out_cols[c] = v;
		} else if (w == sizeof(ut16)) {
			ut16 v = 0;
			if (!rz_buf_read_le16_offset(clr->tables_buf, &off, &v)) {
				return false;
			}
			out_cols[c] = v;
		} else {
			ut32 v = 0;
			if (!rz_buf_read_le32_offset(clr->tables_buf, &off, &v)) {
				return false;
			}
			out_cols[c] = v;
		}
	}
	return true;
}

/**
 * \brief Read 1-based row \p rid from the `Module` metadata table (0x00).
 */
RZ_IPI bool rz_bin_dotnet_read_module(RZ_NONNULL const RzBinDotnetObj *clr, ut32 rid, RZ_NONNULL RzBinDotnetModuleRow *out) {
	rz_return_val_if_fail(clr && out, false);
	ut32 c[DOTNET_MAX_TABLE_COLS] = { 0 };
	if (!rz_bin_dotnet_table_read_row(clr, DOTNET_TABLE_MODULE, rid, c)) {
		return false;
	}
	out->generation = (ut16)c[0];
	out->name = c[1];
	out->mvid = c[2];
	out->enc_id = c[3];
	out->enc_base_id = c[4];
	return true;
}

/**
 * \brief Read 1-based row \p rid from the `TypeRef` metadata table (0x01).
 */
RZ_IPI bool rz_bin_dotnet_read_typeref(RZ_NONNULL const RzBinDotnetObj *clr, ut32 rid, RZ_NONNULL RzBinDotnetTypeRefRow *out) {
	rz_return_val_if_fail(clr && out, false);
	ut32 c[DOTNET_MAX_TABLE_COLS] = { 0 };
	if (!rz_bin_dotnet_table_read_row(clr, DOTNET_TABLE_TYPE_REF, rid, c)) {
		return false;
	}
	out->resolution_scope = c[0];
	out->name = c[1];
	out->namespace_ = c[2];
	return true;
}

/**
 * \brief Read 1-based row \p rid from the `TypeDef` metadata table (0x02).
 */
RZ_IPI bool rz_bin_dotnet_read_typedef(RZ_NONNULL const RzBinDotnetObj *clr, ut32 rid, RZ_NONNULL RzBinDotnetTypeDefRow *out) {
	rz_return_val_if_fail(clr && out, false);
	ut32 c[DOTNET_MAX_TABLE_COLS] = { 0 };
	if (!rz_bin_dotnet_table_read_row(clr, DOTNET_TABLE_TYPE_DEF, rid, c)) {
		return false;
	}
	out->flags = c[0];
	out->name = c[1];
	out->namespace_ = c[2];
	out->extends = c[3];
	out->field_list = c[4];
	out->method_list = c[5];
	return true;
}

/**
 * \brief Read 1-based row \p rid from the `Field` metadata table (0x04).
 */
RZ_IPI bool rz_bin_dotnet_read_field(RZ_NONNULL const RzBinDotnetObj *clr, ut32 rid, RZ_NONNULL RzBinDotnetFieldRow *out) {
	rz_return_val_if_fail(clr && out, false);
	ut32 c[DOTNET_MAX_TABLE_COLS] = { 0 };
	if (!rz_bin_dotnet_table_read_row(clr, DOTNET_TABLE_FIELD, rid, c)) {
		return false;
	}
	out->flags = (ut16)c[0];
	out->name = c[1];
	out->signature = c[2];
	return true;
}

/**
 * \brief Read 1-based row \p rid from the `FieldRVA` metadata table (0x1D).
 */
RZ_IPI bool rz_bin_dotnet_read_field_rva(RZ_NONNULL const RzBinDotnetObj *clr, ut32 rid, RZ_NONNULL RzBinDotnetFieldRvaRow *out) {
	rz_return_val_if_fail(clr && out, false);
	ut32 c[DOTNET_MAX_TABLE_COLS] = { 0 };
	if (!rz_bin_dotnet_table_read_row(clr, DOTNET_TABLE_FIELD_RVA, rid, c)) {
		return false;
	}
	out->rva = c[0];
	out->field = c[1];
	return true;
}

/**
 * \brief Read 1-based row \p rid from the `MethodDef` metadata table (0x06).
 */
RZ_IPI bool rz_bin_dotnet_read_methoddef(RZ_NONNULL const RzBinDotnetObj *clr, ut32 rid, RZ_NONNULL RzBinDotnetMethodDefRow *out) {
	rz_return_val_if_fail(clr && out, false);
	ut32 c[DOTNET_MAX_TABLE_COLS] = { 0 };
	if (!rz_bin_dotnet_table_read_row(clr, DOTNET_TABLE_METHOD_DEF, rid, c)) {
		return false;
	}
	out->rva = c[0];
	out->impl_flags = (ut16)c[1];
	out->flags = (ut16)c[2];
	out->name = c[3];
	out->signature = c[4];
	out->param_list = c[5];
	return true;
}

/**
 * \brief Read 1-based row \p rid from the `MemberRef` metadata table (0x0A).
 */
RZ_IPI bool rz_bin_dotnet_read_memberref(RZ_NONNULL const RzBinDotnetObj *clr, ut32 rid, RZ_NONNULL RzBinDotnetMemberRefRow *out) {
	rz_return_val_if_fail(clr && out, false);
	ut32 c[DOTNET_MAX_TABLE_COLS] = { 0 };
	if (!rz_bin_dotnet_table_read_row(clr, DOTNET_TABLE_MEMBER_REF, rid, c)) {
		return false;
	}
	out->class_ = c[0];
	out->name = c[1];
	out->signature = c[2];
	return true;
}

/**
 * \brief Read 1-based row \p rid from the `Constant` metadata table (0x0B).
 */
RZ_IPI bool rz_bin_dotnet_read_constant(RZ_NONNULL const RzBinDotnetObj *clr, ut32 rid, RZ_NONNULL RzBinDotnetConstantRow *out) {
	rz_return_val_if_fail(clr && out, false);
	ut32 c[DOTNET_MAX_TABLE_COLS] = { 0 };
	if (!rz_bin_dotnet_table_read_row(clr, DOTNET_TABLE_CONSTANT, rid, c)) {
		return false;
	}
	out->type = (ut8)c[0];
	out->parent = c[2];
	out->value = c[3];
	return true;
}

/**
 * \brief Read 1-based row \p rid from the `ImplMap` metadata table (0x1C).
 */
RZ_IPI bool rz_bin_dotnet_read_implmap(RZ_NONNULL const RzBinDotnetObj *clr, ut32 rid, RZ_NONNULL RzBinDotnetImplMapRow *out) {
	rz_return_val_if_fail(clr && out, false);
	ut32 c[DOTNET_MAX_TABLE_COLS] = { 0 };
	if (!rz_bin_dotnet_table_read_row(clr, DOTNET_TABLE_IMPL_MAP, rid, c)) {
		return false;
	}
	out->mapping_flags = (ut16)c[0];
	out->member_forwarded = c[1];
	out->import_name = c[2];
	out->import_scope = c[3];
	return true;
}

/**
 * \brief Read 1-based row \p rid from the `MethodSpec` metadata table (0x2B).
 */
RZ_IPI bool rz_bin_dotnet_read_methodspec(RZ_NONNULL const RzBinDotnetObj *clr, ut32 rid, RZ_NONNULL RzBinDotnetMethodSpecRow *out) {
	rz_return_val_if_fail(clr && out, false);
	ut32 c[DOTNET_MAX_TABLE_COLS] = { 0 };
	if (!rz_bin_dotnet_table_read_row(clr, DOTNET_TABLE_METHOD_SPEC, rid, c)) {
		return false;
	}
	out->method = c[0];
	out->instantiation = c[1];
	return true;
}

/**
 * \brief Read the `#Blob` signature index of 1-based row \p rid from `TypeSpec` (0x1B).
 */
RZ_IPI bool rz_bin_dotnet_read_typespec(RZ_NONNULL const RzBinDotnetObj *clr, ut32 rid, RZ_NONNULL ut32 *sig_out) {
	rz_return_val_if_fail(clr && sig_out, false);
	ut32 c[DOTNET_MAX_TABLE_COLS] = { 0 };
	if (!rz_bin_dotnet_table_read_row(clr, DOTNET_TABLE_TYPE_SPEC, rid, c)) {
		return false;
	}
	*sig_out = c[0];
	return true;
}

/**
 * \brief Read 1-based row \p rid from the `Assembly` metadata table (0x20).
 */
RZ_IPI bool rz_bin_dotnet_read_assembly(RZ_NONNULL const RzBinDotnetObj *clr, ut32 rid, RZ_NONNULL RzBinDotnetAssemblyRow *out) {
	rz_return_val_if_fail(clr && out, false);
	ut32 c[DOTNET_MAX_TABLE_COLS] = { 0 };
	if (!rz_bin_dotnet_table_read_row(clr, DOTNET_TABLE_ASSEMBLY, rid, c)) {
		return false;
	}
	out->hash_alg_id = c[0];
	out->major_version = (ut16)c[1];
	out->minor_version = (ut16)c[2];
	out->build_number = (ut16)c[3];
	out->revision_number = (ut16)c[4];
	out->flags = c[5];
	out->public_key = c[6];
	out->name = c[7];
	out->culture = c[8];
	return true;
}

/**
 * \brief Read 1-based row \p rid from the `AssemblyRef` metadata table (0x23).
 */
RZ_IPI bool rz_bin_dotnet_read_assembly_ref(RZ_NONNULL const RzBinDotnetObj *clr, ut32 rid, RZ_NONNULL RzBinDotnetAssemblyRefRow *out) {
	rz_return_val_if_fail(clr && out, false);
	ut32 c[DOTNET_MAX_TABLE_COLS] = { 0 };
	if (!rz_bin_dotnet_table_read_row(clr, DOTNET_TABLE_ASSEMBLY_REF, rid, c)) {
		return false;
	}
	out->major_version = (ut16)c[0];
	out->minor_version = (ut16)c[1];
	out->build_number = (ut16)c[2];
	out->revision_number = (ut16)c[3];
	out->flags = c[4];
	out->public_key_or_token = c[5];
	out->name = c[6];
	out->culture = c[7];
	out->hash_value = c[8];
	return true;
}

/**
 * \brief Read the `#Strings` name index of 1-based row \p rid from `ModuleRef` (0x1A).
 */
RZ_IPI bool rz_bin_dotnet_read_module_ref(RZ_NONNULL const RzBinDotnetObj *clr, ut32 rid, RZ_NONNULL ut32 *name_out) {
	rz_return_val_if_fail(clr && name_out, false);
	ut32 c[DOTNET_MAX_TABLE_COLS] = { 0 };
	if (!rz_bin_dotnet_table_read_row(clr, DOTNET_TABLE_MODULE_REF, rid, c)) {
		return false;
	}
	*name_out = c[0];
	return true;
}

/**
 * \brief Read 1-based row \p rid from the `ManifestResource` metadata table (0x28).
 */
RZ_IPI bool rz_bin_dotnet_read_manifest_resource(RZ_NONNULL const RzBinDotnetObj *clr, ut32 rid, RZ_NONNULL RzBinDotnetManifestResourceRow *out) {
	rz_return_val_if_fail(clr && out, false);
	ut32 c[DOTNET_MAX_TABLE_COLS] = { 0 };
	if (!rz_bin_dotnet_table_read_row(clr, DOTNET_TABLE_MANIFEST_RESOURCE, rid, c)) {
		return false;
	}
	out->offset = c[0];
	out->flags = c[1];
	out->name = c[2];
	out->implementation = c[3];
	return true;
}

/**
 * \brief Read 1-based row \p rid from the `NestedClass` metadata table (0x29).
 */
RZ_IPI bool rz_bin_dotnet_read_nested_class(RZ_NONNULL const RzBinDotnetObj *clr, ut32 rid, RZ_NONNULL RzBinDotnetNestedClassRow *out) {
	rz_return_val_if_fail(clr && out, false);
	ut32 c[DOTNET_MAX_TABLE_COLS] = { 0 };
	if (!rz_bin_dotnet_table_read_row(clr, DOTNET_TABLE_NESTED_CLASS, rid, c)) {
		return false;
	}
	out->nested_class = c[0];
	out->enclosing_class = c[1];
	return true;
}

/**
 * \brief Resolve a `TypeDef.FieldList` index through `FieldPtr` when present.
 */
RZ_IPI ut32 rz_bin_dotnet_resolve_field_rid(RZ_NONNULL const RzBinDotnetObj *clr, ut32 list_idx) {
	rz_return_val_if_fail(clr, 0);
	if (clr->tables[DOTNET_TABLE_FIELD_PTR].present) {
		ut32 c[DOTNET_MAX_TABLE_COLS] = { 0 };
		if (rz_bin_dotnet_table_read_row(clr, DOTNET_TABLE_FIELD_PTR, list_idx, c)) {
			return c[0];
		}
		return 0;
	}
	return list_idx;
}

/**
 * \brief Resolve a `TypeDef.MethodList` index through `MethodPtr` when present.
 */
RZ_IPI ut32 rz_bin_dotnet_resolve_method_rid(RZ_NONNULL const RzBinDotnetObj *clr, ut32 list_idx) {
	rz_return_val_if_fail(clr, 0);
	if (clr->tables[DOTNET_TABLE_METHOD_PTR].present) {
		ut32 c[DOTNET_MAX_TABLE_COLS] = { 0 };
		if (rz_bin_dotnet_table_read_row(clr, DOTNET_TABLE_METHOD_PTR, list_idx, c)) {
			return c[0];
		}
		return 0;
	}
	return list_idx;
}

static ut32 dotnet_find_enclosing_class(const RzBinDotnetObj *clr, ut32 typedef_rid) {
	if (!clr->nested_enclosing || typedef_rid == 0) {
		return 0;
	}
	bool found = false;
	ut64 enclosing = ht_uu_find(clr->nested_enclosing, typedef_rid, &found);
	return found ? (ut32)enclosing : 0;
}

/**
 * \brief Build the qualified `Namespace::Outer::Inner` name for a `TypeDef` RID.
 */
RZ_IPI RZ_OWN char *rz_bin_dotnet_get_typedef_fullname(RZ_NONNULL const RzBinDotnetObj *clr, ut32 typedef_rid) {
	rz_return_val_if_fail(clr, NULL);
	ut32 chain[DOTNET_MAX_NESTED_DEPTH];
	ut32 depth = 0;
	ut32 cur = typedef_rid;
	while (cur != 0 && depth < RZ_ARRAY_SIZE(chain)) {
		bool cycle = false;
		for (ut32 k = 0; k < depth; k++) {
			if (chain[k] == cur) {
				cycle = true;
				break;
			}
		}
		if (cycle) {
			break;
		}
		chain[depth++] = cur;
		cur = dotnet_find_enclosing_class(clr, cur);
	}
	if (depth == 0) {
		return NULL;
	}

	RzStrBuf sb;
	rz_strbuf_init(&sb);
	for (ut32 k = depth; k > 0; k--) {
		RzBinDotnetTypeDefRow td;
		if (!rz_bin_dotnet_read_typedef(clr, chain[k - 1], &td)) {
			continue;
		}
		char *ns = (k == depth) ? rz_bin_dotnet_get_string(clr, td.namespace_) : NULL;
		char *name = rz_bin_dotnet_get_string(clr, td.name);
		if (RZ_STR_ISNOTEMPTY(ns)) {
			rz_strbuf_append(&sb, ns);
			if (RZ_STR_ISNOTEMPTY(name)) {
				rz_strbuf_append(&sb, "::");
			}
		}
		if (RZ_STR_ISNOTEMPTY(name)) {
			if (k < depth && !rz_strbuf_is_empty(&sb)) {
				rz_strbuf_append(&sb, "::");
			}
			rz_strbuf_append(&sb, name);
		}
		free(ns);
		free(name);
	}
	return rz_strbuf_drain_nofree(&sb);
}

/**
 * \brief Build the qualified name for a `TypeRef` RID (handling nested TypeRef resolution scopes).
 */
RZ_IPI RZ_OWN char *rz_bin_dotnet_get_typeref_fullname(RZ_NONNULL const RzBinDotnetObj *clr, ut32 typeref_rid) {
	rz_return_val_if_fail(clr, NULL);
	ut32 chain[DOTNET_MAX_TYPEREF_DEPTH];
	ut32 depth = 0;
	ut32 cur = typeref_rid;
	while (cur != 0 && depth < RZ_ARRAY_SIZE(chain)) {
		bool cycle = false;
		for (ut32 k = 0; k < depth; k++) {
			if (chain[k] == cur) {
				cycle = true;
				break;
			}
		}
		if (cycle) {
			break;
		}
		RzBinDotnetTypeRefRow tr;
		if (!rz_bin_dotnet_read_typeref(clr, cur, &tr)) {
			break;
		}
		chain[depth++] = cur;
		RzBinDotnetTableId scope_tbl = DOTNET_TABLE_COUNT;
		ut32 scope_rid = 0;
		if (rz_bin_dotnet_decode_coded_index(DOTNET_CODED_RESOLUTION_SCOPE, tr.resolution_scope, &scope_tbl, &scope_rid) &&
			scope_tbl == DOTNET_TABLE_TYPE_REF) {
			cur = scope_rid;
		} else {
			break;
		}
	}
	if (depth == 0) {
		return NULL;
	}

	RzStrBuf sb;
	rz_strbuf_init(&sb);
	for (ut32 k = depth; k > 0; k--) {
		RzBinDotnetTypeRefRow tr;
		if (!rz_bin_dotnet_read_typeref(clr, chain[k - 1], &tr)) {
			continue;
		}
		char *ns = (k == depth) ? rz_bin_dotnet_get_string(clr, tr.namespace_) : NULL;
		char *name = rz_bin_dotnet_get_string(clr, tr.name);
		if (RZ_STR_ISNOTEMPTY(ns)) {
			rz_strbuf_append(&sb, ns);
			if (RZ_STR_ISNOTEMPTY(name)) {
				rz_strbuf_append(&sb, ".");
			}
		}
		if (RZ_STR_ISNOTEMPTY(name)) {
			if (k < depth && !rz_strbuf_is_empty(&sb)) {
				rz_strbuf_append(&sb, ".");
			}
			rz_strbuf_append(&sb, name);
		}
		free(ns);
		free(name);
	}
	return rz_strbuf_drain_nofree(&sb);
}

/**
 * \brief Resolve a `TypeDefOrRef` coded index with a recursion \p depth guard for cyclic `TypeSpec` chains.
 */
RZ_IPI RZ_OWN char *rz_bin_dotnet_get_typedef_or_ref_name_depth(RZ_NONNULL const RzBinDotnetObj *clr, ut32 coded_idx, ut32 depth, RZ_NULLABLE ut32 *budget) {
	rz_return_val_if_fail(clr, NULL);
	RzBinDotnetTableId tbl = DOTNET_TABLE_COUNT;
	ut32 rid = 0;
	if (!rz_bin_dotnet_decode_coded_index(DOTNET_CODED_TYPEDEF_OR_REF, coded_idx, &tbl, &rid)) {
		return NULL;
	}
	switch (tbl) {
	case DOTNET_TABLE_TYPE_DEF:
		return rz_bin_dotnet_get_typedef_fullname(clr, rid);
	case DOTNET_TABLE_TYPE_REF:
		return rz_bin_dotnet_get_typeref_fullname(clr, rid);
	case DOTNET_TABLE_TYPE_SPEC: {
		ut32 sig_idx = 0;
		if (!rz_bin_dotnet_read_typespec(clr, rid, &sig_idx)) {
			return NULL;
		}
		return rz_bin_dotnet_decode_typespec_sig_depth(clr, sig_idx, depth, budget);
	}
	default:
		return NULL;
	}
}

/**
 * \brief Resolve a `TypeDefOrRef` coded index to a human-readable type name.
 */
RZ_IPI RZ_OWN char *rz_bin_dotnet_get_typedef_or_ref_name(RZ_NONNULL const RzBinDotnetObj *clr, ut32 coded_idx) {
	return rz_bin_dotnet_get_typedef_or_ref_name_depth(clr, coded_idx, 0, NULL);
}

static ut32 dotnet_find_owner_typedef(const RzBinDotnetObj *clr, bool is_method, ut32 target_rid) {
	ut32 td_count = rz_bin_dotnet_table_row_count(clr, DOTNET_TABLE_TYPE_DEF);
	ut32 member_count = rz_bin_dotnet_table_row_count(clr,
		is_method ? DOTNET_TABLE_METHOD_DEF : DOTNET_TABLE_FIELD);
	if (td_count == 0 || target_rid == 0 || target_rid > member_count) {
		return 0;
	}
	bool has_ptr = clr->tables[is_method ? DOTNET_TABLE_METHOD_PTR : DOTNET_TABLE_FIELD_PTR].present;
	for (ut32 t = 1; t <= td_count; t++) {
		RzBinDotnetTypeDefRow td;
		if (!rz_bin_dotnet_read_typedef(clr, t, &td)) {
			break;
		}
		ut32 start = is_method ? td.method_list : td.field_list;
		ut32 end = member_count + 1;
		if (t < td_count) {
			RzBinDotnetTypeDefRow next_td;
			if (rz_bin_dotnet_read_typedef(clr, t + 1, &next_td)) {
				end = is_method ? next_td.method_list : next_td.field_list;
			}
		}
		if (start == 0 || start > member_count || end <= start) {
			continue;
		}
		if (end > member_count + 1) {
			end = member_count + 1;
		}
		if (!has_ptr) {
			if (target_rid >= start && target_rid < end) {
				return t;
			}
			continue;
		}
		for (ut32 m = start; m < end; m++) {
			ut32 rid = is_method ? rz_bin_dotnet_resolve_method_rid(clr, m)
					     : rz_bin_dotnet_resolve_field_rid(clr, m);
			if (rid == target_rid) {
				return t;
			}
		}
	}
	return 0;
}

static char *dotnet_format_member_name(char *parent, char *member) {
	char *res = NULL;
	if (RZ_STR_ISNOTEMPTY(parent) && RZ_STR_ISNOTEMPTY(member)) {
		res = rz_str_newf("%s::%s", parent, member);
	} else if (RZ_STR_ISNOTEMPTY(member)) {
		res = rz_str_dup(member);
	}
	free(parent);
	free(member);
	return res;
}

static char *dotnet_format_us_literal(const char *s) {
	RzStrBuf sb;
	rz_strbuf_init(&sb);
	rz_strbuf_append(&sb, "\"");
	size_t emitted = 0;
	for (const char *p = s; *p && !(emitted >= DOTNET_US_LITERAL_MAX_BYTES && (((ut8)*p) & DOTNET_UTF8_CONT_MASK) != DOTNET_UTF8_CONT_TAG); p++) {
		ut8 c = (ut8)*p;
		if (c == '"') {
			rz_strbuf_append(&sb, "\\\"");
		} else if (c == '\\') {
			rz_strbuf_append(&sb, "\\\\");
		} else if (c == '\n') {
			rz_strbuf_append(&sb, "\\n");
		} else if (c == '\r') {
			rz_strbuf_append(&sb, "\\r");
		} else if (c == '\t') {
			rz_strbuf_append(&sb, "\\t");
		} else if (c < DOTNET_ASCII_CONTROL_LIMIT || c == DOTNET_ASCII_DEL) {
			rz_strbuf_appendf(&sb, "\\x%02x", c);
		} else {
			rz_strbuf_append_n(&sb, p, 1);
		}
		emitted++;
	}
	if (s[emitted] != '\0') {
		rz_strbuf_append(&sb, "...");
	}
	rz_strbuf_append(&sb, "\"");
	return rz_strbuf_drain_nofree(&sb);
}

static char *dotnet_resolve_methoddef(const RzBinDotnetObj *clr, ut32 rid) {
	RzBinDotnetMethodDefRow md;
	if (!rz_bin_dotnet_read_methoddef(clr, rid, &md)) {
		return NULL;
	}
	ut32 owner = dotnet_find_owner_typedef(clr, true, rid);
	char *parent = owner ? rz_bin_dotnet_get_typedef_fullname(clr, owner) : NULL;
	char *name = rz_bin_dotnet_get_string(clr, md.name);
	return dotnet_format_member_name(parent, name);
}

static char *dotnet_resolve_memberref(const RzBinDotnetObj *clr, ut32 rid) {
	RzBinDotnetMemberRefRow mr;
	if (!rz_bin_dotnet_read_memberref(clr, rid, &mr)) {
		return NULL;
	}
	RzBinDotnetTableId ptbl = DOTNET_TABLE_COUNT;
	ut32 prid = 0;
	char *parent = NULL;
	if (rz_bin_dotnet_decode_coded_index(DOTNET_CODED_MEMBER_REF_PARENT, mr.class_, &ptbl, &prid)) {
		switch (ptbl) {
		case DOTNET_TABLE_TYPE_DEF:
			parent = rz_bin_dotnet_get_typedef_fullname(clr, prid);
			break;
		case DOTNET_TABLE_TYPE_REF:
			parent = rz_bin_dotnet_get_typeref_fullname(clr, prid);
			break;
		case DOTNET_TABLE_MODULE_REF: {
			ut32 mname_idx = 0;
			if (rz_bin_dotnet_read_module_ref(clr, prid, &mname_idx)) {
				parent = rz_bin_dotnet_get_string(clr, mname_idx);
			}
			break;
		}
		case DOTNET_TABLE_METHOD_DEF: {
			ut32 owner = dotnet_find_owner_typedef(clr, true, prid);
			parent = owner ? rz_bin_dotnet_get_typedef_fullname(clr, owner) : NULL;
			break;
		}
		case DOTNET_TABLE_TYPE_SPEC: {
			ut32 sig_idx = 0;
			if (rz_bin_dotnet_read_typespec(clr, prid, &sig_idx)) {
				parent = rz_bin_dotnet_decode_typespec_sig(clr, sig_idx);
			}
			break;
		}
		default:
			break;
		}
	}
	char *name = rz_bin_dotnet_get_string(clr, mr.name);
	return dotnet_format_member_name(parent, name);
}

/**
 * \brief Resolve a 32-bit CIL metadata token into a human-readable symbol, type, or string literal.
 */
RZ_IPI RZ_OWN char *rz_bin_dotnet_resolve_token(RZ_NONNULL const RzBinDotnetObj *clr, ut32 token) {
	rz_return_val_if_fail(clr, NULL);
	ut32 table = DOTNET_TOKEN_TABLE(token);
	ut32 rid = DOTNET_TOKEN_RID(token);
	if (rid == 0) {
		return NULL;
	}

	if (table == DOTNET_TOKEN_USER_STRING) {
		char *us = rz_bin_dotnet_get_us_string(clr, rid);
		if (!us) {
			return NULL;
		}
		char *lit = dotnet_format_us_literal(us);
		free(us);
		return lit;
	}

	if (!clr->has_tables) {
		return NULL;
	}

	switch (table) {
	case DOTNET_TABLE_TYPE_REF:
		return rz_bin_dotnet_get_typeref_fullname(clr, rid);
	case DOTNET_TABLE_TYPE_DEF:
		return rz_bin_dotnet_get_typedef_fullname(clr, rid);
	case DOTNET_TABLE_FIELD: {
		RzBinDotnetFieldRow fld;
		if (!rz_bin_dotnet_read_field(clr, rid, &fld)) {
			return NULL;
		}
		ut32 owner = dotnet_find_owner_typedef(clr, false, rid);
		char *parent = owner ? rz_bin_dotnet_get_typedef_fullname(clr, owner) : NULL;
		char *name = rz_bin_dotnet_get_string(clr, fld.name);
		return dotnet_format_member_name(parent, name);
	}
	case DOTNET_TABLE_METHOD_DEF:
		return dotnet_resolve_methoddef(clr, rid);
	case DOTNET_TABLE_MEMBER_REF:
		return dotnet_resolve_memberref(clr, rid);
	case DOTNET_TABLE_TYPE_SPEC: {
		ut32 sig_idx = 0;
		if (!rz_bin_dotnet_read_typespec(clr, rid, &sig_idx)) {
			return NULL;
		}
		return rz_bin_dotnet_decode_typespec_sig(clr, sig_idx);
	}
	case DOTNET_TABLE_METHOD_SPEC: {
		RzBinDotnetMethodSpecRow ms;
		if (!rz_bin_dotnet_read_methodspec(clr, rid, &ms)) {
			return NULL;
		}
		RzBinDotnetTableId mtbl = DOTNET_TABLE_COUNT;
		ut32 mrid = 0;
		if (!rz_bin_dotnet_decode_coded_index(DOTNET_CODED_METHOD_DEF_OR_REF, ms.method, &mtbl, &mrid) ||
			mrid > DOTNET_TOKEN_RID_MASK) {
			return NULL;
		}
		return mtbl == DOTNET_TABLE_METHOD_DEF
			? dotnet_resolve_methoddef(clr, mrid)
			: dotnet_resolve_memberref(clr, mrid);
	}
	default:
		return NULL;
	}
}

static void dotnet_add_clr_flags(RzStructuredData *parent, ut32 flags) {
	RzStructuredData *arr = rz_structured_data_map_add_array(parent, "FlagNames");
	if (!arr) {
		return;
	}
	static const struct {
		ut32 bit;
		const char *name;
	} flag_names[] = {
		{ DOTNET_COMIMAGE_FLAGS_ILONLY, "ILONLY" },
		{ DOTNET_COMIMAGE_FLAGS_32BITREQUIRED, "32BITREQUIRED" },
		{ DOTNET_COMIMAGE_FLAGS_IL_LIBRARY, "IL_LIBRARY" },
		{ DOTNET_COMIMAGE_FLAGS_STRONGNAMESIGNED, "STRONGNAMESIGNED" },
		{ DOTNET_COMIMAGE_FLAGS_NATIVE_ENTRYPOINT, "NATIVE_ENTRYPOINT" },
		{ DOTNET_COMIMAGE_FLAGS_TRACKDEBUGDATA, "TRACKDEBUGDATA" },
		{ DOTNET_COMIMAGE_FLAGS_32BITPREFERRED, "32BITPREFERRED" },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(flag_names); i++) {
		if (flags & flag_names[i].bit) {
			rz_structured_data_array_add_string(arr, flag_names[i].name);
		}
	}
}

/**
 * \brief Serialize parsed CLR header, metadata streams, tables, and assembly info into RzStructuredData.
 */
RZ_IPI RZ_OWN RzStructuredData *rz_bin_dotnet_to_structure(RZ_NONNULL const RzBinDotnetObj *clr) {
	rz_return_val_if_fail(clr, NULL);

	RzStructuredData *root = rz_structured_data_new_map();
	if (!root) {
		return NULL;
	}

	RzStructuredData *hdr = rz_structured_data_map_add_map(root, "Header");
	if (hdr) {
		const RzBinDotnetClrHeader *h = &clr->header;
		rz_structured_data_map_add_unsigned(hdr, "Size", h->cb, true);
		rz_structured_data_map_add_unsigned(hdr, "MajorRuntimeVersion", h->major_runtime_version, false);
		rz_structured_data_map_add_unsigned(hdr, "MinorRuntimeVersion", h->minor_runtime_version, false);
		rz_structured_data_map_add_unsigned(hdr, "MetaDataRVA", h->metadata_rva, true);
		rz_structured_data_map_add_unsigned(hdr, "MetaDataSize", h->metadata_size, false);
		rz_structured_data_map_add_unsigned(hdr, "Flags", h->flags, true);
		dotnet_add_clr_flags(hdr, h->flags);
		rz_structured_data_map_add_unsigned(hdr, "EntryPointToken", h->entry_point_token, true);
		rz_structured_data_map_add_unsigned(hdr, "ResourcesRVA", h->resources_rva, true);
		rz_structured_data_map_add_unsigned(hdr, "ResourcesSize", h->resources_size, false);
		rz_structured_data_map_add_unsigned(hdr, "StrongNameRVA", h->strong_name_rva, true);
		rz_structured_data_map_add_unsigned(hdr, "StrongNameSize", h->strong_name_size, false);
	}

	if (clr->has_metadata) {
		RzStructuredData *md = rz_structured_data_map_add_map(root, "Metadata");
		if (md) {
			const RzBinDotnetMetadataHeader *mh = &clr->metadata_header;
			rz_structured_data_map_add_unsigned(md, "Signature", mh->signature, true);
			rz_structured_data_map_add_unsigned(md, "MajorVersion", mh->major_version, false);
			rz_structured_data_map_add_unsigned(md, "MinorVersion", mh->minor_version, false);
			if (mh->version) {
				rz_structured_data_map_add_string(md, "Version", mh->version);
			}
			rz_structured_data_map_add_unsigned(md, "Flags", mh->flags, true);
			if (clr->streams && !rz_pvector_empty(clr->streams)) {
				RzStructuredData *streams = rz_structured_data_map_add_array(md, "Streams");
				if (streams) {
					void **it;
					rz_pvector_foreach (clr->streams, it) {
						const RzBinDotnetStream *s = *it;
						RzStructuredData *sm = rz_structured_data_array_add_map(streams);
						if (!sm) {
							break;
						}
						rz_structured_data_map_add_string(sm, "Name", rz_str_get(s->name));
						rz_structured_data_map_add_unsigned(sm, "Offset", s->offset, true);
						rz_structured_data_map_add_unsigned(sm, "Size", s->size, false);
					}
				}
			}
		}
	}

	if (!clr->has_tables) {
		return root;
	}

	RzStructuredData *tables = rz_structured_data_map_add_map(root, "Tables");
	if (tables) {
		rz_structured_data_map_add_boolean(tables, "Compressed", clr->tables_header.compressed);
		rz_structured_data_map_add_unsigned(tables, "MajorVersion", clr->tables_header.major_version, false);
		rz_structured_data_map_add_unsigned(tables, "MinorVersion", clr->tables_header.minor_version, false);
		rz_structured_data_map_add_unsigned(tables, "HeapSizes", clr->tables_header.heap_sizes, true);
		RzStructuredData *counts = rz_structured_data_map_add_map(tables, "RowCounts");
		if (counts) {
			for (ut32 i = 0; i < DOTNET_TABLE_COUNT; i++) {
				if (clr->tables[i].present && table_schemas[i].name) {
					rz_structured_data_map_add_unsigned(counts, table_schemas[i].name, clr->tables[i].row_count, false);
				}
			}
		}
	}

	RzBinDotnetModuleRow mod;
	if (rz_bin_dotnet_read_module(clr, 1, &mod)) {
		RzStructuredData *mm = rz_structured_data_map_add_map(root, "Module");
		if (mm) {
			char *name = rz_bin_dotnet_get_string(clr, mod.name);
			if (name) {
				rz_structured_data_map_add_string(mm, "Name", name);
				free(name);
			}
			char guid[DOTNET_GUID_STR_LEN];
			if (rz_bin_dotnet_get_guid(clr, mod.mvid, guid)) {
				rz_structured_data_map_add_string(mm, "Mvid", guid);
			}
		}
	}

	RzBinDotnetAssemblyRow assem;
	if (rz_bin_dotnet_read_assembly(clr, 1, &assem)) {
		RzStructuredData *am = rz_structured_data_map_add_map(root, "Assembly");
		if (am) {
			char *name = rz_bin_dotnet_get_string(clr, assem.name);
			if (name) {
				rz_structured_data_map_add_string(am, "Name", name);
				free(name);
			}
			char ver[DOTNET_VERSION_STR_LEN];
			rz_structured_data_map_add_string(am, "Version",
				rz_strf(ver, "%u.%u.%u.%u", assem.major_version, assem.minor_version,
					assem.build_number, assem.revision_number));
			char *culture = rz_bin_dotnet_get_string(clr, assem.culture);
			if (RZ_STR_ISNOTEMPTY(culture)) {
				rz_structured_data_map_add_string(am, "Culture", culture);
			}
			free(culture);
			rz_structured_data_map_add_unsigned(am, "HashAlgId", assem.hash_alg_id, true);
			rz_structured_data_map_add_unsigned(am, "Flags", assem.flags, true);
		}
	}

	ut32 aref_count = rz_bin_dotnet_table_row_count(clr, DOTNET_TABLE_ASSEMBLY_REF);
	if (aref_count > 0) {
		RzStructuredData *arefs = rz_structured_data_map_add_array(root, "AssemblyRefs");
		if (arefs) {
			for (ut32 i = 1; i <= aref_count; i++) {
				RzBinDotnetAssemblyRefRow ar;
				if (!rz_bin_dotnet_read_assembly_ref(clr, i, &ar)) {
					continue;
				}
				RzStructuredData *arm = rz_structured_data_array_add_map(arefs);
				if (!arm) {
					break;
				}
				char *name = rz_bin_dotnet_get_string(clr, ar.name);
				if (name) {
					rz_structured_data_map_add_string(arm, "Name", name);
					free(name);
				}
				char ver[DOTNET_VERSION_STR_LEN];
				rz_structured_data_map_add_string(arm, "Version",
					rz_strf(ver, "%u.%u.%u.%u", ar.major_version, ar.minor_version,
						ar.build_number, ar.revision_number));
				rz_structured_data_map_add_unsigned(arm, "Flags", ar.flags, true);
			}
		}
	}

	ut32 mref_count = rz_bin_dotnet_table_row_count(clr, DOTNET_TABLE_MODULE_REF);
	if (mref_count > 0) {
		RzStructuredData *mrefs = rz_structured_data_map_add_array(root, "ModuleRefs");
		if (mrefs) {
			for (ut32 i = 1; i <= mref_count; i++) {
				ut32 name_idx = 0;
				if (!rz_bin_dotnet_read_module_ref(clr, i, &name_idx)) {
					continue;
				}
				char *name = rz_bin_dotnet_get_string(clr, name_idx);
				if (name) {
					rz_structured_data_array_add_string(mrefs, name);
					free(name);
				}
			}
		}
	}

	ut32 mr_count = rz_bin_dotnet_table_row_count(clr, DOTNET_TABLE_MANIFEST_RESOURCE);
	if (mr_count > 0) {
		RzStructuredData *mres = rz_structured_data_map_add_array(root, "ManifestResources");
		if (mres) {
			for (ut32 i = 1; i <= mr_count; i++) {
				RzBinDotnetManifestResourceRow mr;
				if (!rz_bin_dotnet_read_manifest_resource(clr, i, &mr)) {
					continue;
				}
				RzStructuredData *mrm = rz_structured_data_array_add_map(mres);
				if (!mrm) {
					break;
				}
				char *name = rz_bin_dotnet_get_string(clr, mr.name);
				if (name) {
					rz_structured_data_map_add_string(mrm, "Name", name);
					free(name);
				}
				rz_structured_data_map_add_unsigned(mrm, "Offset", mr.offset, true);
				rz_structured_data_map_add_unsigned(mrm, "Flags", mr.flags, true);
				rz_structured_data_map_add_string(mrm, "Visibility",
					(mr.flags & DOTNET_MANIFEST_RESOURCE_VISIBILITY_MASK) == DOTNET_MANIFEST_RESOURCE_PUBLIC ? "Public" : "Private");
				rz_structured_data_map_add_unsigned(mrm, "Implementation", mr.implementation, true);
			}
		}
	}

	return root;
}
