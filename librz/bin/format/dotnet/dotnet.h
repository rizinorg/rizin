// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef RZ_BIN_DOTNET_H
#define RZ_BIN_DOTNET_H

#include <rz_types.h>
#include <rz_util.h>
#include <rz_util/ht_uu.h>
#include <rz_vector.h>
#include "dotnet_specs.h"

#define DOTNET_GUID_STR_LEN 37

typedef ut64 (*RzBinDotnetRvaToPaddr)(void *ctx, ut32 rva);

typedef struct rz_bin_dotnet_clr_header_t {
	ut32 cb;
	ut16 major_runtime_version;
	ut16 minor_runtime_version;
	ut32 metadata_rva;
	ut32 metadata_size;
	ut32 flags;
	ut32 entry_point_token;
	ut32 resources_rva;
	ut32 resources_size;
	ut32 strong_name_rva;
	ut32 strong_name_size;
	ut32 code_manager_rva;
	ut32 code_manager_size;
	ut32 vtable_fixups_rva;
	ut32 vtable_fixups_size;
	ut32 export_addr_table_jumps_rva;
	ut32 export_addr_table_jumps_size;
	ut32 managed_native_header_rva;
	ut32 managed_native_header_size;
} RzBinDotnetClrHeader;

typedef struct rz_bin_dotnet_metadata_header_t {
	ut32 signature;
	ut16 major_version;
	ut16 minor_version;
	ut32 reserved;
	char *version;
	ut16 flags;
	ut16 stream_count;
} RzBinDotnetMetadataHeader;

typedef struct rz_bin_dotnet_stream_t {
	ut32 offset;
	ut32 size;
	char *name;
} RzBinDotnetStream;

typedef struct rz_bin_dotnet_tables_header_t {
	ut32 reserved1;
	ut8 major_version;
	ut8 minor_version;
	ut8 heap_sizes;
	ut8 reserved2;
	ut64 valid;
	ut64 sorted;
	ut32 extra_data;
	bool has_extra_data;
	bool compressed; ///< true for "#~", false for "#-"
} RzBinDotnetTablesHeader;

/**
 * \brief A copy of a metadata heap, clamped to the end of the file
 */
typedef struct rz_bin_dotnet_heap_t {
	ut8 *data; ///< NULL when the stream is missing or empty
	ut64 size;
} RzBinDotnetHeap;

typedef struct rz_bin_dotnet_table_t {
	ut32 *cells; ///< Decoded columns, row_count * column_count entries
	ut32 row_count;
	ut32 row_size;
	ut8 column_count;
	bool present;
	bool sorted;
} RzBinDotnetTable;

typedef struct rz_bin_dotnet_method_header_t {
	ut16 flags;
	ut16 max_stack;
	ut32 code_size;
	ut32 local_var_sig_tok;
	ut32 header_size; ///< Byte length of the method header (1 for tiny, 4 * size_dwords for fat)
	bool is_fat;
	bool has_more_sects;
} RzBinDotnetMethodHeader;

typedef struct rz_bin_dotnet_eh_clause_t {
	ut32 flags;
	ut32 try_offset;
	ut32 try_length;
	ut32 handler_offset;
	ut32 handler_length;
	ut32 class_token_or_filter;
} RzBinDotnetEhClause;

typedef struct rz_bin_dotnet_module_row_t {
	ut16 generation;
	ut32 name;
	ut32 mvid;
	ut32 enc_id;
	ut32 enc_base_id;
} RzBinDotnetModuleRow;

typedef struct rz_bin_dotnet_typeref_row_t {
	ut32 resolution_scope;
	ut32 name;
	ut32 namespace_;
} RzBinDotnetTypeRefRow;

typedef struct rz_bin_dotnet_typedef_row_t {
	ut32 flags;
	ut32 name;
	ut32 namespace_;
	ut32 extends;
	ut32 field_list;
	ut32 method_list;
} RzBinDotnetTypeDefRow;

typedef struct rz_bin_dotnet_field_row_t {
	ut16 flags;
	ut32 name;
	ut32 signature;
} RzBinDotnetFieldRow;

typedef struct rz_bin_dotnet_field_rva_row_t {
	ut32 rva;
	ut32 field;
} RzBinDotnetFieldRvaRow;

typedef struct rz_bin_dotnet_methoddef_row_t {
	ut32 rva;
	ut16 impl_flags;
	ut16 flags;
	ut32 name;
	ut32 signature;
	ut32 param_list;
} RzBinDotnetMethodDefRow;

typedef struct rz_bin_dotnet_memberref_row_t {
	ut32 class_;
	ut32 name;
	ut32 signature;
} RzBinDotnetMemberRefRow;

typedef struct rz_bin_dotnet_constant_row_t {
	ut8 type;
	ut32 parent;
	ut32 value;
} RzBinDotnetConstantRow;

typedef struct rz_bin_dotnet_implmap_row_t {
	ut16 mapping_flags;
	ut32 member_forwarded;
	ut32 import_name;
	ut32 import_scope;
} RzBinDotnetImplMapRow;

typedef struct rz_bin_dotnet_methodspec_row_t {
	ut32 method;
	ut32 instantiation;
} RzBinDotnetMethodSpecRow;

typedef struct rz_bin_dotnet_assembly_row_t {
	ut32 hash_alg_id;
	ut16 major_version;
	ut16 minor_version;
	ut16 build_number;
	ut16 revision_number;
	ut32 flags;
	ut32 public_key;
	ut32 name;
	ut32 culture;
} RzBinDotnetAssemblyRow;

typedef struct rz_bin_dotnet_assembly_ref_row_t {
	ut16 major_version;
	ut16 minor_version;
	ut16 build_number;
	ut16 revision_number;
	ut32 flags;
	ut32 public_key_or_token;
	ut32 name;
	ut32 culture;
	ut32 hash_value;
} RzBinDotnetAssemblyRefRow;

typedef struct rz_bin_dotnet_manifest_resource_row_t {
	ut32 offset;
	ut32 flags;
	ut32 name;
	ut32 implementation;
} RzBinDotnetManifestResourceRow;

typedef struct rz_bin_dotnet_nested_class_row_t {
	ut32 nested_class;
	ut32 enclosing_class;
} RzBinDotnetNestedClassRow;

typedef struct rz_bin_dotnet_custom_attribute_row_t {
	ut32 parent;
	ut32 type;
	ut32 value;
} RzBinDotnetCustomAttributeRow;

typedef struct rz_bin_dotnet_obj_t {
	RzBinDotnetClrHeader header;
	bool has_metadata;
	ut64 metadata_paddr;
	RzBinDotnetMetadataHeader metadata_header;
	RzPVector /*<RzBinDotnetStream *>*/ *streams;

	// Borrowed pointers into `streams`
	const RzBinDotnetStream *tables_stream;
	const RzBinDotnetStream *strings_stream;
	const RzBinDotnetStream *us_stream;
	const RzBinDotnetStream *blob_stream;
	const RzBinDotnetStream *guid_stream;

	// Owned copies of the heaps: nothing refers to the buffer of the file
	RzBinDotnetHeap strings_heap;
	RzBinDotnetHeap us_heap;
	RzBinDotnetHeap blob_heap;
	RzBinDotnetHeap guid_heap;

	bool has_tables;
	RzBinDotnetTablesHeader tables_header;
	RzBinDotnetTable tables[DOTNET_TABLE_COUNT];
	ut8 coded_index_sizes[DOTNET_CODED_COUNT];
	ut8 string_idx_size;
	ut8 guid_idx_size;
	ut8 blob_idx_size;
	HtUU *nested_enclosing; ///< NestedClass RID -> EnclosingClass RID map
	ut32 *method_owners; ///< TypeDef RID owning each MethodDef, indexed by RID - 1
	ut32 *field_owners; ///< TypeDef RID owning each Field, indexed by RID - 1
} RzBinDotnetObj;

RZ_IPI RZ_OWN RzBinDotnetObj *rz_bin_dotnet_new(RZ_BORROW RZ_NONNULL RzBuffer *buf, ut64 clr_hdr_paddr,
	RZ_NONNULL RzBinDotnetRvaToPaddr rva_to_paddr, RZ_BORROW RZ_NULLABLE void *rva_ctx);
RZ_IPI void rz_bin_dotnet_free(RZ_NULLABLE RZ_OWN RzBinDotnetObj *clr);

RZ_IPI bool rz_bin_dotnet_read_compressed_u32(RZ_NONNULL RzBuffer *buf, RZ_NONNULL RZ_INOUT ut64 *off, RZ_NONNULL RZ_OUT ut32 *val_out);
RZ_IPI bool rz_bin_dotnet_read_method_header(RZ_NONNULL RzBuffer *buf, ut64 paddr, RZ_NONNULL RZ_OUT RzBinDotnetMethodHeader *out);
RZ_IPI bool rz_bin_dotnet_read_method_eh(RZ_NONNULL RzBuffer *buf, ut64 method_paddr,
	RZ_NONNULL const RzBinDotnetMethodHeader *hdr, size_t max_clauses, RZ_NONNULL RZ_INOUT RzVector /*<RzBinDotnetEhClause>*/ *out);

RZ_IPI RZ_OWN char *rz_bin_dotnet_get_string(RZ_NONNULL const RzBinDotnetObj *clr, ut32 idx);
RZ_IPI RZ_OWN char *rz_bin_dotnet_get_us_string(RZ_NONNULL const RzBinDotnetObj *clr, ut32 offset);
RZ_IPI bool rz_bin_dotnet_get_guid(RZ_NONNULL const RzBinDotnetObj *clr, ut32 idx, RZ_NONNULL RZ_OUT char (*out)[DOTNET_GUID_STR_LEN]);
RZ_IPI bool rz_bin_dotnet_get_blob(RZ_NONNULL const RzBinDotnetObj *clr, ut32 idx, RZ_NONNULL RZ_OUT ut64 *off_out, RZ_NONNULL RZ_OUT ut32 *len_out);
RZ_IPI bool rz_bin_dotnet_get_us_blob(RZ_NONNULL const RzBinDotnetObj *clr, ut32 offset, RZ_NONNULL RZ_OUT ut64 *off_out, RZ_NONNULL RZ_OUT ut32 *len_out);
RZ_IPI ut32 rz_bin_dotnet_get_member_owner(RZ_NONNULL const RzBinDotnetObj *clr, RzBinDotnetTableId table_id, ut32 rid);
RZ_IPI RZ_OWN char *rz_bin_dotnet_get_typedef_fullname(RZ_NONNULL const RzBinDotnetObj *clr, ut32 typedef_rid);
RZ_IPI RZ_OWN char *rz_bin_dotnet_get_typeref_fullname(RZ_NONNULL const RzBinDotnetObj *clr, ut32 typeref_rid);
RZ_IPI RZ_OWN char *rz_bin_dotnet_get_typedef_or_ref_name_depth(RZ_NONNULL const RzBinDotnetObj *clr, ut32 coded_idx, ut32 depth, RZ_NULLABLE RZ_INOUT ut32 *budget);
RZ_IPI RZ_OWN char *rz_bin_dotnet_get_typedef_or_ref_name(RZ_NONNULL const RzBinDotnetObj *clr, ut32 coded_idx);

RZ_IPI bool rz_bin_dotnet_table_read_row(RZ_NONNULL const RzBinDotnetObj *clr, RzBinDotnetTableId table_id,
	ut32 rid, RZ_NONNULL RZ_OUT ut32 out_cols[DOTNET_MAX_TABLE_COLS]);
RZ_IPI ut32 rz_bin_dotnet_table_row_count(RZ_NONNULL const RzBinDotnetObj *clr, RzBinDotnetTableId table_id);
RZ_IPI bool rz_bin_dotnet_decode_coded_index(RzBinDotnetCodedIndex kind, ut32 raw,
	RZ_NONNULL RZ_OUT RzBinDotnetTableId *table_out, RZ_NONNULL RZ_OUT ut32 *rid_out);

RZ_IPI bool rz_bin_dotnet_read_module(RZ_NONNULL const RzBinDotnetObj *clr, ut32 rid, RZ_NONNULL RZ_OUT RzBinDotnetModuleRow *out);
RZ_IPI bool rz_bin_dotnet_read_typeref(RZ_NONNULL const RzBinDotnetObj *clr, ut32 rid, RZ_NONNULL RZ_OUT RzBinDotnetTypeRefRow *out);
RZ_IPI bool rz_bin_dotnet_read_typedef(RZ_NONNULL const RzBinDotnetObj *clr, ut32 rid, RZ_NONNULL RZ_OUT RzBinDotnetTypeDefRow *out);
RZ_IPI bool rz_bin_dotnet_read_field(RZ_NONNULL const RzBinDotnetObj *clr, ut32 rid, RZ_NONNULL RZ_OUT RzBinDotnetFieldRow *out);
RZ_IPI bool rz_bin_dotnet_read_field_rva(RZ_NONNULL const RzBinDotnetObj *clr, ut32 rid, RZ_NONNULL RZ_OUT RzBinDotnetFieldRvaRow *out);
RZ_IPI bool rz_bin_dotnet_read_methoddef(RZ_NONNULL const RzBinDotnetObj *clr, ut32 rid, RZ_NONNULL RZ_OUT RzBinDotnetMethodDefRow *out);
RZ_IPI bool rz_bin_dotnet_read_memberref(RZ_NONNULL const RzBinDotnetObj *clr, ut32 rid, RZ_NONNULL RZ_OUT RzBinDotnetMemberRefRow *out);
RZ_IPI bool rz_bin_dotnet_read_constant(RZ_NONNULL const RzBinDotnetObj *clr, ut32 rid, RZ_NONNULL RZ_OUT RzBinDotnetConstantRow *out);
RZ_IPI bool rz_bin_dotnet_read_implmap(RZ_NONNULL const RzBinDotnetObj *clr, ut32 rid, RZ_NONNULL RZ_OUT RzBinDotnetImplMapRow *out);
RZ_IPI bool rz_bin_dotnet_read_methodspec(RZ_NONNULL const RzBinDotnetObj *clr, ut32 rid, RZ_NONNULL RZ_OUT RzBinDotnetMethodSpecRow *out);
RZ_IPI bool rz_bin_dotnet_read_typespec(RZ_NONNULL const RzBinDotnetObj *clr, ut32 rid, RZ_NONNULL RZ_OUT ut32 *sig_out);
RZ_IPI bool rz_bin_dotnet_read_assembly(RZ_NONNULL const RzBinDotnetObj *clr, ut32 rid, RZ_NONNULL RZ_OUT RzBinDotnetAssemblyRow *out);
RZ_IPI bool rz_bin_dotnet_read_assembly_ref(RZ_NONNULL const RzBinDotnetObj *clr, ut32 rid, RZ_NONNULL RZ_OUT RzBinDotnetAssemblyRefRow *out);
RZ_IPI bool rz_bin_dotnet_read_module_ref(RZ_NONNULL const RzBinDotnetObj *clr, ut32 rid, RZ_NONNULL RZ_OUT ut32 *name_out);
RZ_IPI bool rz_bin_dotnet_read_manifest_resource(RZ_NONNULL const RzBinDotnetObj *clr, ut32 rid, RZ_NONNULL RZ_OUT RzBinDotnetManifestResourceRow *out);
RZ_IPI bool rz_bin_dotnet_read_nested_class(RZ_NONNULL const RzBinDotnetObj *clr, ut32 rid, RZ_NONNULL RZ_OUT RzBinDotnetNestedClassRow *out);
RZ_IPI bool rz_bin_dotnet_read_custom_attribute(RZ_NONNULL const RzBinDotnetObj *clr, ut32 rid, RZ_NONNULL RZ_OUT RzBinDotnetCustomAttributeRow *out);
RZ_IPI ut32 rz_bin_dotnet_resolve_field_rid(RZ_NONNULL const RzBinDotnetObj *clr, ut32 list_idx);
RZ_IPI ut32 rz_bin_dotnet_resolve_method_rid(RZ_NONNULL const RzBinDotnetObj *clr, ut32 list_idx);

RZ_IPI RZ_OWN char *rz_bin_dotnet_decode_method_sig(RZ_NONNULL const RzBinDotnetObj *clr, ut32 blob_idx, RZ_NULLABLE const char *method_name);
RZ_IPI RZ_OWN char *rz_bin_dotnet_decode_field_sig(RZ_NONNULL const RzBinDotnetObj *clr, ut32 blob_idx);
RZ_IPI RZ_OWN char *rz_bin_dotnet_decode_typespec_sig_depth(RZ_NONNULL const RzBinDotnetObj *clr, ut32 blob_idx, ut32 depth, RZ_NULLABLE RZ_INOUT ut32 *budget);
RZ_IPI RZ_OWN char *rz_bin_dotnet_decode_typespec_sig(RZ_NONNULL const RzBinDotnetObj *clr, ut32 blob_idx);
RZ_IPI RZ_OWN char *rz_bin_dotnet_resolve_token(RZ_NONNULL const RzBinDotnetObj *clr, ut32 token);

RZ_IPI RZ_OWN RzStructuredData *rz_bin_dotnet_to_structure(RZ_NONNULL const RzBinDotnetObj *clr);

#endif /* RZ_BIN_DOTNET_H */
