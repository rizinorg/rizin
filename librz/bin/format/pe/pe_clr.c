// SPDX-FileCopyrightText: 2008-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2008-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008-2019 inisider <inisider@gmail.com>
// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include "pe.h"
#include <rz_util/rz_set.h>
#include <rz_util/rz_utf16.h>

static ut64 clr_rva_to_paddr(RZ_NONNULL void *ctx, ut32 rva) {
	return PE_(bin_pe_rva_to_paddr)((const PeObj *)ctx, rva);
}

/**
 * \brief Returns the flags of a method symbol from its MethodAttributes and MethodImplAttributes
 *
 * \param flags MethodAttributes (ECMA-335 II.23.1.10)
 * \param impl_flags MethodImplAttributes (ECMA-335 II.23.1.11)
 * \param name Name of the method; can be NULL
 * \return The RZ_BIN_METH_* flags
 */
static ut64 clr_method_flags(ut16 flags, ut16 impl_flags, RZ_NULLABLE const char *name) {
	ut64 out = 0;
	switch (flags & DOTNET_METHOD_ATTR_MEMBER_ACCESS_MASK) {
	case DOTNET_METHOD_ATTR_PUBLIC:
		out |= RZ_BIN_METH_PUBLIC;
		break;
	case DOTNET_METHOD_ATTR_PRIVATE:
		out |= RZ_BIN_METH_PRIVATE;
		break;
	case DOTNET_METHOD_ATTR_FAMILY:
	case DOTNET_METHOD_ATTR_FAM_OR_ASSEM:
		out |= RZ_BIN_METH_PROTECTED;
		break;
	case DOTNET_METHOD_ATTR_ASSEM:
	case DOTNET_METHOD_ATTR_FAM_AND_ASSEM:
		out |= RZ_BIN_METH_INTERNAL;
		break;
	default:
		break;
	}
	if (flags & DOTNET_METHOD_ATTR_STATIC) {
		out |= RZ_BIN_METH_STATIC;
	}
	if (flags & DOTNET_METHOD_ATTR_FINAL) {
		out |= RZ_BIN_METH_FINAL;
	}
	if (flags & DOTNET_METHOD_ATTR_VIRTUAL) {
		out |= RZ_BIN_METH_VIRTUAL;
	}
	if (flags & DOTNET_METHOD_ATTR_ABSTRACT) {
		out |= RZ_BIN_METH_ABSTRACT;
	}
	if ((flags & DOTNET_METHOD_ATTR_PINVOKE_IMPL) ||
		(impl_flags & DOTNET_METHOD_IMPL_CODE_TYPE_MASK) == DOTNET_METHOD_IMPL_NATIVE) {
		out |= RZ_BIN_METH_NATIVE;
	}
	if ((flags & DOTNET_METHOD_ATTR_SPECIAL_NAME) && name &&
		(RZ_STR_EQ(name, ".ctor") || RZ_STR_EQ(name, ".cctor"))) {
		out |= RZ_BIN_METH_CONSTRUCTOR;
	}
	return out;
}

/**
 * \brief Returns the flags of a class field from its FieldAttributes
 *
 * \param flags FieldAttributes (ECMA-335 II.23.1.5)
 * \return The RZ_BIN_METH_* flags
 */
static ut64 clr_field_flags(ut16 flags) {
	ut64 out = 0;
	switch (flags & DOTNET_FIELD_ATTR_ACCESS_MASK) {
	case DOTNET_FIELD_ATTR_PUBLIC:
		out |= RZ_BIN_METH_PUBLIC;
		break;
	case DOTNET_FIELD_ATTR_PRIVATE:
		out |= RZ_BIN_METH_PRIVATE;
		break;
	case DOTNET_FIELD_ATTR_FAMILY:
	case DOTNET_FIELD_ATTR_FAM_OR_ASSEM:
		out |= RZ_BIN_METH_PROTECTED;
		break;
	case DOTNET_FIELD_ATTR_ASSEMBLY:
	case DOTNET_FIELD_ATTR_FAM_AND_ASSEM:
		out |= RZ_BIN_METH_INTERNAL;
		break;
	default:
		break;
	}
	if (flags & DOTNET_FIELD_ATTR_STATIC) {
		out |= RZ_BIN_METH_STATIC;
	}
	if (flags & (DOTNET_FIELD_ATTR_INIT_ONLY | DOTNET_FIELD_ATTR_LITERAL)) {
		out |= RZ_BIN_METH_FINAL;
	}
	return out;
}

/**
 * \brief Returns the visibility of a type, from its TypeAttributes (ECMA-335 II.23.1.15)
 */
static RZ_OWN char *clr_type_visibility(ut32 flags) {
	const char *visibility = "private";
	switch (flags & DOTNET_TYPE_ATTR_VISIBILITY_MASK) {
	case DOTNET_TYPE_ATTR_PUBLIC:
		visibility = "public";
		break;
	case DOTNET_TYPE_ATTR_NESTED_PUBLIC:
		visibility = "nested public";
		break;
	case DOTNET_TYPE_ATTR_NESTED_PRIVATE:
		visibility = "nested private";
		break;
	case DOTNET_TYPE_ATTR_NESTED_FAMILY:
		visibility = "nested protected";
		break;
	case DOTNET_TYPE_ATTR_NESTED_ASSEMBLY:
	case DOTNET_TYPE_ATTR_NESTED_FAM_AND_ASSEM:
	case DOTNET_TYPE_ATTR_NESTED_FAM_OR_ASSEM:
		visibility = "nested internal";
		break;
	default:
		break;
	}
	if (flags & DOTNET_TYPE_ATTR_INTERFACE) {
		return rz_str_newf("%s interface", visibility);
	}
	return rz_str_newf("%s%s%s", visibility,
		(flags & DOTNET_TYPE_ATTR_ABSTRACT) ? " abstract" : "",
		(flags & DOTNET_TYPE_ATTR_SEALED) ? " sealed" : "");
}

/**
 * \brief Returns the code of a method, as resolved at load
 *
 * \param bin The PE object
 * \param rid 1-based row of the MethodDef table
 * \return The method, or NULL when there is none or its header cannot be read
 */
static RZ_BORROW const PeClrMethod *clr_method(RZ_NONNULL const PeObj *bin, ut32 rid) {
	if (!bin->clr_methods || !rid || rid > rz_vector_len(bin->clr_methods)) {
		return NULL;
	}
	const PeClrMethod *method = rz_vector_index_ptr(bin->clr_methods, rid - 1);
	return method->valid ? method : NULL;
}

/**
 * \brief Adds the exception handling clauses of a method to the object
 *
 * \param bin The PE object
 * \param buf The buffer
 * \param rva RVA of the header of the method
 * \param paddr Offset of the header of the method
 * \param header The header
 * \param max_clauses Number of clauses the object can have
 */
static void add_method_exceptions(RZ_NONNULL PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf, ut32 rva, ut64 paddr,
	RZ_NONNULL const RzBinDotnetMethodHeader *header, size_t max_clauses) {
	size_t count = bin->clr_exceptions ? rz_vector_len(bin->clr_exceptions) : 0;
	if (count >= max_clauses) {
		return;
	}
	RzVector /*<RzBinDotnetEhClause>*/ clauses;
	rz_vector_init(&clauses, sizeof(RzBinDotnetEhClause), NULL, NULL);
	if (!rz_bin_dotnet_read_method_eh(buf, paddr, header, max_clauses - count, &clauses)) {
		rz_vector_fini(&clauses);
		return;
	}
	if (!bin->clr_exceptions) {
		bin->clr_exceptions = rz_vector_new(sizeof(PeException), NULL, NULL);
	}
	ut64 body = (ut64)rva + header->header_size;
	const RzBinDotnetEhClause *clause;
	rz_vector_foreach (&clauses, clause) {
		PeException exception = {
			.source = body,
			.from = body + clause->try_offset,
			.to = body + clause->try_offset + clause->try_length,
			.handler = body + clause->handler_offset,
			.has_filter = clause->flags == DOTNET_EH_CLAUSE_FILTER,
		};
		exception.filter = exception.has_filter ? body + clause->class_token_or_filter : 0;
		if (!bin->clr_exceptions || !rz_vector_push(bin->clr_exceptions, &exception)) {
			break;
		}
	}
	rz_vector_fini(&clauses);
}

/**
 * \brief Resolves the address, the size and the exception handlers of the methods
 *
 * \param bin The PE object, with its final sections
 * \param buf The buffer
 */
static void resolve_methods(RZ_NONNULL PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf) {
	ut32 count = rz_bin_dotnet_table_row_count(bin->clr, DOTNET_TABLE_METHOD_DEF);
	if (!count) {
		return;
	}
	bin->clr_methods = rz_vector_new(sizeof(PeClrMethod), NULL, NULL);
	RzSetU *seen_bodies = rz_set_u_new();
	if (!bin->clr_methods || !seen_bodies) {
		rz_set_u_free(seen_bodies);
		return;
	}
	// clauses that do not overlap cannot be more than this
	size_t max_clauses = rz_buf_size(buf) / DOTNET_EH_CLAUSE_SMALL_SIZE;
	for (ut32 rid = 1; rid <= count; rid++) {
		RzBinDotnetMethodDefRow md;
		if (!rz_bin_dotnet_read_methoddef(bin->clr, rid, &md)) {
			break;
		}
		PeClrMethod method = {
			.vaddr = PE_(bin_pe_rva_to_va)(bin, md.rva),
			.paddr = PE_(bin_pe_rva_to_paddr)(bin, md.rva),
			.valid = true,
		};
		if (md.rva && (md.impl_flags & DOTNET_METHOD_IMPL_CODE_TYPE_MASK) == DOTNET_METHOD_IMPL_IL) {
			// the code of a managed method follows its header
			RzBinDotnetMethodHeader header;
			if (!method.paddr || !rz_bin_dotnet_read_method_header(buf, method.paddr, &header)) {
				method.valid = false;
			} else {
				if (header.has_more_sects && !rz_set_u_contains(seen_bodies, method.paddr)) {
					rz_set_u_add(seen_bodies, method.paddr);
					add_method_exceptions(bin, buf, md.rva, method.paddr, &header, max_clauses);
				}
				method.vaddr += header.header_size;
				method.paddr += header.header_size;
				method.size = header.code_size;
			}
		}
		if (!rz_vector_push(bin->clr_methods, &method)) {
			break;
		}
	}
	rz_set_u_free(seen_bodies);
}

/**
 * \brief Resolves the managed entry point of the CLI header
 *
 * \param bin The PE object, with its methods resolved
 * \return The entry point, or NULL when there is none or it is native
 */
static RZ_OWN struct pe_addr_t *resolve_clr_entrypoint(RZ_NONNULL const PeObj *bin) {
	const RzBinDotnetClrHeader *header = &bin->clr->header;
	ut32 token = header->entry_point_token;
	if ((header->flags & DOTNET_COMIMAGE_FLAGS_NATIVE_ENTRYPOINT) ||
		DOTNET_TOKEN_TABLE(token) != DOTNET_TABLE_METHOD_DEF) {
		return NULL;
	}
	RzBinDotnetMethodDefRow md;
	const PeClrMethod *method = clr_method(bin, DOTNET_TOKEN_RID(token));
	if (!method || !rz_bin_dotnet_read_methoddef(bin->clr, DOTNET_TOKEN_RID(token), &md) || !md.rva) {
		return NULL;
	}
	struct pe_addr_t *addr = RZ_NEW0(struct pe_addr_t);
	if (!addr) {
		return NULL;
	}
	addr->vaddr = method->vaddr;
	addr->paddr = method->paddr;
	return addr;
}

static void clr_resource_fini(RZ_NULLABLE void *element, RZ_UNUSED void *user) {
	PeClrResource *resource = element;
	if (!resource) {
		return;
	}
	free(resource->name);
}

/**
 * \brief Reads the resources embedded in the CLR resources directory (ManifestResource table)
 * \param bin The PE object
 * \param buf The buffer
 * \return The resources, or NULL when there are none
 *
 * Each embedded resource is a 4-byte length and the data.
 */
static RZ_OWN RzVector /*<PeClrResource>*/ *read_clr_resources(RZ_NONNULL const PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf) {
	const RzBinDotnetObj *clr = bin->clr;
	ut32 rsrc_rva = clr->header.resources_rva;
	ut32 rsrc_size = clr->header.resources_size;
	ut32 count = rz_bin_dotnet_table_row_count(clr, DOTNET_TABLE_MANIFEST_RESOURCE);
	if (!count || !rsrc_rva || rsrc_size < DOTNET_RESOURCE_LEN_SIZE) {
		return NULL;
	}
	RzVector *resources = rz_vector_new(sizeof(PeClrResource), clr_resource_fini, NULL);
	if (!resources) {
		return NULL;
	}
	ut64 image_base = PE_(bin_pe_get_image_base)(bin);
	for (ut32 rid = 1; rid <= count; rid++) {
		RzBinDotnetManifestResourceRow mr;
		if (!rz_bin_dotnet_read_manifest_resource(clr, rid, &mr)) {
			break;
		}
		// a resource with an implementation is in another file
		if (mr.implementation || mr.offset > rsrc_size || rsrc_size - mr.offset < DOTNET_RESOURCE_LEN_SIZE ||
			UT32_ADD_OVFCHK(rsrc_rva, mr.offset)) {
			continue;
		}
		ut32 entry_rva = rsrc_rva + mr.offset;
		ut64 entry_paddr = PE_(bin_pe_rva_to_paddr)(bin, entry_rva);
		if (!entry_paddr) {
			continue;
		}
		ut32 length = 0;
		ut64 offset = entry_paddr;
		if (!rz_buf_read_le32_offset(buf, &offset, &length) || length > rsrc_size - mr.offset - DOTNET_RESOURCE_LEN_SIZE) {
			continue;
		}
		char *name = rz_bin_dotnet_get_string(clr, mr.name);
		if (!name) {
			continue;
		}
		PeClrResource resource = {
			.name = name,
			.paddr = entry_paddr + DOTNET_RESOURCE_LEN_SIZE,
			.vaddr = image_base + (ut64)entry_rva + DOTNET_RESOURCE_LEN_SIZE,
			.size = length,
			.is_public = (mr.flags & DOTNET_MANIFEST_RESOURCE_VISIBILITY_MASK) == DOTNET_MANIFEST_RESOURCE_PUBLIC,
		};
		if (!rz_vector_push(resources, &resource)) {
			free(name);
			break;
		}
	}
	return resources;
}

static void clr_string_fini(RZ_NULLABLE void *element, RZ_UNUSED void *user) {
	PeClrString *string = element;
	if (!string) {
		return;
	}
	free(string->string);
}

/**
 * \brief Converts a UTF-16LE string of a heap and appends it to the strings
 *
 * \param strings The strings
 * \param data The UTF-16LE characters
 * \param size Size of \p data in bytes
 * \param paddr Offset of the string in the file
 * \param vaddr Address of the string
 */
static void add_clr_string(RZ_NONNULL RzVector /*<PeClrString>*/ *strings, RZ_NONNULL const ut8 *data, ut32 size, ut64 paddr, ut64 vaddr) {
	if (size < DOTNET_UTF16_CHAR_SIZE) {
		return;
	}
	char *utf8 = (char *)rz_str_utf16_to_utf8(data, size, false);
	if (RZ_STR_ISEMPTY(utf8)) {
		free(utf8);
		return;
	}
	PeClrString string = {
		.string = utf8,
		.paddr = paddr,
		.vaddr = vaddr,
		.size = size,
		.length = size / DOTNET_UTF16_CHAR_SIZE,
	};
	if (!rz_vector_push(strings, &string)) {
		free(utf8);
	}
}

/**
 * \brief Reads the strings of the \#US heap and the string constants of the Constant table
 * \param bin The PE object
 * \return The strings, or NULL when there are none
 *
 * Both are blobs of UTF-16LE characters.
 */
static RZ_OWN RzVector /*<PeClrString>*/ *read_clr_strings(RZ_NONNULL const PeObj *bin) {
	const RzBinDotnetObj *clr = bin->clr;
	bool has_us = clr->us_heap.data && clr->us_stream;
	bool has_constants = clr->blob_heap.data && clr->blob_stream && rz_bin_dotnet_table_row_count(clr, DOTNET_TABLE_CONSTANT);
	if (!has_us && !has_constants) {
		return NULL;
	}
	RzVector *strings = rz_vector_new(sizeof(PeClrString), clr_string_fini, NULL);
	if (!strings) {
		return NULL;
	}
	ut64 image_base = PE_(bin_pe_get_image_base)(bin);

	// the first blob of the #US heap is always empty
	for (ut64 off = DOTNET_US_HEAP_START_OFFSET; has_us && off < clr->us_heap.size;) {
		ut64 data_off = 0;
		ut32 length = 0;
		if (!rz_bin_dotnet_get_us_blob(clr, (ut32)off, &data_off, &length)) {
			break;
		}
		// the last byte of a blob is a flag, not a character
		add_clr_string(strings, clr->us_heap.data + data_off, length & ~(DOTNET_UTF16_CHAR_SIZE - 1u),
			clr->metadata_paddr + clr->us_stream->offset + data_off,
			image_base + clr->header.metadata_rva + clr->us_stream->offset + data_off);
		off = data_off + length;
	}

	if (!has_constants) {
		return strings;
	}
	RzSetU *seen = rz_set_u_new();
	if (!seen) {
		return strings;
	}
	// constants that do not overlap cannot be longer than the heap
	ut64 left = clr->blob_heap.size;
	ut32 count = rz_bin_dotnet_table_row_count(clr, DOTNET_TABLE_CONSTANT);
	for (ut32 rid = 1; rid <= count; rid++) {
		RzBinDotnetConstantRow row;
		if (!rz_bin_dotnet_read_constant(clr, rid, &row)) {
			break;
		}
		ut64 data_off = 0;
		ut32 length = 0;
		if (row.type != DOTNET_ELEMENT_TYPE_STRING || rz_set_u_contains(seen, row.value) ||
			!rz_bin_dotnet_get_blob(clr, row.value, &data_off, &length)) {
			continue;
		}
		rz_set_u_add(seen, row.value);
		if (length > left) {
			break;
		}
		left -= length;
		add_clr_string(strings, clr->blob_heap.data + data_off, length & ~(DOTNET_UTF16_CHAR_SIZE - 1u),
			clr->metadata_paddr + clr->blob_stream->offset + data_off,
			image_base + clr->header.metadata_rva + clr->blob_stream->offset + data_off);
	}
	rz_set_u_free(seen);
	return strings;
}

/**
 * \brief Reads the CLR header and the .NET metadata
 * \param bin The PE object
 * \param buf The buffer
 * \return true when the file has a CLR header, false otherwise
 */
RZ_IPI bool PE_(bin_pe_init_clr)(RZ_NONNULL PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf) {
	rz_return_val_if_fail(bin && buf, false);
	const PE_(image_data_directory) *clr_dir = &bin->data_directory[PE_IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR];
	if (!clr_dir->VirtualAddress) {
		return false;
	}
	ut64 clr_hdr_paddr = PE_(bin_pe_rva_to_paddr)(bin, clr_dir->VirtualAddress);
	if (!clr_hdr_paddr || clr_hdr_paddr >= rz_buf_size(buf)) {
		return false;
	}
	bin->clr = rz_bin_dotnet_new(buf, clr_hdr_paddr, clr_rva_to_paddr, bin);
	return bin->clr != NULL;
}

/**
 * \brief Reads the FieldRVA table mapping Field RIDs to their initial-data RVAs
 * \param clr The .NET metadata object
 * \return A hash table mapping Field RID to RVA, or NULL when there are no FieldRVA entries
 */
static RZ_OWN HtUU *read_clr_field_rvas(RZ_NONNULL const RzBinDotnetObj *clr) {
	rz_return_val_if_fail(clr, NULL);
	ut32 rva_count = rz_bin_dotnet_table_row_count(clr, DOTNET_TABLE_FIELD_RVA);
	if (!rva_count) {
		return NULL;
	}
	HtUU *rvas = ht_uu_new();
	if (!rvas) {
		return NULL;
	}
	for (ut32 idx = 0; idx < rva_count; idx++) {
		ut32 rid = idx + 1;
		RzBinDotnetFieldRvaRow row;
		if (rz_bin_dotnet_read_field_rva(clr, rid, &row) && row.field && row.rva) {
			ht_uu_update(rvas, row.field, row.rva);
		}
	}
	return rvas;
}

/**
 * \brief Resolves the methods, the entry point, the resources and the strings of the .NET metadata
 * \param bin The PE object, with its final sections
 * \param buf The buffer
 */
RZ_IPI void PE_(bin_pe_init_clr_data)(RZ_NONNULL PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf) {
	rz_return_if_fail(bin && buf);
	if (!bin->clr) {
		return;
	}
	resolve_methods(bin, buf);
	bin->clr_field_rvas = read_clr_field_rvas(bin->clr);
	bin->clr_entrypoint = resolve_clr_entrypoint(bin);
	bin->clr_resources = read_clr_resources(bin, buf);
	bin->clr_strings = read_clr_strings(bin);
}

/**
 * \brief Returns the methods of the .NET metadata as symbols
 * \param bin The PE object
 * \return The symbols, or NULL when the file has no .NET methods
 *
 * The methods whose header cannot be read are not listed.
 */
RZ_OWN RzList /*<RzBinSymbol *>*/ *PE_(bin_pe_get_clr_symbols)(RZ_NONNULL const PeObj *bin) {
	rz_return_val_if_fail(bin, NULL);
	if (!bin->clr || !bin->clr_methods) {
		return NULL;
	}
	RzList /*<RzBinSymbol *>*/ *methods = rz_list_newf((RzListFree)rz_bin_symbol_free);
	if (!methods) {
		return NULL;
	}
	ut32 cached_owner = 0;
	char *type_name = NULL;
	ut32 count = rz_vector_len(bin->clr_methods);
	for (ut32 rid = 1; rid <= count; rid++) {
		const PeClrMethod *method = clr_method(bin, rid);
		RzBinDotnetMethodDefRow md;
		if (!method || !rz_bin_dotnet_read_methoddef(bin->clr, rid, &md)) {
			continue;
		}
		ut32 owner = rz_bin_dotnet_get_member_owner(bin->clr, DOTNET_TABLE_METHOD_DEF, rid);
		if (owner != cached_owner) {
			free(type_name);
			type_name = owner ? rz_bin_dotnet_get_typedef_fullname(bin->clr, owner) : NULL;
			cached_owner = owner;
		}
		RzBinSymbol *sym = RZ_NEW0(RzBinSymbol);
		if (!sym) {
			break;
		}
		char *name = rz_bin_dotnet_get_string(bin->clr, md.name);
		sym->method_flags = clr_method_flags(md.flags, md.impl_flags, name);
		sym->name = RZ_STR_ISNOTEMPTY(type_name)
			? rz_str_newf("%s::%s", type_name, rz_str_get(name))
			: rz_str_dup(rz_str_get(name));
		free(name);
		sym->type = RZ_BIN_TYPE_FUNC_STR;
		sym->vaddr = method->vaddr;
		sym->paddr = method->paddr;
		sym->size = method->size;
		sym->ordinal = rid;
		if (!sym->name || !rz_list_append(methods, sym)) {
			rz_bin_symbol_free(sym);
			break;
		}
	}
	free(type_name);
	return methods;
}

/**
 * \brief Adds the methods of the MethodDef table to their classes
 *
 * \param bin The PE object
 * \param classes The classes, indexed by TypeDef RID - 1; an entry can be NULL
 */
static void add_class_methods(RZ_NONNULL const PeObj *bin, RZ_NONNULL RzBinClass **classes) {
	const RzBinDotnetObj *clr = bin->clr;
	ut32 count = rz_bin_dotnet_table_row_count(clr, DOTNET_TABLE_METHOD_DEF);
	for (ut32 rid = 1; rid <= count; rid++) {
		ut32 owner = rz_bin_dotnet_get_member_owner(clr, DOTNET_TABLE_METHOD_DEF, rid);
		RzBinClass *klass = owner ? classes[owner - 1] : NULL;
		const PeClrMethod *method = clr_method(bin, rid);
		RzBinDotnetMethodDefRow md;
		if (!klass || !method || !rz_bin_dotnet_read_methoddef(clr, rid, &md)) {
			continue;
		}
		char *name = rz_bin_dotnet_get_string(clr, md.name);
		if (!name) {
			continue;
		}
		RzBinSymbol *sym = RZ_NEW0(RzBinSymbol);
		if (!sym) {
			free(name);
			break;
		}
		sym->name = name;
		sym->dname = rz_bin_dotnet_decode_method_sig(clr, md.signature, name);
		sym->classname = rz_str_dup(klass->name);
		sym->type = RZ_BIN_TYPE_METH_STR;
		sym->vaddr = method->vaddr;
		sym->paddr = method->paddr;
		sym->size = method->size;
		sym->ordinal = rid;
		sym->visibility = md.flags;
		sym->method_flags = clr_method_flags(md.flags, md.impl_flags, name);
		if (!klass->addr && md.rva) {
			klass->addr = method->vaddr;
		}
		if (!rz_list_append(klass->methods, sym)) {
			rz_bin_symbol_free(sym);
			break;
		}
	}
}

/**
 * \brief Adds the fields of the Field table to their classes, with the address of their data
 *
 * \param bin The PE object
 * \param classes The classes, indexed by TypeDef RID - 1; an entry can be NULL
 */
static void add_class_fields(RZ_NONNULL const PeObj *bin, RZ_NONNULL RzBinClass **classes) {
	const RzBinDotnetObj *clr = bin->clr;
	ut32 count = rz_bin_dotnet_table_row_count(clr, DOTNET_TABLE_FIELD);
	for (ut32 rid = 1; rid <= count; rid++) {
		ut32 owner = rz_bin_dotnet_get_member_owner(clr, DOTNET_TABLE_FIELD, rid);
		RzBinClass *klass = owner ? classes[owner - 1] : NULL;
		RzBinDotnetFieldRow row;
		if (!klass || !rz_bin_dotnet_read_field(clr, rid, &row)) {
			continue;
		}
		char *name = rz_bin_dotnet_get_string(clr, row.name);
		if (!name) {
			continue;
		}
		RzBinClassField *field = RZ_NEW0(RzBinClassField);
		if (!field) {
			free(name);
			break;
		}
		field->name = name;
		field->classname = rz_str_dup(klass->name);
		field->type = rz_bin_dotnet_decode_field_sig(clr, row.signature);
		field->visibility = row.flags;
		field->flags = clr_field_flags(row.flags);
		bool found = false;
		ut64 rva = bin->clr_field_rvas ? ht_uu_find(bin->clr_field_rvas, rid, &found) : 0;
		field->vaddr = found ? PE_(bin_pe_rva_to_va)(bin, rva) : UT64_MAX;
		field->paddr = found ? PE_(bin_pe_rva_to_paddr)(bin, rva) : UT64_MAX;
		if (!rz_list_append(klass->fields, field)) {
			rz_bin_class_field_free(field);
			break;
		}
	}
}

/**
 * \brief Builds the classes of the TypeDef table, with their methods and fields
 * \param bin The PE object
 * \return The classes, or NULL when the file has no .NET types
 */
RZ_OWN RzPVector /*<RzBinClass *>*/ *PE_(bin_pe_get_clr_classes)(RZ_NONNULL const PeObj *bin) {
	rz_return_val_if_fail(bin, NULL);
	if (!bin->clr) {
		return NULL;
	}
	const RzBinDotnetObj *clr = bin->clr;
	ut32 count = rz_bin_dotnet_table_row_count(clr, DOTNET_TABLE_TYPE_DEF);
	if (!count) {
		return NULL;
	}
	RzPVector *classes = rz_pvector_new((RzPVectorFree)rz_bin_class_free);
	RzBinClass **by_typedef = RZ_NEWS0(RzBinClass *, count);
	if (!classes || !by_typedef) {
		rz_pvector_free(classes);
		free(by_typedef);
		return NULL;
	}
	for (ut32 rid = 1; rid <= count; rid++) {
		RzBinDotnetTypeDefRow td;
		if (!rz_bin_dotnet_read_typedef(clr, rid, &td)) {
			break;
		}
		char *name = rz_bin_dotnet_get_typedef_fullname(clr, rid);
		if (RZ_STR_ISEMPTY(name)) {
			free(name);
			continue;
		}
		RzBinClass *klass = RZ_NEW0(RzBinClass);
		if (!klass) {
			free(name);
			break;
		}
		klass->name = name;
		klass->super = td.extends ? rz_bin_dotnet_get_typedef_or_ref_name(clr, td.extends) : NULL;
		klass->visibility = td.flags;
		klass->visibility_str = clr_type_visibility(td.flags);
		klass->methods = rz_list_newf((RzListFree)rz_bin_symbol_free);
		klass->fields = rz_list_newf((RzListFree)rz_bin_class_field_free);
		if (!klass->methods || !klass->fields || !rz_pvector_push(classes, klass)) {
			rz_bin_class_free(klass);
			break;
		}
		by_typedef[rid - 1] = klass;
	}
	add_class_methods(bin, by_typedef);
	add_class_fields(bin, by_typedef);
	free(by_typedef);
	return classes;
}

/**
 * \brief Appends the P/Invoke imports of the ImplMap table
 * \param bin The PE object
 * \param out The imports are appended here
 */
void PE_(bin_pe_get_clr_imports)(RZ_NONNULL const PeObj *bin, RZ_NONNULL RzPVector /*<RzBinImport *>*/ *out) {
	rz_return_if_fail(bin && out);
	if (!bin->clr) {
		return;
	}
	const RzBinDotnetObj *clr = bin->clr;
	ut32 count = rz_bin_dotnet_table_row_count(clr, DOTNET_TABLE_IMPL_MAP);
	ut32 ordinal = rz_pvector_len(out);
	for (ut32 rid = 1; rid <= count; rid++) {
		RzBinDotnetImplMapRow row;
		if (!rz_bin_dotnet_read_implmap(clr, rid, &row)) {
			break;
		}
		char *name = rz_bin_dotnet_get_string(clr, row.import_name);
		if (RZ_STR_ISEMPTY(name)) {
			free(name);
			continue;
		}
		RzBinImport *import = RZ_NEW0(RzBinImport);
		if (!import) {
			free(name);
			break;
		}
		ut32 module_name = 0;
		import->name = name;
		if (rz_bin_dotnet_read_module_ref(clr, row.import_scope, &module_name)) {
			import->libname = rz_bin_dotnet_get_string(clr, module_name);
		}
		if (!import->libname) {
			import->libname = rz_str_dup("");
		}
		import->bind = "NONE";
		import->type = "FUNC";
		import->ordinal = ++ordinal;

		RzBinDotnetTableId table = DOTNET_TABLE_COUNT;
		ut32 member = 0;
		if (rz_bin_dotnet_decode_coded_index(DOTNET_CODED_MEMBER_FORWARDED, row.member_forwarded, &table, &member) &&
			table == DOTNET_TABLE_METHOD_DEF) {
			ut32 owner = rz_bin_dotnet_get_member_owner(clr, table, member);
			import->classname = owner ? rz_bin_dotnet_get_typedef_fullname(clr, owner) : NULL;
		}
		if (!rz_pvector_push(out, import)) {
			rz_bin_import_free(import);
			break;
		}
	}
}

/**
 * \brief Appends a library name, unless it is already listed
 *
 * \param seen Lowercase names of the libraries: Windows file names are case insensitive
 * \param out The libraries
 * \param name The name, owned by this function; can be NULL
 */
static void add_clr_lib(RZ_NONNULL RzSetS *seen, RZ_NONNULL RzPVector /*<char *>*/ *out, RZ_NULLABLE RZ_OWN char *name) {
	if (RZ_STR_ISEMPTY(name)) {
		free(name);
		return;
	}
	char *key = rz_str_dup(name);
	if (!key) {
		free(name);
		return;
	}
	rz_str_case(key, false);
	if (rz_set_s_contains(seen, key) || !rz_pvector_push(out, name)) {
		free(name);
	} else {
		rz_set_s_add(seen, key);
	}
	free(key);
}

/**
 * \brief Appends the libraries of the ModuleRef (P/Invoke) and AssemblyRef tables
 * \param bin The PE object
 * \param out The names are appended here; the ones it already has are skipped
 */
void PE_(bin_pe_get_clr_libs)(RZ_NONNULL const PeObj *bin, RZ_NONNULL RzPVector /*<char *>*/ *out) {
	rz_return_if_fail(bin && out);
	if (!bin->clr) {
		return;
	}
	const RzBinDotnetObj *clr = bin->clr;
	RzSetS *seen = rz_set_s_new(HT_STR_DUP);
	if (!seen) {
		return;
	}
	void **it;
	rz_pvector_foreach (out, it) {
		char *key = rz_str_dup(*it);
		if (key) {
			rz_str_case(key, false);
			rz_set_s_add(seen, key);
			free(key);
		}
	}
	ut32 count = rz_bin_dotnet_table_row_count(clr, DOTNET_TABLE_MODULE_REF);
	for (ut32 rid = 1; rid <= count; rid++) {
		ut32 name = 0;
		if (rz_bin_dotnet_read_module_ref(clr, rid, &name)) {
			add_clr_lib(seen, out, rz_bin_dotnet_get_string(clr, name));
		}
	}
	count = rz_bin_dotnet_table_row_count(clr, DOTNET_TABLE_ASSEMBLY_REF);
	for (ut32 rid = 1; rid <= count; rid++) {
		RzBinDotnetAssemblyRefRow row;
		if (rz_bin_dotnet_read_assembly_ref(clr, rid, &row)) {
			add_clr_lib(seen, out, rz_bin_dotnet_get_string(clr, row.name));
		}
	}
	rz_set_s_free(seen);
}

/**
 * \brief Returns the virtual address of the code of a method
 * \param bin The PE object
 * \param method_rid 1-based row of the MethodDef table
 * \return The address, or UT64_MAX when there is no such method or its header cannot be read
 */
ut64 PE_(bin_pe_get_clr_methoddef_offset)(RZ_NONNULL const PeObj *bin, ut32 method_rid) {
	rz_return_val_if_fail(bin, UT64_MAX);
	const PeClrMethod *method = clr_method(bin, method_rid);
	return method ? method->vaddr : UT64_MAX;
}

/**
 * \brief Returns the virtual address of the characters of a user string
 * \param bin The PE object
 * \param us_offset Offset of the string in the \#US heap
 * \return The address, or UT64_MAX when there is no such string
 */
ut64 PE_(bin_pe_get_clr_us_offset)(RZ_NONNULL const PeObj *bin, ut32 us_offset) {
	rz_return_val_if_fail(bin, UT64_MAX);
	ut64 data_off = 0;
	ut32 length = 0;
	if (!bin->clr || !bin->clr->us_stream || !rz_bin_dotnet_get_us_blob(bin->clr, us_offset, &data_off, &length)) {
		return UT64_MAX;
	}
	return PE_(bin_pe_get_image_base)(bin) + bin->clr->header.metadata_rva + bin->clr->us_stream->offset + data_off;
}

/**
 * \brief Returns the virtual address of a static field's initial data from the FieldRVA table
 * \param bin The PE object
 * \param field_rid 1-based row of the Field table
 * \return The virtual address, or UT64_MAX when the field has no FieldRVA entry
 */
ut64 PE_(bin_pe_get_clr_field_offset)(RZ_NONNULL const PeObj *bin, ut32 field_rid) {
	rz_return_val_if_fail(bin, UT64_MAX);
	if (!bin->clr_field_rvas || !field_rid) {
		return UT64_MAX;
	}
	bool found = false;
	ut64 rva = ht_uu_find(bin->clr_field_rvas, field_rid, &found);
	return found ? PE_(bin_pe_rva_to_va)(bin, rva) : UT64_MAX;
}

/**
 * \brief Returns the managed entry point of the .NET metadata
 * \return The entry point, or NULL when there is none or it is native
 */
RZ_BORROW const struct pe_addr_t *PE_(bin_pe_get_clr_entrypoint)(RZ_NONNULL const PeObj *bin) {
	rz_return_val_if_fail(bin, NULL);
	return bin->clr_entrypoint;
}

/**
 * \brief Returns the resources embedded in the CLR resources directory
 * \return The resources, or NULL when there are none
 */
RZ_BORROW const RzVector /*<PeClrResource>*/ *PE_(bin_pe_get_clr_resources)(RZ_NONNULL const PeObj *bin) {
	rz_return_val_if_fail(bin, NULL);
	return bin->clr_resources;
}

/**
 * \brief Returns the strings of the \#US heap and the string constants
 * \return The strings, or NULL when there are none
 */
RZ_BORROW const RzVector /*<PeClrString>*/ *PE_(bin_pe_get_clr_user_strings)(RZ_NONNULL const PeObj *bin) {
	rz_return_val_if_fail(bin, NULL);
	return bin->clr_strings;
}
