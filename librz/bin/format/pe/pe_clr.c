// SPDX-FileCopyrightText: 2008-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2008-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008-2019 inisider <inisider@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include "pe.h"
#include <rz_util/rz_utf16.h>

#define CLR_METHOD_IMPL_NATIVE       0x01 ///< MethodImplAttributes: the method is native code
#define CLR_RESOURCE_PUBLIC          0x01 ///< ManifestResourceAttributes: the resource is public
#define CLR_RESOURCE_VISIBILITY_MASK 0x07

/**
 * \brief A heap of the metadata: its offset and size in the file
 */
typedef struct {
	ut64 base;
	ut64 size;
} ClrHeap;

/**
 * \brief Returns the heap of a stream, clamped to the end of the file
 */
static ClrHeap clr_heap(RZ_BORROW RZ_NONNULL RzBuffer *buf, RZ_NONNULL const Pe_image_clr *clr, RZ_NULLABLE const Pe_image_metadata_stream *stream) {
	ClrHeap heap = { 0 };
	if (!stream) {
		return heap;
	}
	ut64 buf_size = rz_buf_size(buf);
	heap.base = RZ_MIN(clr->metadata_offset + stream->Offset, buf_size);
	heap.size = RZ_MIN((ut64)stream->Size, buf_size - heap.base);
	return heap;
}

/**
 * \brief Returns a string of the \#Strings heap
 * \param buf The buffer
 * \param heap The \#Strings heap
 * \param index The index of the string in the heap
 * \return The string, or NULL when it does not end in the heap
 */
static RZ_OWN char *clr_heap_get_string(RZ_BORROW RZ_NONNULL RzBuffer *buf, RZ_NONNULL const ClrHeap *heap, ut32 index) {
	if (index >= heap->size) {
		return NULL;
	}
	ut64 left = heap->size - index;
	char *string = rz_buf_get_nstring(buf, heap->base + index, left, true);
	if (string && rz_str_nlen(string, left) >= left) {
		// the terminator is after the end of the heap
		RZ_FREE(string);
	}
	return string;
}

/**
 * \brief Reads an unsigned integer compressed as in ECMA-335 II.23.2
 * \param b The buffer
 * \param offset The offset of the integer, moved past it
 * \param value The integer
 * \return true on success, false when the encoding is invalid or the buffer ends before it
 *
 * The high bits of the first byte give the size: 0 for 1 byte, 10 for 2 bytes, 110 for 4
 * bytes; the value is stored big endian in the other bits.
 */
static bool clr_read_compressed_u32(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT ut32 *value) {
	ut64 cursor = *offset;
	ut8 first = 0;
	if (!rz_buf_read8_offset(b, &cursor, &first)) {
		return false;
	}
	if (!(first & 0x80)) {
		*value = first;
		*offset = cursor;
		return true;
	}
	if ((first & 0xC0) == 0x80) {
		ut8 low = 0;
		if (!rz_buf_read8_offset(b, &cursor, &low)) {
			return false;
		}
		*value = ((ut32)(first & 0x3F) << 8) | low;
		*offset = cursor;
		return true;
	}
	if ((first & 0xE0) == 0xC0) {
		ut8 rest[3] = { 0 };
		if (!rz_buf_read_offset(b, &cursor, rest, sizeof(rest))) {
			return false;
		}
		*value = ((ut32)(first & 0x1F) << 24) | ((ut32)rest[0] << 16) | ((ut32)rest[1] << 8) | rest[2];
		*offset = cursor;
		return true;
	}
	return false;
}

/**
 * \brief Resolves the name, the address and the size of the code of a method
 * \param bin The PE object
 * \param buf The buffer
 * \param strings The \#Strings heap
 * \param methoddef The method
 * \param type_namespace The namespace of the type of the method; can be NULL
 * \param type_name The name of the type of the method; can be NULL
 */
static void resolve_method(RZ_NONNULL const PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf, RZ_NONNULL const ClrHeap *strings,
	RZ_NONNULL Pe_image_metadata_methoddef *methoddef, RZ_NULLABLE const char *type_namespace, RZ_NULLABLE const char *type_name) {
	char *name = clr_heap_get_string(buf, strings, methoddef->name);
	methoddef->full_name = rz_str_newf("%s%s%s::%s",
		type_namespace ? type_namespace : "",
		RZ_STR_ISNOTEMPTY(type_namespace) ? "::" : "",
		type_name ? type_name : "",
		name ? name : "");
	free(name);

	RzBinSymbol sym = { 0 };
	sym.vaddr = PE_(bin_pe_rva_to_va)(bin, methoddef->rva);
	sym.paddr = PE_(bin_pe_rva_to_paddr)(bin, methoddef->rva);
	methoddef->has_header = true;
	if (!(methoddef->implflags & CLR_METHOD_IMPL_NATIVE) && methoddef->rva) {
		// the code of a managed method follows its header
		methoddef->has_header = bin_pe_dotnet_read_method_header(bin->clr, buf, &sym);
	}
	methoddef->vaddr = sym.vaddr;
	methoddef->paddr = sym.paddr;
	methoddef->size = sym.size;
}

/**
 * \brief Resolves the methods of the MethodDef table, with the types they belong to
 * \param bin The PE object
 * \param buf The buffer
 * \param strings The \#Strings heap
 *
 * Each TypeDef has the index of its first method in the MethodDef table: its methods go up
 * to the first method of the next TypeDef.
 */
static void resolve_methods(RZ_NONNULL const PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf, RZ_NONNULL const ClrHeap *strings) {
	const Pe_image_clr *clr = bin->clr;
	RzListIter *type_it = rz_list_iterator(clr->typedefs);
	char *type_name = NULL;
	char *type_namespace = NULL;
	ut32 type_methods_start = rz_pvector_len(clr->methoddefs) + 1;
	ut32 type_methods_end = type_methods_start;
	if (type_it) {
		Pe_image_metadata_typedef *typedef_ = rz_list_val(type_it);
		type_name = clr_heap_get_string(buf, strings, typedef_->name);
		type_namespace = clr_heap_get_string(buf, strings, typedef_->namespace);
		type_methods_start = typedef_->methodlist;
		type_methods_end = rz_pvector_len(clr->methoddefs) + 1;
		type_it = rz_list_next(type_it);
		if (type_it) {
			Pe_image_metadata_typedef *next_typedef = rz_list_val(type_it);
			type_methods_end = next_typedef->methodlist;
		}
	}

	ut32 index = 1;
	void **it;
	rz_pvector_foreach (clr->methoddefs, it) {
		Pe_image_metadata_methoddef *methoddef = *it;
		if ((type_name || type_namespace) && index >= type_methods_start && index >= type_methods_end && type_it) {
			// the method belongs to the next type
			free(type_name);
			free(type_namespace);
			Pe_image_metadata_typedef *typedef_ = rz_list_val(type_it);
			type_name = clr_heap_get_string(buf, strings, typedef_->name);
			type_namespace = clr_heap_get_string(buf, strings, typedef_->namespace);
			type_it = rz_list_next(type_it);
			if (type_it) {
				Pe_image_metadata_typedef *next_typedef = rz_list_val(type_it);
				type_methods_end = next_typedef->methodlist;
			} else {
				type_methods_end = rz_pvector_len(clr->methoddefs) + 1;
			}
		}
		resolve_method(bin, buf, strings, methoddef, type_namespace, type_name);
		index++;
	}
	free(type_name);
	free(type_namespace);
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
 * \param strings The \#Strings heap
 * \return The resources, or NULL when there are none
 *
 * Each embedded resource is a 4-byte length and the data.
 */
static RZ_OWN RzVector /*<PeClrResource>*/ *read_clr_resources(RZ_NONNULL const PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf, RZ_NONNULL const ClrHeap *strings) {
	const Pe_image_clr *clr = bin->clr;
	if (!clr->header || !clr->manifestresources || !clr->strings_stream) {
		return NULL;
	}
	ut32 rsrc_rva = clr->header->ResourcesDirectoryAddress;
	ut32 rsrc_size = clr->header->ResourcesDirectorySize;
	if (!rsrc_rva || rsrc_size < 4) {
		return NULL;
	}
	RzVector *resources = rz_vector_new(sizeof(PeClrResource), clr_resource_fini, NULL);
	if (!resources) {
		return NULL;
	}
	ut64 image_base = PE_(bin_pe_get_image_base)(bin);
	void **it;
	rz_pvector_foreach (clr->manifestresources, it) {
		Pe_image_metadata_manifestresource *mr = *it;
		// a resource with an implementation is in another file
		if (mr->implementation || mr->offset > rsrc_size || rsrc_size - mr->offset < 4 || UT32_ADD_OVFCHK(rsrc_rva, mr->offset)) {
			continue;
		}
		ut32 entry_rva = rsrc_rva + mr->offset;
		ut64 entry_paddr = PE_(bin_pe_rva_to_paddr)(bin, entry_rva);
		ut32 length = 0;
		ut64 offset = entry_paddr;
		if (!rz_buf_read_le32_offset(buf, &offset, &length) || length > rsrc_size - mr->offset - 4) {
			continue;
		}
		char *name = clr_heap_get_string(buf, strings, mr->name);
		if (!name) {
			continue;
		}
		PeClrResource resource = {
			.name = name,
			.paddr = entry_paddr + 4,
			.vaddr = image_base + (ut64)entry_rva + 4,
			.size = length,
			.is_public = (mr->flags & CLR_RESOURCE_VISIBILITY_MASK) == CLR_RESOURCE_PUBLIC,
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
 * \brief Reads the strings of the \#US heap: blobs of UTF-16LE characters
 * \param bin The PE object
 * \param buf The buffer
 * \return The strings, or NULL when there are none
 */
static RZ_OWN RzVector /*<PeClrString>*/ *read_clr_user_strings(RZ_NONNULL const PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf) {
	const Pe_image_clr *clr = bin->clr;
	if (!clr->header || !clr->us_stream || clr->us_stream->Size <= 1) {
		return NULL;
	}
	ClrHeap us = clr_heap(buf, clr, clr->us_stream);
	RzVector *strings = rz_vector_new(sizeof(PeClrString), clr_string_fini, NULL);
	if (!strings) {
		return NULL;
	}
	ut64 md_paddr = PE_(bin_pe_rva_to_paddr)(bin, clr->header->MetaDataDirectoryAddress);
	ut64 us_paddr_base = md_paddr + clr->us_stream->Offset;
	ut64 us_vaddr_base = PE_(bin_pe_get_image_base)(bin) + (ut64)clr->header->MetaDataDirectoryAddress + clr->us_stream->Offset;

	// the first blob of the heap is always empty
	ut64 off = 1;
	while (off < us.size) {
		ut32 blob_len = 0;
		ut64 blob_offset = us.base + off;
		if (!clr_read_compressed_u32(buf, &blob_offset, &blob_len)) {
			break;
		}
		ut64 hdr_len = blob_offset - (us.base + off);
		if (hdr_len > us.size - off || blob_len > us.size - off - hdr_len) {
			break;
		}
		// the last byte of a blob is a flag, not a character
		ut32 str_bytes = blob_len & ~1u;
		if (str_bytes >= 2) {
			ut8 *raw = malloc(str_bytes);
			if (!raw) {
				break;
			}
			char *utf8 = NULL;
			if (rz_buf_read_offset(buf, &blob_offset, raw, str_bytes)) {
				utf8 = (char *)rz_str_utf16_to_utf8(raw, str_bytes, false);
			}
			free(raw);
			if (RZ_STR_ISNOTEMPTY(utf8)) {
				PeClrString string = {
					.string = utf8,
					.paddr = us_paddr_base + off + hdr_len,
					.vaddr = us_vaddr_base + off + hdr_len,
					.size = str_bytes,
					.length = str_bytes / 2,
				};
				if (!rz_vector_push(strings, &string)) {
					free(utf8);
					break;
				}
			} else {
				free(utf8);
			}
		}
		off += hdr_len + blob_len;
	}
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
	ut64 image_clr_hdr_paddr = PE_(bin_pe_rva_to_paddr)(bin, clr_dir->VirtualAddress);
	Pe_image_clr *clr = RZ_NEW0(Pe_image_clr);
	if (!clr) {
		return false;
	}
	if (!bin_pe_dotnet_init_clr(clr, buf, image_clr_hdr_paddr)) {
		return false;
	}
	ut64 metadata_directory = PE_(bin_pe_rva_to_paddr)(bin, clr->header->MetaDataDirectoryAddress);
	bin_pe_dotnet_init_metadata(clr, buf, metadata_directory);
	bin->clr = clr;
	return true;
}

/**
 * \brief Resolves the methods, the resources and the user strings of the .NET metadata
 * \param bin The PE object, with its final sections
 * \param buf The buffer
 */
RZ_IPI void PE_(bin_pe_init_clr_data)(RZ_NONNULL PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf) {
	rz_return_if_fail(bin && buf);
	if (!bin->clr) {
		return;
	}
	ClrHeap strings = clr_heap(buf, bin->clr, bin->clr->strings_stream);
	if (bin->clr->methoddefs) {
		resolve_methods(bin, buf, &strings);
	}
	bin->clr_resources = read_clr_resources(bin, buf, &strings);
	bin->clr_strings = read_clr_user_strings(bin, buf);
}

/**
 * \brief Returns the methods of the .NET metadata as symbols
 * \param bin The PE object
 * \return The symbols, or NULL when the file has no .NET metadata
 *
 * The methods are listed up to the first one whose header cannot be read.
 */
RZ_OWN RzList /*<RzBinSymbol *>*/ *PE_(bin_pe_get_clr_symbols)(RZ_NONNULL const PeObj *bin) {
	rz_return_val_if_fail(bin, NULL);
	if (!bin->clr || !bin->clr->methoddefs) {
		return NULL;
	}
	RzList /*<RzBinSymbol *>*/ *methods = rz_list_newf((RzListFree)rz_bin_symbol_free);
	if (!methods) {
		return NULL;
	}
	void **it;
	rz_pvector_foreach (bin->clr->methoddefs, it) {
		const Pe_image_metadata_methoddef *methoddef = *it;
		if (!methoddef->has_header) {
			break;
		}
		RzBinSymbol *sym = RZ_NEW0(RzBinSymbol);
		if (!sym) {
			break;
		}
		sym->name = rz_str_dup(methoddef->full_name);
		sym->type = RZ_BIN_TYPE_FUNC_STR;
		sym->vaddr = methoddef->vaddr;
		sym->paddr = methoddef->paddr;
		sym->size = methoddef->size;
		rz_list_append(methods, sym);
	}
	return methods;
}

/**
 * \brief Returns the virtual address of the code of a method
 * \param bin The PE object
 * \param methoddef The method
 * \return The address, or UT64_MAX when the header of the method cannot be read
 */
ut64 PE_(bin_pe_get_clr_methoddef_offset)(RZ_NONNULL const PeObj *bin, RZ_NULLABLE const Pe_image_metadata_methoddef *methoddef) {
	rz_return_val_if_fail(bin, UT64_MAX);
	if (!bin->clr || !methoddef || !methoddef->has_header) {
		return UT64_MAX;
	}
	return methoddef->vaddr;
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
 * \brief Returns the strings of the \#US heap
 * \return The strings, or NULL when there are none
 */
RZ_BORROW const RzVector /*<PeClrString>*/ *PE_(bin_pe_get_clr_user_strings)(RZ_NONNULL const PeObj *bin) {
	rz_return_val_if_fail(bin, NULL);
	return bin->clr_strings;
}
