// SPDX-FileCopyrightText: 2022. The YARA Authors. All Rights Reserved.
// SPDX-FileCopyrightText: 2022 wingdeans <wingdeans@protonmail.com>
// SPDX-License-Identifier: Apache-2.0

/**
 * \file dotnet.c
 * Parser of the .NET metadata of a PE file, as described in ECMA-335 partition II.
 *
 * The CLR header (II.25.3.3) points to the metadata root (II.24.2.1), which lists the
 * streams. The \#~ stream (II.24.2.6) has the metadata tables (II.22): only the TypeDef,
 * MethodDef and ManifestResource tables are kept, the other ones are skipped.
 *
 * All the metadata is little endian.
 */

#include "pe.h"
#include "dotnet.h"
#include <rz_util/rz_alloc.h>

#define METADATA_SIGNATURE          0x424A5342 ///< "BSJB"
#define METADATA_STREAM_NAME_LENGTH 32 ///< longest name of a stream, with its terminator
#define METADATA_TABLES             64 ///< number of bits of Valid
#define CLR_HEADER_SIZE             0x48

// HeapSizes flags of the \#~ stream (II.24.2.6)
#define HEAP_STRING_4 0x01 ///< indexes of the \#Strings heap have 4 bytes
#define HEAP_GUID_4   0x02 ///< indexes of the \#GUID heap have 4 bytes
#define HEAP_BLOB_4   0x04 ///< indexes of the \#Blob heap have 4 bytes
#define HEAP_EXTRA    0x40 ///< a 4-byte value follows the row counts (not in ECMA-335, used by the runtime)

// method header formats (II.25.4.1)
#define METHOD_HEADER_FORMAT_MASK 0x03
#define METHOD_HEADER_TINY        0x02
#define METHOD_HEADER_FAT         0x03

/**
 * \brief Sizes needed to compute the size of the rows of the tables
 */
typedef struct {
	ut32 rows[METADATA_TABLES]; ///< number of rows of each table
	ut32 string; ///< size of an index of the \#Strings heap
	ut32 guid; ///< size of an index of the \#GUID heap
	ut32 blob; ///< size of an index of the \#Blob heap
} MetadataSizes;

static void _free_stream(RZ_NULLABLE Pe_image_metadata_stream *stream) {
	if (!stream) {
		return;
	}
	free(stream->Name);
	free(stream);
}

/**
 * \brief Returns the size of an index of a table: 2 bytes, or 4 when it has more than 0xffff rows
 */
static ut32 table_index_size(RZ_NONNULL const MetadataSizes *sizes, ut32 table) {
	return sizes->rows[table] > 0xFFFF ? 4 : 2;
}

/**
 * \brief Returns the size of a coded index (II.24.2.6): 2 bytes, or 4 when a table has too many rows
 * \param sizes The sizes of the tables
 * \param tag_bits The bits of the tag that tells the table of the index
 * \param tables The tables the index can point to
 * \param count The number of tables
 */
static ut32 coded_index_size(RZ_NONNULL const MetadataSizes *sizes, ut32 tag_bits, RZ_NONNULL const ut32 *tables, size_t count) {
	ut32 max_rows = 0;
	for (size_t i = 0; i < count; i++) {
		max_rows = RZ_MAX(max_rows, sizes->rows[tables[i]]);
	}
	return max_rows > (0xFFFF >> tag_bits) ? 4 : 2;
}

#define CODED_INDEX_SIZE(tag_bits, ...) \
	coded_index_size(sizes, tag_bits, (const ut32[]){ __VA_ARGS__ }, sizeof((const ut32[]){ __VA_ARGS__ }) / sizeof(ut32))

// coded indexes of II.24.2.6
#define TYPE_DEF_OR_REF       CODED_INDEX_SIZE(2, BIT_TYPEDEF, BIT_TYPEREF, BIT_TYPESPEC)
#define HAS_CONSTANT          CODED_INDEX_SIZE(2, BIT_FIELD, BIT_PARAM, BIT_PROPERTY)
#define HAS_FIELD_MARSHAL     CODED_INDEX_SIZE(1, BIT_FIELD, BIT_PARAM)
#define HAS_DECL_SECURITY     CODED_INDEX_SIZE(2, BIT_TYPEDEF, BIT_METHODDEF, BIT_ASSEMBLY)
#define MEMBER_REF_PARENT     CODED_INDEX_SIZE(3, BIT_TYPEDEF, BIT_TYPEREF, BIT_MODULEREF, BIT_METHODDEF, BIT_TYPESPEC)
#define HAS_SEMANTICS         CODED_INDEX_SIZE(1, BIT_EVENT, BIT_PROPERTY)
#define METHOD_DEF_OR_REF     CODED_INDEX_SIZE(1, BIT_METHODDEF, BIT_MEMBERREF)
#define MEMBER_FORWARDED      CODED_INDEX_SIZE(1, BIT_FIELD, BIT_METHODDEF)
#define IMPLEMENTATION        CODED_INDEX_SIZE(2, BIT_FILE, BIT_ASSEMBLYREF, BIT_EXPORTEDTYPE)
#define CUSTOM_ATTRIBUTE_TYPE CODED_INDEX_SIZE(3, BIT_METHODDEF, BIT_MEMBERREF)
#define RESOLUTION_SCOPE      CODED_INDEX_SIZE(2, BIT_MODULE, BIT_MODULEREF, BIT_ASSEMBLYREF, BIT_TYPEREF)
#define TYPE_OR_METHOD_DEF    CODED_INDEX_SIZE(1, BIT_TYPEDEF, BIT_METHODDEF)
#define HAS_CUSTOM_ATTRIBUTE  CODED_INDEX_SIZE(5, BIT_METHODDEF, BIT_FIELD, BIT_TYPEREF, BIT_TYPEDEF, BIT_PARAM, \
	BIT_INTERFACEIMPL, BIT_MEMBERREF, BIT_MODULE, BIT_DECLSECURITY, BIT_PROPERTY, BIT_EVENT, BIT_STANDALONESIG, \
	BIT_MODULEREF, BIT_TYPESPEC, BIT_ASSEMBLY, BIT_ASSEMBLYREF, BIT_FILE, BIT_EXPORTEDTYPE, BIT_MANIFESTRESOURCE, \
	BIT_GENERICPARAM, BIT_GENERICPARAMCONSTRAINT, BIT_METHODSPEC)
#define INDEX(table) table_index_size(sizes, table)

/**
 * \brief Returns the size of a row of a metadata table (II.22)
 * \param sizes The sizes of the tables and of the heaps
 * \param table The table, as the bit of Valid
 * \param row_size The size of the row
 * \return false when the table is unknown
 *
 * The *Ptr tables are not in ECMA-335: they are an index into the table they point to.
 */
static bool table_row_size(RZ_NONNULL const MetadataSizes *sizes, ut32 table, RZ_NONNULL RZ_OUT ut32 *row_size) {
	const ut32 S = sizes->string;
	const ut32 G = sizes->guid;
	const ut32 B = sizes->blob;
	switch (table) {
	case BIT_MODULE: *row_size = 2 + S + G * 3; break;
	case BIT_TYPEREF: *row_size = RESOLUTION_SCOPE + S * 2; break;
	case BIT_TYPEDEF: *row_size = 4 + S * 2 + TYPE_DEF_OR_REF + INDEX(BIT_FIELD) + INDEX(BIT_METHODDEF); break;
	case BIT_FIELDPTR: *row_size = INDEX(BIT_FIELD); break;
	case BIT_FIELD: *row_size = 2 + S + B; break;
	case BIT_METHODDEFPTR: *row_size = INDEX(BIT_METHODDEF); break;
	case BIT_METHODDEF: *row_size = 4 + 2 + 2 + S + B + INDEX(BIT_PARAM); break;
	case BIT_PARAMPTR: *row_size = INDEX(BIT_PARAM); break;
	case BIT_PARAM: *row_size = 2 + 2 + S; break;
	case BIT_INTERFACEIMPL: *row_size = INDEX(BIT_TYPEDEF) + TYPE_DEF_OR_REF; break;
	case BIT_MEMBERREF: *row_size = MEMBER_REF_PARENT + S + B; break;
	case BIT_CONSTANT: *row_size = 1 + 1 + HAS_CONSTANT + B; break;
	case BIT_CUSTOMATTRIBUTE: *row_size = HAS_CUSTOM_ATTRIBUTE + CUSTOM_ATTRIBUTE_TYPE + B; break;
	case BIT_FIELDMARSHAL: *row_size = HAS_FIELD_MARSHAL + B; break;
	case BIT_DECLSECURITY: *row_size = 2 + HAS_DECL_SECURITY + B; break;
	case BIT_CLASSLAYOUT: *row_size = 2 + 4 + INDEX(BIT_TYPEDEF); break;
	case BIT_FIELDLAYOUT: *row_size = 4 + INDEX(BIT_FIELD); break;
	case BIT_STANDALONESIG: *row_size = B; break;
	case BIT_EVENTMAP: *row_size = INDEX(BIT_TYPEDEF) + INDEX(BIT_EVENT); break;
	case BIT_EVENTPTR: *row_size = INDEX(BIT_EVENT); break;
	case BIT_EVENT: *row_size = 2 + S + TYPE_DEF_OR_REF; break;
	case BIT_PROPERTYMAP: *row_size = INDEX(BIT_TYPEDEF) + INDEX(BIT_PROPERTY); break;
	case BIT_PROPERTYPTR: *row_size = INDEX(BIT_PROPERTY); break;
	case BIT_PROPERTY: *row_size = 2 + S + B; break;
	case BIT_METHODSEMANTICS: *row_size = 2 + INDEX(BIT_METHODDEF) + HAS_SEMANTICS; break;
	case BIT_METHODIMPL: *row_size = INDEX(BIT_TYPEDEF) + METHOD_DEF_OR_REF * 2; break;
	case BIT_MODULEREF: *row_size = S; break;
	case BIT_TYPESPEC: *row_size = B; break;
	case BIT_IMPLMAP: *row_size = 2 + MEMBER_FORWARDED + S + INDEX(BIT_MODULEREF); break;
	case BIT_FIELDRVA: *row_size = 4 + INDEX(BIT_FIELD); break;
	case BIT_ENCLOG: *row_size = 4 + 4; break;
	case BIT_ENCMAP: *row_size = 4; break;
	case BIT_ASSEMBLY: *row_size = 4 + 2 * 4 + 4 + B + S * 2; break;
	case BIT_ASSEMBLYPROCESSOR: *row_size = 4; break;
	case BIT_ASSEMBLYOS: *row_size = 4 + 4 + 4; break;
	case BIT_ASSEMBLYREF: *row_size = 2 * 4 + 4 + B + S * 2 + B; break;
	case BIT_ASSEMBLYREFPROCESSOR: *row_size = 4 + INDEX(BIT_ASSEMBLYREF); break;
	case BIT_ASSEMBLYREFOS: *row_size = 4 + 4 + 4 + INDEX(BIT_ASSEMBLYREF); break;
	case BIT_FILE: *row_size = 4 + S + B; break;
	case BIT_EXPORTEDTYPE: *row_size = 4 + 4 + S * 2 + IMPLEMENTATION; break;
	case BIT_MANIFESTRESOURCE: *row_size = 4 + 4 + S + IMPLEMENTATION; break;
	case BIT_NESTEDCLASS: *row_size = INDEX(BIT_TYPEDEF) * 2; break;
	case BIT_GENERICPARAM: *row_size = 2 + 2 + TYPE_OR_METHOD_DEF + S; break;
	case BIT_METHODSPEC: *row_size = METHOD_DEF_OR_REF + B; break;
	case BIT_GENERICPARAMCONSTRAINT: *row_size = INDEX(BIT_GENERICPARAM) + TYPE_DEF_OR_REF; break;
	default: return false;
	}
	return true;
}

/**
 * \brief Reads an index of 2 or 4 bytes
 * \param b The buffer
 * \param offset The offset of the index, moved past it
 * \param size The size of the index: 2 or 4
 * \param index The index
 * \return true on success, false when the buffer ends before the index
 */
static bool read_index(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, ut32 size, RZ_NONNULL RZ_OUT ut32 *index) {
	if (size == 4) {
		return rz_buf_read_le32_offset(b, offset, index);
	}
	ut16 index16 = 0;
	if (!rz_buf_read_le16_offset(b, offset, &index16)) {
		return false;
	}
	*index = index16;
	return true;
}

/**
 * \brief Reads the rows of the TypeDef table (II.22.37)
 */
static bool read_typedef_table(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const MetadataSizes *sizes, RZ_NONNULL Pe_image_clr *clr) {
	const ut32 extends_size = TYPE_DEF_OR_REF;
	for (ut32 i = 0; i < sizes->rows[BIT_TYPEDEF]; i++) {
		Pe_image_metadata_typedef *typedef_ = RZ_NEW0(Pe_image_metadata_typedef);
		if (!typedef_) {
			return false;
		}
		if (!rz_buf_read_le32_offset(b, offset, &typedef_->flags) ||
			!read_index(b, offset, sizes->string, &typedef_->name) ||
			!read_index(b, offset, sizes->string, &typedef_->namespace) ||
			!read_index(b, offset, extends_size, &typedef_->extends) ||
			!read_index(b, offset, INDEX(BIT_FIELD), &typedef_->fieldlist) ||
			!read_index(b, offset, INDEX(BIT_METHODDEF), &typedef_->methodlist) ||
			!rz_list_append(clr->typedefs, typedef_)) {
			free(typedef_);
			return false;
		}
	}
	return true;
}

static void methoddef_free(RZ_NULLABLE RZ_OWN Pe_image_metadata_methoddef *methoddef) {
	if (!methoddef) {
		return;
	}
	free(methoddef->full_name);
	free(methoddef);
}

/**
 * \brief Reads the rows of the MethodDef table (II.22.26)
 */
static bool read_methoddef_table(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const MetadataSizes *sizes, RZ_NONNULL Pe_image_clr *clr) {
	for (ut32 i = 0; i < sizes->rows[BIT_METHODDEF]; i++) {
		Pe_image_metadata_methoddef *methoddef = RZ_NEW0(Pe_image_metadata_methoddef);
		if (!methoddef) {
			return false;
		}
		if (!rz_buf_read_le32_offset(b, offset, &methoddef->rva) ||
			!rz_buf_read_le16_offset(b, offset, &methoddef->implflags) ||
			!rz_buf_read_le16_offset(b, offset, &methoddef->flags) ||
			!read_index(b, offset, sizes->string, &methoddef->name) ||
			!read_index(b, offset, sizes->blob, &methoddef->signature) ||
			!read_index(b, offset, INDEX(BIT_PARAM), &methoddef->paramlist) ||
			!rz_pvector_push(clr->methoddefs, methoddef)) {
			free(methoddef);
			return false;
		}
	}
	return true;
}

/**
 * \brief Reads the rows of the ManifestResource table (II.22.24)
 */
static bool read_manifestresource_table(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const MetadataSizes *sizes, RZ_NONNULL Pe_image_clr *clr) {
	const ut32 implementation_size = IMPLEMENTATION;
	for (ut32 i = 0; i < sizes->rows[BIT_MANIFESTRESOURCE]; i++) {
		Pe_image_metadata_manifestresource *mr = RZ_NEW0(Pe_image_metadata_manifestresource);
		if (!mr) {
			return false;
		}
		if (!rz_buf_read_le32_offset(b, offset, &mr->offset) ||
			!rz_buf_read_le32_offset(b, offset, &mr->flags) ||
			!read_index(b, offset, sizes->string, &mr->name) ||
			!read_index(b, offset, implementation_size, &mr->implementation) ||
			!rz_pvector_push(clr->manifestresources, mr)) {
			free(mr);
			return false;
		}
	}
	return true;
}

/**
 * \brief Reads the \#~ stream (II.24.2.6): its header, the row counts and the metadata tables
 * \param b The buffer
 * \param addr The offset of the stream
 * \param clr The CLR information, filled with the TypeDef, MethodDef and ManifestResource tables
 * \return true on success, false when the stream is invalid
 */
static bool read_image_metadata_tilde_header(RZ_NONNULL RzBuffer *b, ut64 addr, RZ_NONNULL Pe_image_clr *clr) {
	Pe_image_metadata_tilde_header *tilde = clr->tilde;
	ut64 offset = addr;
	if (!rz_buf_read_le32_offset(b, &offset, &tilde->Reserved1) ||
		!rz_buf_read8_offset(b, &offset, &tilde->MajorVersion) ||
		!rz_buf_read8_offset(b, &offset, &tilde->MinorVersion) ||
		!rz_buf_read8_offset(b, &offset, &tilde->HeapSizes) ||
		!rz_buf_read8_offset(b, &offset, &tilde->Reserved2) ||
		!rz_buf_read_le64_offset(b, &offset, &tilde->Valid) ||
		!rz_buf_read_le64_offset(b, &offset, &tilde->Sorted)) {
		RZ_LOG_WARN("dotnet: cannot read the header of the #~ stream\n");
		return false;
	}

	MetadataSizes *sizes = RZ_NEW0(MetadataSizes);
	if (!sizes) {
		return false;
	}
	sizes->string = tilde->HeapSizes & HEAP_STRING_4 ? 4 : 2;
	sizes->guid = tilde->HeapSizes & HEAP_GUID_4 ? 4 : 2;
	sizes->blob = tilde->HeapSizes & HEAP_BLOB_4 ? 4 : 2;

	// a row count follows for each table that is present, in the order of the bits of Valid
	for (ut32 table = 0; table < METADATA_TABLES; table++) {
		if (((tilde->Valid >> table) & 1) && !rz_buf_read_le32_offset(b, &offset, &sizes->rows[table])) {
			RZ_LOG_WARN("dotnet: cannot read the number of rows of the table 0x%02" PFMT32x "\n", table);
			goto error;
		}
	}
	if (tilde->HeapSizes & HEAP_EXTRA) {
		offset += 4;
	}

	// the tables follow, in the same order
	for (ut32 table = 0; table < METADATA_TABLES; table++) {
		if (!((tilde->Valid >> table) & 1)) {
			continue;
		}
		bool ok = true;
		switch (table) {
		case BIT_TYPEDEF:
			ok = read_typedef_table(b, &offset, sizes, clr);
			break;
		case BIT_METHODDEF:
			ok = read_methoddef_table(b, &offset, sizes, clr);
			break;
		case BIT_MANIFESTRESOURCE:
			ok = read_manifestresource_table(b, &offset, sizes, clr);
			break;
		default: {
			ut32 row_size = 0;
			if (!table_row_size(sizes, table, &row_size)) {
				RZ_LOG_WARN("dotnet: unknown metadata table 0x%02" PFMT32x "\n", table);
				goto error;
			}
			ut64 table_size = (ut64)row_size * sizes->rows[table];
			if (UT64_ADD_OVFCHK(offset, table_size)) {
				goto error;
			}
			offset += table_size;
			break;
		}
		}
		if (!ok) {
			RZ_LOG_WARN("dotnet: cannot read the metadata table 0x%02" PFMT32x "\n", table);
			goto error;
		}
	}
	free(sizes);
	return true;

error:
	free(sizes);
	return false;
}

/**
 * \brief Reads the CLR header (II.25.3.3)
 * \param b The buffer
 * \param offset The offset of the header, moved past it
 * \param header The header to fill
 * \return true on success, false when the buffer ends before the header
 */
static bool read_image_clr_header(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT Pe_image_clr_header *header) {
	return rz_buf_read_le32_offset(b, offset, &header->HeaderSize) &&
		rz_buf_read_le16_offset(b, offset, &header->MajorRuntimeVersion) &&
		rz_buf_read_le16_offset(b, offset, &header->MinorRuntimeVersion) &&
		rz_buf_read_le32_offset(b, offset, &header->MetaDataDirectoryAddress) &&
		rz_buf_read_le32_offset(b, offset, &header->MetaDataDirectorySize) &&
		rz_buf_read_le32_offset(b, offset, &header->Flags) &&
		rz_buf_read_le32_offset(b, offset, &header->EntryPointToken) &&
		rz_buf_read_le32_offset(b, offset, &header->ResourcesDirectoryAddress) &&
		rz_buf_read_le32_offset(b, offset, &header->ResourcesDirectorySize) &&
		rz_buf_read_le32_offset(b, offset, &header->StrongNameSignatureAddress) &&
		rz_buf_read_le32_offset(b, offset, &header->StrongNameSignatureSize) &&
		rz_buf_read_le32_offset(b, offset, &header->CodeManagerTableAddress) &&
		rz_buf_read_le32_offset(b, offset, &header->CodeManagerTableSize) &&
		rz_buf_read_le32_offset(b, offset, &header->VTableFixupsAddress) &&
		rz_buf_read_le32_offset(b, offset, &header->VTableFixupsSize) &&
		rz_buf_read_le32_offset(b, offset, &header->ExportAddressTableJumpsAddress) &&
		rz_buf_read_le32_offset(b, offset, &header->ExportAddressTableJumpsSize) &&
		rz_buf_read_le32_offset(b, offset, &header->ManagedNativeHeaderAddress) &&
		rz_buf_read_le32_offset(b, offset, &header->ManagedNativeHeaderSize);
}

/**
 * \brief Moves a method symbol past the header of its body (II.25.4) and sets its size
 * \param clr The CLR information
 * \param b The buffer
 * \param sym The symbol of the method, at the start of the header
 * \return true on success, false when the header cannot be read
 *
 * A header with an invalid format leaves the symbol as it is.
 */
RZ_IPI bool bin_pe_dotnet_read_method_header(RZ_NONNULL Pe_image_clr *clr, RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT RzBinSymbol *sym) {
	rz_return_val_if_fail(clr && b && sym, false);
	ut64 offset = sym->paddr;
	ut8 first = 0;
	if (!rz_buf_read8_offset(b, &offset, &first)) {
		return false;
	}
	switch (first & METHOD_HEADER_FORMAT_MASK) {
	case METHOD_HEADER_TINY:
		// the size of the code is in the 6 high bits
		sym->paddr += 1;
		sym->vaddr += 1;
		sym->size = first >> 2;
		return true;
	case METHOD_HEADER_FAT: {
		Pe_image_clr_methodheader header;
		offset = sym->paddr;
		if (!rz_buf_read_le16_offset(b, &offset, &header.flags) ||
			!rz_buf_read_le16_offset(b, &offset, &header.maxstack) ||
			!rz_buf_read_le32_offset(b, &offset, &header.size) ||
			!rz_buf_read_le32_offset(b, &offset, &header.tok)) {
			return false;
		}
		// the 4 high bits of the flags are the size of the header in 4-byte words
		ut32 header_size = (header.flags >> 12) * 4;
		if (header_size < 12) {
			RZ_LOG_INFO("dotnet: invalid method header at 0x%" PFMT64x "\n", sym->paddr);
			return true;
		}
		sym->paddr += header_size;
		sym->vaddr += header_size;
		sym->size = header.size;
		// TODO: exception sections
		return true;
	}
	default:
		RZ_LOG_INFO("dotnet: invalid method header at 0x%" PFMT64x "\n", sym->paddr);
		return true;
	}
}

/**
 * \brief Reads the header of a metadata stream (II.24.2.2): its offset, size and name
 * \param b The buffer
 * \param offset The offset of the header, moved past it and the padding of the name
 * \return The stream, or NULL when the header is invalid
 */
static RZ_OWN Pe_image_metadata_stream *read_metadata_stream(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset) {
	Pe_image_metadata_stream *stream = RZ_NEW0(Pe_image_metadata_stream);
	if (!stream) {
		return NULL;
	}
	if (!rz_buf_read_le32_offset(b, offset, &stream->Offset) ||
		!rz_buf_read_le32_offset(b, offset, &stream->Size)) {
		goto error;
	}
	// the name ends with a null byte and is padded to 4 bytes
	stream->Name = rz_buf_get_nstring(b, *offset, METADATA_STREAM_NAME_LENGTH, true);
	if (!stream->Name) {
		goto error;
	}
	size_t length = rz_str_nlen(stream->Name, METADATA_STREAM_NAME_LENGTH);
	if (length >= METADATA_STREAM_NAME_LENGTH) {
		goto error;
	}
	*offset += RZ_ROUND(length + 1, 4);
	return stream;

error:
	_free_stream(stream);
	return NULL;
}

/**
 * \brief Returns whether a stream has the given name
 */
static bool stream_is(RZ_NONNULL const Pe_image_metadata_stream *stream, RZ_NONNULL const char *name) {
	return !strncmp(stream->Name, name, METADATA_STREAM_NAME_LENGTH);
}

/**
 * \brief Reads the metadata root (II.24.2.1), its streams and the metadata tables
 * \param clr The CLR information to fill
 * \param b The buffer
 * \param metadata_directory The offset of the metadata root
 * \return true on success, false when the metadata is invalid
 */
RZ_IPI bool bin_pe_dotnet_init_metadata(RZ_NONNULL Pe_image_clr *clr, RZ_NONNULL RzBuffer *b, ut64 metadata_directory) {
	rz_return_val_if_fail(clr && b, false);
	if (!metadata_directory) {
		return false;
	}
	Pe_image_metadata_header *metadata = RZ_NEW0(Pe_image_metadata_header);
	if (!metadata) {
		return false;
	}
	ut64 offset = metadata_directory;
	if (!rz_buf_read_le32_offset(b, &offset, &metadata->Signature) ||
		!rz_buf_read_le16_offset(b, &offset, &metadata->MajorVersion) ||
		!rz_buf_read_le16_offset(b, &offset, &metadata->MinorVersion) ||
		!rz_buf_read_le32_offset(b, &offset, &metadata->Reserved) ||
		!rz_buf_read_le32_offset(b, &offset, &metadata->VersionStringLength)) {
		goto fail;
	}
	if (metadata->Signature != METADATA_SIGNATURE) {
		RZ_LOG_WARN("dotnet: invalid signature of the metadata\n");
		goto fail;
	}
	// the version string is padded to 4 bytes, and its length counts the padding
	if (metadata->VersionStringLength > rz_buf_size(b) - RZ_MIN(offset, rz_buf_size(b))) {
		RZ_LOG_WARN("dotnet: invalid length of the version string\n");
		goto fail;
	}
	if (metadata->VersionStringLength) {
		metadata->VersionString = rz_buf_get_nstring(b, offset, metadata->VersionStringLength, false);
		if (!metadata->VersionString) {
			goto fail;
		}
		offset += metadata->VersionStringLength;
	}
	if (!rz_buf_read_le16_offset(b, &offset, &metadata->Flags) ||
		!rz_buf_read_le16_offset(b, &offset, &metadata->NumberOfStreams)) {
		goto fail;
	}
	clr->metadata_header = metadata;

	RzList *streams = rz_list_newf((RzListFree)_free_stream);
	if (!streams) {
		goto fail;
	}
	clr->streams = streams;
	for (ut16 i = 0; i < metadata->NumberOfStreams; i++) {
		Pe_image_metadata_stream *stream = read_metadata_stream(b, &offset);
		if (!stream) {
			RZ_LOG_WARN("dotnet: cannot read the header of the metadata stream %" PFMT32u "\n", (ut32)i);
			goto fail;
		}
		if (!rz_list_append(streams, stream)) {
			_free_stream(stream);
			goto fail;
		}
		// the first stream with a name is the one the runtime uses
		if (stream_is(stream, "#Strings") && !clr->strings_stream) {
			clr->strings_stream = stream;
		} else if (stream_is(stream, "#~") && !clr->tilde_stream) {
			clr->tilde_stream = stream;
		} else if (stream_is(stream, "#Blob") && !clr->blob_stream) {
			clr->blob_stream = stream;
		} else if (stream_is(stream, "#US") && !clr->us_stream) {
			clr->us_stream = stream;
		}
	}

	clr->metadata_offset = metadata_directory;
	if (!clr->tilde_stream || !clr->blob_stream || !clr->strings_stream) {
		return true;
	}

	clr->methoddefs = rz_pvector_new((RzPVectorFree)methoddef_free);
	clr->typedefs = rz_list_newf(free);
	clr->manifestresources = rz_pvector_new(free);
	clr->tilde = RZ_NEW0(Pe_image_metadata_tilde_header);
	if (!clr->methoddefs || !clr->typedefs || !clr->manifestresources || !clr->tilde) {
		return false;
	}
	if (!read_image_metadata_tilde_header(b, metadata_directory + clr->tilde_stream->Offset, clr)) {
		RZ_LOG_WARN("dotnet: cannot read the metadata tables\n");
		return false;
	}
	return true;

fail:
	RZ_LOG_WARN("dotnet: cannot read the metadata header\n");
	free(metadata->VersionString);
	free(metadata);
	clr->metadata_header = NULL;
	return false;
}

/**
 * \brief Reads the CLR header
 * \param clr The CLR information to fill
 * \param b The buffer
 * \param image_clr_hdr_paddr The offset of the CLR header
 * \return true on success, false when the file has no valid CLR header, in which case clr
 *         is freed
 */
RZ_IPI bool bin_pe_dotnet_init_clr(RZ_NONNULL RZ_OWN Pe_image_clr *clr, RZ_NONNULL RzBuffer *b, ut64 image_clr_hdr_paddr) {
	rz_return_val_if_fail(clr && b, false);
	Pe_image_clr_header *header = RZ_NEW0(Pe_image_clr_header);
	if (!header) {
		free(clr);
		return false;
	}
	ut64 offset = image_clr_hdr_paddr;
	if (!read_image_clr_header(b, &offset, header) || header->HeaderSize != CLR_HEADER_SIZE) {
		// probably not a .NET binary
		free(header);
		free(clr);
		return false;
	}
	clr->header = header;
	return true;
}

static void free_metadata_header(RZ_NULLABLE Pe_image_metadata_header *metadata) {
	if (!metadata) {
		return;
	}
	free(metadata->VersionString);
	free(metadata);
}

/**
 * \brief Frees the CLR information
 */
RZ_IPI void bin_pe_dotnet_destroy_clr(RZ_NULLABLE Pe_image_clr *clr) {
	if (!clr) {
		return;
	}
	free(clr->header);
	free(clr->tilde);
	free_metadata_header(clr->metadata_header);
	rz_list_free(clr->streams);
	rz_pvector_free(clr->methoddefs);
	rz_list_free(clr->typedefs);
	rz_pvector_free(clr->manifestresources);
	free(clr);
}
