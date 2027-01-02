// SPDX-FileCopyrightText: 2022 deroad <wargio@libero.it>
// SPDX-FileCopyrightText: 2008-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2008-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008-2019 inisider <inisider@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include "pe.h"

#define SGUID_SIZE                (16)
#define SCV_NB10_HEADER_MIN_SIZE  (16) // does not include the size of file_name because is dynamic
#define SCV_RSDS_HEADER_MIN_SIZE  (8 + SGUID_SIZE) // does not include the size of file_name because is dynamic
#define PE_DEBUG_INFO_NAME_LEN(x) RZ_MIN(DBG_FILE_NAME_LEN - 1, x)

typedef struct sguid_t {
	ut32 data1;
	ut16 data2;
	ut16 data3;
	ut8 data4[8];
} SGUID;

typedef struct scv_nb10_header_t {
	ut8 signature[4];
	ut32 offset;
	ut32 timestamp;
	ut32 age;
	char file_name[DBG_FILE_NAME_LEN];
} ScvNb10Header;

typedef struct scv_rsds_header_t {
	ut8 signature[4];
	SGUID guid;
	ut32 age;
	char file_name[DBG_FILE_NAME_LEN];
} ScvRsdsHeader;

/**
 * \brief Reads the file name at the end of a CodeView entry
 * \param buf The buffer
 * \param offset The offset of the name, moved past it
 * \param end The end of the entry
 * \param file_name The name to fill, DBG_FILE_NAME_LEN bytes
 * \return true on success, false when the buffer ends before the entry
 */
static bool scv_read_file_name(RZ_NONNULL RzBuffer *buf, RZ_NONNULL RZ_INOUT ut64 *offset, ut64 end, RZ_NONNULL RZ_OUT char *file_name) {
	size_t size = PE_DEBUG_INFO_NAME_LEN(end > *offset ? end - *offset : 0);
	return rz_buf_read_offset(buf, offset, (ut8 *)file_name, size);
}

/**
 * \brief Reads a CodeView RSDS entry
 * \param buf The buffer
 * \param base_offset The offset of the entry
 * \param size The size of the entry
 * \param res The entry to fill
 * \return true on success, false when the entry is truncated
 */
static bool scv_rsds_header_init(RZ_NONNULL RzBuffer *buf, ut64 base_offset, size_t size, RZ_NONNULL RZ_OUT ScvRsdsHeader *res) {
	if (size < SCV_RSDS_HEADER_MIN_SIZE) {
		return false;
	}
	ut64 offset = base_offset;
	return rz_buf_read_offset(buf, &offset, res->signature, sizeof(res->signature)) &&
		rz_buf_read_le32_offset(buf, &offset, &res->guid.data1) &&
		rz_buf_read_le16_offset(buf, &offset, &res->guid.data2) &&
		rz_buf_read_le16_offset(buf, &offset, &res->guid.data3) &&
		rz_buf_read_offset(buf, &offset, res->guid.data4, sizeof(res->guid.data4)) &&
		rz_buf_read_le32_offset(buf, &offset, &res->age) &&
		scv_read_file_name(buf, &offset, base_offset + size, res->file_name);
}

/**
 * \brief Reads a CodeView NB10 entry
 * \param buf The buffer
 * \param base_offset The offset of the entry
 * \param size The size of the entry
 * \param res The entry to fill
 * \return true on success, false when the entry is truncated
 */
static bool scv_nb10_header_init(RZ_NONNULL RzBuffer *buf, ut64 base_offset, size_t size, RZ_NONNULL RZ_OUT ScvNb10Header *res) {
	if (size < SCV_NB10_HEADER_MIN_SIZE) {
		return false;
	}
	ut64 offset = base_offset;
	return rz_buf_read_offset(buf, &offset, res->signature, sizeof(res->signature)) &&
		rz_buf_read_le32_offset(buf, &offset, &res->offset) &&
		rz_buf_read_le32_offset(buf, &offset, &res->timestamp) &&
		rz_buf_read_le32_offset(buf, &offset, &res->age) &&
		scv_read_file_name(buf, &offset, base_offset + size, res->file_name);
}

static bool read_pe_debug_info(RZ_NONNULL const PE_(image_debug_directory_entry) * entry, RZ_BORROW RZ_NONNULL RzBuffer *buffer, ut64 offset, size_t size, RZ_NONNULL RZ_OUT SDebugInfo *res) {
	char magic[4] = { 0 };
	ut64 magic_offset = offset;
	if (!buffer || !rz_buf_read_offset(buffer, &magic_offset, (ut8 *)magic, sizeof(magic))) {
		return false;
	}

	if (entry->Type != IMAGE_DEBUG_TYPE_CODEVIEW) {
		// RZ_LOG_INFO("read_pe_debug_info: not supported type\n");
		return false;
	}

	if (!strncmp(magic, "RSDS", 4)) {
		ScvRsdsHeader rsds_hdr = { 0 };
		if (!scv_rsds_header_init(buffer, offset, size, &rsds_hdr)) {
			RZ_LOG_INFO("bin: pe: Cannot read PE debug info\n");
			return false;
		}
		rz_strf(res->guidstr,
			"%08X%04X%04X%02X%02X%02X%02X%02X%02X%02X%02X%X",
			rsds_hdr.guid.data1,
			rsds_hdr.guid.data2,
			rsds_hdr.guid.data3,
			rsds_hdr.guid.data4[0],
			rsds_hdr.guid.data4[1],
			rsds_hdr.guid.data4[2],
			rsds_hdr.guid.data4[3],
			rsds_hdr.guid.data4[4],
			rsds_hdr.guid.data4[5],
			rsds_hdr.guid.data4[6],
			rsds_hdr.guid.data4[7],
			rsds_hdr.age);
		rz_strf(res->file_name, "%s", rsds_hdr.file_name);
		return true;
	} else if (!strncmp(magic, "NB10", 4)) {
		if (size < 20) {
			RZ_LOG_ERROR("bin: pe: Truncated NB10 entry, not enough data to parse\n");
			return false;
		}
		ScvNb10Header nb10_hdr = { 0 };
		if (!scv_nb10_header_init(buffer, offset, size, &nb10_hdr)) {
			RZ_LOG_INFO("bin: pe: Cannot read PE NB10 entry\n");
			return false;
		}
		rz_strf(res->guidstr, "%X%X", nb10_hdr.timestamp, nb10_hdr.age);
		rz_strf(res->file_name, "%s", nb10_hdr.file_name);
		return true;
	}

	RZ_LOG_INFO("bin: pe: CodeView section not NB10 or RSDS\n");
	return false;
}

/**
 * \brief Reads an entry of the debug directory
 * \param b The buffer
 * \param offset The offset of the entry, moved past it
 * \param entry The entry to fill
 * \return true on success, false when the buffer ends before the entry
 */
static bool read_image_debug_directory_entry(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT PE_(image_debug_directory_entry) * entry) {
	return rz_buf_read_le32_offset(b, offset, &entry->Characteristics) &&
		rz_buf_read_le32_offset(b, offset, &entry->TimeDateStamp) &&
		rz_buf_read_le16_offset(b, offset, &entry->MajorVersion) &&
		rz_buf_read_le16_offset(b, offset, &entry->MinorVersion) &&
		rz_buf_read_le32_offset(b, offset, &entry->Type) &&
		rz_buf_read_le32_offset(b, offset, &entry->SizeOfData) &&
		rz_buf_read_le32_offset(b, offset, &entry->AddressOfRawData) &&
		rz_buf_read_le32_offset(b, offset, &entry->PointerToRawData);
}

/**
 * \brief Reads the CodeView information of the first entry of the debug directory
 * \param buf The buffer
 * \param bin The PE object
 * \param res The information to fill: the GUID and the name of the PDB file
 * \return true on success, false when the file has no CodeView information
 */
static bool read_debug_data(RZ_BORROW RZ_NONNULL RzBuffer *buf, RZ_NONNULL const PeObj *bin, RZ_NONNULL RZ_OUT SDebugInfo *res) {
	const PE_(image_data_directory) *dbg_dir = &bin->nt_headers->optional_header.DataDirectory[PE_IMAGE_DIRECTORY_ENTRY_DEBUG];
	ut64 offset = PE_(bin_pe_rva_to_paddr)(bin, dbg_dir->VirtualAddress);
	if (offset >= bin->size) {
		return false;
	}
	PE_(image_debug_directory_entry)
	entry = { 0 };
	if (!read_image_debug_directory_entry(buf, &offset, &entry)) {
		return false;
	}
	ut64 buf_size = rz_buf_size(buf);
	ut64 raw_or_rva = bin->is_memdump && entry.AddressOfRawData ? entry.AddressOfRawData : entry.PointerToRawData;
	ut64 data_offset = RZ_MIN(raw_or_rva, buf_size);
	ut64 data_size = RZ_MIN(entry.SizeOfData, buf_size - data_offset);
	if (!data_size) {
		return false;
	}
	return read_pe_debug_info(&entry, buf, data_offset, data_size, res);
}

/**
 * \brief Reads the CodeView information of the file, if any, into the object
 * \param bin The PE object
 * \param buf The buffer
 */
RZ_IPI void PE_(bin_pe_init_debug_data)(RZ_NONNULL PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf) {
	rz_return_if_fail(bin && buf);
	SDebugInfo *info = RZ_NEW0(SDebugInfo);
	if (!info) {
		return;
	}
	if (!read_debug_data(buf, bin, info)) {
		free(info);
		return;
	}
	bin->debug_info = info;
}

/**
 * \brief Returns the CodeView information of the file: the GUID and the name of the PDB file
 * \param bin The PE object
 * \return The information, or NULL when the file has none
 */
RZ_BORROW const SDebugInfo *PE_(bin_pe_get_debug_data)(RZ_NONNULL const PeObj *bin) {
	rz_return_val_if_fail(bin, NULL);
	return bin->debug_info;
}
