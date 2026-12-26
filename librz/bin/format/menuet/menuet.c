// SPDX-FileCopyrightText: 2016-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include "menuet.h"

/**
 * \brief Reads the id and returns its version digit
 * \param b The buffer
 * \param offset The offset of the id, moved past it
 * \param magic The id to fill
 * \return The version, 0 to 2, or -1 when the file is not a Menuet executable
 */
static st32 menuet_read_magic(RZ_NONNULL RZ_BORROW RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT ut8 *magic) {
	if (!rz_buf_read_offset(b, offset, magic, MENUET_MAGIC_SIZE) ||
		memcmp(magic, MENUET_MAGIC, sizeof(MENUET_MAGIC) - 1)) {
		return -1;
	}
	ut8 digit = magic[MENUET_MAGIC_SIZE - 1];
	if (digit < '0' || digit > '2') {
		RZ_LOG_ERROR("menuet: unsupported header version '%c'\n", digit);
		return -1;
	}
	return digit - '0';
}

/**
 * \brief Reads the header of the version
 * \param b The buffer
 * \param offset The offset after the id, moved past the header
 * \param version The version digit of the id
 * \param header The header to fill, with the id already read
 * \param truncated Set to true when a MENUET02 file ends before the MENUET02 fields
 * \return true on success, false when the file is too small for the header
 */
static bool menuet_read_header(RZ_NONNULL RZ_BORROW RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, ut8 version,
	RZ_NONNULL RZ_INOUT MenuetHeader *header, RZ_NONNULL RZ_OUT bool *truncated) {
	*truncated = false;
	if (!rz_buf_read_le32_offset(b, offset, &header->header_version) ||
		!rz_buf_read_le32_offset(b, offset, &header->program_start) ||
		!rz_buf_read_le32_offset(b, offset, &header->image_end) ||
		!rz_buf_read_le32_offset(b, offset, &header->memory_size) ||
		!rz_buf_read_le32_offset(b, offset, &header->stack_pointer)) {
		return false;
	}
	if (version == 0) {
		return true;
	}
	if (!rz_buf_read_le32_offset(b, offset, &header->cmdline) ||
		!rz_buf_read_le32_offset(b, offset, &header->path)) {
		return false;
	}
	if (version == 1) {
		return true;
	}
	ut64 fields = *offset;
	if (!rz_buf_read_le32_offset(b, offset, &header->tls_map) ||
		!rz_buf_read_le32_offset(b, offset, &header->import_start) ||
		!rz_buf_read_le32_offset(b, offset, &header->import_end) ||
		!rz_buf_read_le32_offset(b, offset, &header->entry_point)) {
		// old MENUET02 files may end before these fields
		header->tls_map = header->import_start = header->import_end = header->entry_point = 0;
		*offset = fields;
		*truncated = true;
	}
	return true;
}

/**
 * \brief Checks whether the buffer starts with a supported Menuet header
 * \param b The buffer
 * \return true when the file starts with a MENUET00, MENUET01 or MENUET02 header
 */
RZ_IPI bool menuet_check_buffer(RZ_NONNULL RZ_BORROW RzBuffer *b) {
	rz_return_val_if_fail(b, false);
	ut8 magic[MENUET_MAGIC_SIZE];
	ut64 offset = 0;
	st32 version = menuet_read_magic(b, &offset, magic);
	if (version < 0) {
		return false;
	}
	ut64 size = version == 0 ? MENUET_HEADER_SIZE_V0 : MENUET_HEADER_SIZE_V1;
	return rz_buf_size(b) >= size;
}

/**
 * \brief Decodes a Menuet executable
 * \param b The buffer of the file, only read during the call
 * \return The decoded executable, or NULL when the file is not a valid one
 */
RZ_IPI RZ_OWN MenuetObj *menuet_new_buf(RZ_NONNULL RZ_BORROW RzBuffer *b) {
	rz_return_val_if_fail(b, NULL);
	MenuetObj *obj = RZ_NEW0(MenuetObj);
	if (!obj) {
		return NULL;
	}
	ut64 offset = 0;
	st32 version = menuet_read_magic(b, &offset, obj->header.magic);
	if (version < 0) {
		menuet_free(obj);
		return NULL;
	}
	obj->version = version;
	if (!menuet_read_header(b, &offset, obj->version, &obj->header, &obj->truncated)) {
		RZ_LOG_ERROR("menuet: cannot read the header\n");
		menuet_free(obj);
		return NULL;
	}
	obj->header_size = offset;
	obj->file_size = rz_buf_size(b);
	return obj;
}

/**
 * \brief Frees a decoded Menuet executable
 * \param obj The executable; can be NULL
 */
RZ_IPI void menuet_free(RZ_NULLABLE RZ_OWN MenuetObj *obj) {
	free(obj);
}
