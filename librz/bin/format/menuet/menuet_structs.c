// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file menuet_structs.c
 * Writers of the Menuet executable structures, with the RzBuffer offset API:
 * each writer writes the fields at the offset and moves past them.
 */

#include "menuet_structs.h"

/**
 * \brief Writes MenuetHeader: header of Menuet executables, always little endian
 * \param b The buffer to write to
 * \param offset The offset where the structure is written, moved past it
 * \param s The structure to write; the version digit of the id selects the fields:
 *          MENUET00 ends after the reserved field, MENUET01 after the path and
 *          MENUET02 after the main entry point
 * \return true on success, false when the id is not supported or a write fails
 */
RZ_IPI bool menuet_write_header(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const MenuetHeader *s) {
	rz_return_val_if_fail(b && offset && s, false);
	ut8 version = s->magic[MENUET_MAGIC_SIZE - 1];
	if (version < '0' || version > '2') {
		return false;
	}
	if (!rz_buf_write_offset(b, offset, (ut8 *)s->magic, MENUET_MAGIC_SIZE) ||
		!rz_buf_write_le32_offset(b, offset, s->header_version) ||
		!rz_buf_write_le32_offset(b, offset, s->program_start) ||
		!rz_buf_write_le32_offset(b, offset, s->image_end) ||
		!rz_buf_write_le32_offset(b, offset, s->memory_size) ||
		!rz_buf_write_le32_offset(b, offset, s->stack_pointer)) {
		return false;
	}
	if (version == '0') {
		return true;
	}
	if (!rz_buf_write_le32_offset(b, offset, s->cmdline) ||
		!rz_buf_write_le32_offset(b, offset, s->path)) {
		return false;
	}
	if (version == '1') {
		return true;
	}
	return rz_buf_write_le32_offset(b, offset, s->tls_map) &&
		rz_buf_write_le32_offset(b, offset, s->import_start) &&
		rz_buf_write_le32_offset(b, offset, s->import_end) &&
		rz_buf_write_le32_offset(b, offset, s->entry_point);
}
