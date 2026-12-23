// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file p9_structs.c
 * Writers of the Plan 9 a.out structures (a.out(6)), with the RzBuffer offset API:
 * each writer writes the fields at the offset and moves past them.
 */

#include "p9_structs.h"

/**
 * \brief Writes P9Header: header of Plan 9 executables, always big endian
 * \param b The buffer to write to
 * \param offset The offset where the structure is written, moved past it
 * \param s The structure to write; entry64 is written only when the magic has HDR_MAGIC
 * \return true on success, false when a write fails
 */
RZ_IPI bool p9_write_header(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const P9Header *s) {
	rz_return_val_if_fail(b && offset && s, false);
	return rz_buf_write_be32_offset(b, offset, s->magic) &&
		rz_buf_write_be32_offset(b, offset, s->text) &&
		rz_buf_write_be32_offset(b, offset, s->data) &&
		rz_buf_write_be32_offset(b, offset, s->bss) &&
		rz_buf_write_be32_offset(b, offset, s->syms) &&
		rz_buf_write_be32_offset(b, offset, s->entry) &&
		rz_buf_write_be32_offset(b, offset, s->spsz) &&
		rz_buf_write_be32_offset(b, offset, s->pcsz) &&
		(!(s->magic & HDR_MAGIC) || rz_buf_write_be64_offset(b, offset, s->entry64));
}
