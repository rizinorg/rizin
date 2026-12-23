// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file wasm_structs.c
 * Writers of the WebAssembly binary structures, with the RzBuffer offset API:
 * each writer writes the fields at the offset and moves past them.
 *
 * The integers of the format are LEB128 encoded, except the version of the header,
 * a little endian ut32. Value types are single bytes (0x7f is i32).
 */

#include "wasm_structs.h"

/**
 * \brief Computes the size of an unsigned LEB128 value
 * \param value The value
 * \return The number of bytes of its encoding
 */
RZ_IPI ut64 wasm_uleb128_size(ut64 value) {
	ut64 size = 1;
	while (value >= 0x80) {
		value >>= 7;
		size++;
	}
	return size;
}

/**
 * \brief Writes an unsigned LEB128 value
 * \param b The buffer to write to
 * \param offset The offset where the value is written, moved past it
 * \param value The value
 * \return true on success, false when a write fails
 */
RZ_IPI bool wasm_write_uleb128(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, ut64 value) {
	rz_return_val_if_fail(b && offset, false);
	do {
		ut8 byte = value & 0x7f;
		value >>= 7;
		if (value) {
			byte |= 0x80;
		}
		if (!rz_buf_write8_offset(b, offset, byte)) {
			return false;
		}
	} while (value);
	return true;
}

/**
 * \brief Writes the module header: the "\0asm" magic and the version
 * \param b The buffer to write to
 * \param offset The offset where the header is written, moved past it
 * \param version The version of the binary format, 1
 * \return true on success, false when a write fails
 */
RZ_IPI bool wasm_write_header(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, ut32 version) {
	rz_return_val_if_fail(b && offset, false);
	return rz_buf_write_offset(b, offset, (ut8 *)RZ_BIN_WASM_MAGIC_BYTES, 4) &&
		rz_buf_write_le32_offset(b, offset, version);
}

/**
 * \brief Writes the head of a section: its id, its size and, except for the start and
 *        the custom sections, the number of entries that follow
 * \param b The buffer to write to
 * \param offset The offset where the head is written, moved past it
 * \param s The section; only id, size and count are used, size counting the entry
 *          count and the payload as the parser reads it
 * \return true on success, false when a write fails
 */
RZ_IPI bool wasm_write_section_header(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const RzBinWasmSection *s) {
	rz_return_val_if_fail(b && offset && s, false);
	if (!rz_buf_write8_offset(b, offset, s->id) ||
		!wasm_write_uleb128(b, offset, s->size)) {
		return false;
	}
	if (s->id == RZ_BIN_WASM_SECTION_START || s->id == RZ_BIN_WASM_SECTION_CUSTOM) {
		return true;
	}
	return wasm_write_uleb128(b, offset, s->count);
}

/**
 * \brief Writes RzBinWasmTypeEntry: a function signature of the type section
 * \param b The buffer to write to
 * \param offset The offset where the entry is written, moved past it
 * \param s The entry: form (0x60), param_count types of param_types and, when
 *          return_count is 1, return_type
 * \return true on success, false when a write fails
 */
RZ_IPI bool wasm_write_type_entry(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const RzBinWasmTypeEntry *s) {
	rz_return_val_if_fail(b && offset && s && (s->param_types || !s->param_count), false);
	if (!rz_buf_write8_offset(b, offset, s->form) ||
		!wasm_write_uleb128(b, offset, s->param_count)) {
		return false;
	}
	for (ut32 i = 0; i < s->param_count; i++) {
		if (!rz_buf_write8_offset(b, offset, s->param_types[i] & 0x7f)) {
			return false;
		}
	}
	if (!wasm_write_uleb128(b, offset, s->return_count)) {
		return false;
	}
	return !s->return_count || rz_buf_write8_offset(b, offset, s->return_type & 0x7f);
}

/**
 * \brief Writes RzBinWasmResizableLimits: limits of a memory or a table
 * \param b The buffer to write to
 * \param offset The offset where the limits are written, moved past them
 * \param s The limits; maximum is written only when flags is 1
 * \return true on success, false when a write fails
 */
RZ_IPI bool wasm_write_limits(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const RzBinWasmResizableLimits *s) {
	rz_return_val_if_fail(b && offset && s, false);
	return rz_buf_write8_offset(b, offset, s->flags) &&
		wasm_write_uleb128(b, offset, s->initial) &&
		(!s->flags || wasm_write_uleb128(b, offset, s->maximum));
}

/**
 * \brief Writes RzBinWasmCodeEntry: a function body of the code section
 * \param b The buffer to write to
 * \param offset The offset where the entry is written, moved past it
 * \param s The entry: body_size, local_count entries of locals, then len bytes of
 *          bytecode, the last of them being byte (the end opcode)
 * \param code The bytecode without the final end opcode, len - 1 bytes; can be NULL
 *             when len is 1
 * \return true on success, false when a write fails
 */
RZ_IPI bool wasm_write_code_entry(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const RzBinWasmCodeEntry *s, RZ_NULLABLE const ut8 *code) {
	rz_return_val_if_fail(b && offset && s && s->len && (code || s->len == 1) && (s->locals || !s->local_count), false);
	if (!wasm_write_uleb128(b, offset, s->body_size) ||
		!wasm_write_uleb128(b, offset, s->local_count)) {
		return false;
	}
	for (ut32 i = 0; i < s->local_count; i++) {
		if (!wasm_write_uleb128(b, offset, s->locals[i].count) ||
			!rz_buf_write8_offset(b, offset, s->locals[i].type & 0x7f)) {
			return false;
		}
	}
	return (s->len == 1 || rz_buf_write_offset(b, offset, (ut8 *)code, s->len - 1)) &&
		rz_buf_write8_offset(b, offset, s->byte);
}

/**
 * \brief Writes RzBinWasmDataEntry: a segment of the data section
 * \param b The buffer to write to
 * \param offset The offset where the entry is written, moved past it
 * \param s The entry: index of the memory, offset.len bytes of the offset expression
 *          and size bytes of data
 * \param init_expr The offset expression, ending with the end opcode
 * \param data The data; can be NULL when size is 0
 * \return true on success, false when a write fails
 */
RZ_IPI bool wasm_write_data_entry(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const RzBinWasmDataEntry *s, RZ_NONNULL const ut8 *init_expr, RZ_NULLABLE const ut8 *data) {
	rz_return_val_if_fail(b && offset && s && init_expr && s->offset.len && (data || !s->size), false);
	return wasm_write_uleb128(b, offset, s->index) &&
		rz_buf_write_offset(b, offset, (ut8 *)init_expr, s->offset.len) &&
		wasm_write_uleb128(b, offset, s->size) &&
		(!s->size || rz_buf_write_offset(b, offset, (ut8 *)data, s->size));
}
