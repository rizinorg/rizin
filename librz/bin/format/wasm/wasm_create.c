// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file wasm_create.c
 * Creation of minimal WebAssembly modules from code and data bytes (`rz-bin -C` and
 * `rz-gg -f wasm`).
 *
 * The module is built from the same structures the parser reads, filled with their
 * final values and written with the writers of wasm_structs.c, sections in the order
 * of their ids as the specification requires:
 *
 *     header     "\0asm", version 1
 *     type       one signature, [] -> []
 *     function   one function of that signature
 *     memory     one memory with enough 64 KiB pages for the data (only with data)
 *     start      the function, run when the module is instantiated: the entry point
 *     code       the body of the function: no locals, the code, the end opcode
 *     data       the data at address 0 of the memory (only with data)
 *
 * The code is the bytecode of the function body without its final end opcode, which
 * is always appended.
 */

#include "wasm.h"
#include "wasm_structs.h"

#define WASM_CREATE_FUNC_FORM   0x60 ///< form of a function signature
#define WASM_CREATE_PAGE_SIZE   0x10000 ///< size of a memory page
#define WASM_CREATE_OP_I32CONST 0x41 ///< i32.const opcode

/**
 * \brief Fills a section head and computes the size of the whole section
 * \param s The section to fill
 * \param id The id of the section
 * \param count The number of entries, unused for the start section
 * \param payload The size of the entries
 * \return The size of the section, head included
 */
static ut64 create_section(RZ_NONNULL RZ_OUT RzBinWasmSection *s, ut8 id, ut32 count, ut64 payload) {
	memset(s, 0, sizeof(*s));
	s->id = id;
	s->count = count;
	ut64 size = payload + (id == RZ_BIN_WASM_SECTION_START ? 0 : wasm_uleb128_size(count));
	s->size = (ut32)size;
	return 1 + wasm_uleb128_size(size) + size;
}

/**
 * \brief Creates a minimal WebAssembly module that runs the given code
 * \param bin The RzBin instance, unused
 * \param code The bytecode of the start function, without the final end opcode
 * \param codelen The size of the code
 * \param data The data, at address 0 of the memory; can be NULL
 * \param datalen The size of the data
 * \param opt The architecture and bits of the module: only wasm with 32 bits
 * \return The module, or NULL on failure
 *
 * See the head of this file for the layout of the module.
 */
RZ_IPI RZ_OWN RzBuffer *wasm_create(RZ_NULLABLE RzBin *bin, RZ_NULLABLE const ut8 *code, int codelen, RZ_NULLABLE const ut8 *data, int datalen, RZ_NONNULL RzBinArchOptions *opt) {
	rz_return_val_if_fail(opt && opt->arch && codelen >= 0 && datalen >= 0 && (code || !codelen), NULL);
	if (!data) {
		datalen = 0;
	}
	if (strcmp(opt->arch, "wasm") || opt->bits != 32) {
		RZ_LOG_ERROR("wasm: cannot create a binary for %s with %" PFMT32d " bits\n", opt->arch, opt->bits);
		return NULL;
	}

	static const ut8 data_offset_expr[] = { WASM_CREATE_OP_I32CONST, 0x00, RZ_BIN_WASM_END_OF_CODE };
	RzBinWasmTypeEntry type = {
		.form = WASM_CREATE_FUNC_FORM,
	};
	ut32 function_type_index = 0;
	RzBinWasmResizableLimits memory = {
		.initial = datalen ? ((ut32)datalen + WASM_CREATE_PAGE_SIZE - 1) / WASM_CREATE_PAGE_SIZE : 0,
	};
	RzBinWasmStartEntry start = { 0 };
	RzBinWasmCodeEntry body = {
		.len = (ut32)codelen + 1,
		.byte = RZ_BIN_WASM_END_OF_CODE,
	};
	body.body_size = wasm_uleb128_size(body.local_count) + body.len;
	RzBinWasmDataEntry segment = {
		.offset.len = sizeof(data_offset_expr),
		.size = (ut32)datalen,
	};

	RzBinWasmSection type_section, function_section, memory_section, start_section, code_section, data_section;
	ut64 size = 8;
	size += create_section(&type_section, RZ_BIN_WASM_SECTION_TYPE, 1, 3);
	size += create_section(&function_section, RZ_BIN_WASM_SECTION_FUNCTION, 1, wasm_uleb128_size(function_type_index));
	if (datalen) {
		size += create_section(&memory_section, RZ_BIN_WASM_SECTION_MEMORY, 1, 1 + wasm_uleb128_size(memory.initial));
	}
	size += create_section(&start_section, RZ_BIN_WASM_SECTION_START, 0, wasm_uleb128_size(start.index));
	size += create_section(&code_section, RZ_BIN_WASM_SECTION_CODE, 1, wasm_uleb128_size(body.body_size) + body.body_size);
	if (datalen) {
		size += create_section(&data_section, RZ_BIN_WASM_SECTION_DATA, 1,
			wasm_uleb128_size(segment.index) + segment.offset.len + wasm_uleb128_size(segment.size) + segment.size);
	}

	RzBuffer *b = rz_buf_new_empty(size);
	if (!b) {
		return NULL;
	}
	ut64 offset = 0;
	if (!wasm_write_header(b, &offset, RZ_BIN_WASM_VERSION) ||
		!wasm_write_section_header(b, &offset, &type_section) ||
		!wasm_write_type_entry(b, &offset, &type) ||
		!wasm_write_section_header(b, &offset, &function_section) ||
		!rz_buf_write_uleb128_offset(b, &offset, function_type_index) ||
		(datalen && (!wasm_write_section_header(b, &offset, &memory_section) || !wasm_write_limits(b, &offset, &memory))) ||
		!wasm_write_section_header(b, &offset, &start_section) ||
		!rz_buf_write_uleb128_offset(b, &offset, start.index) ||
		!wasm_write_section_header(b, &offset, &code_section) ||
		!wasm_write_code_entry(b, &offset, &body, code) ||
		(datalen && (!wasm_write_section_header(b, &offset, &data_section) || !wasm_write_data_entry(b, &offset, &segment, data_offset_expr, data))) ||
		offset != size) {
		RZ_LOG_ERROR("wasm: cannot write the binary\n");
		rz_buf_free(b);
		return NULL;
	}
	return b;
}
