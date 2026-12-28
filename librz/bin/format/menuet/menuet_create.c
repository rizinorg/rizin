// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file menuet_create.c
 * Creation of minimal Menuet executables from code and data bytes (`rz-bin -C` and
 * `rz-gg -f menuet`).
 *
 * The file is built from the same header the parser reads, filled with its final
 * values and written with the writer of menuet_structs.c:
 *
 *     MenuetHeader  MENUET01 header, entry point at the start of the code
 *     code          right after the header
 *     data          after the code, aligned to MENUET_CREATE_DATA_ALIGN (only with data)
 *
 * The program is linked at 0 and the whole file is the image (I_END is the file size).
 * The memory ends one page of stack after the image rounded up to a page, and the
 * initial stack pointer is the end of the memory. There is no command line and no
 * path buffer.
 */

#include "menuet.h"
#include "menuet_structs.h"

#define MENUET_CREATE_DATA_ALIGN 16 ///< alignment of the data after the code
#define MENUET_CREATE_PAGE_SIZE  0x1000 ///< page size of the memory
#define MENUET_CREATE_STACK_SIZE 0x1000 ///< size of the stack after the image

/**
 * \brief Rounds a value up to a power of two alignment
 * \param value The value
 * \param align The alignment, a power of two
 * \return The rounded value
 */
static ut64 create_align_up(ut64 value, ut64 align) {
	return (value + align - 1) & ~(align - 1);
}

/**
 * \brief Creates a minimal Menuet executable that runs the given code
 * \param bin The RzBin instance, unused
 * \param code The code, at the entry point right after the header
 * \param codelen The size of the code
 * \param data The data, after the code; can be NULL
 * \param datalen The size of the data
 * \param opt The architecture and bits of the executable: only x86 with 32 bits
 * \return The file, or NULL on failure
 *
 * See the head of this file for the layout of the executable.
 */
RZ_IPI RZ_OWN RzBuffer *menuet_create(RZ_NULLABLE RzBin *bin, RZ_NULLABLE const ut8 *code, int codelen, RZ_NULLABLE const ut8 *data, int datalen, RZ_NONNULL RzBinArchOptions *opt) {
	rz_return_val_if_fail(opt && opt->arch && codelen >= 0 && datalen >= 0 && (code || !codelen), NULL);
	if (!data) {
		datalen = 0;
	}
	if (strcmp(opt->arch, "x86") || opt->bits != 32) {
		RZ_LOG_ERROR("menuet: cannot create a binary for %s with %" PFMT32d " bits\n", opt->arch, opt->bits);
		return NULL;
	}

	ut64 code_offset = MENUET_HEADER_SIZE_V1;
	ut64 data_offset = create_align_up(code_offset + codelen, datalen ? MENUET_CREATE_DATA_ALIGN : 1);
	ut64 image_end = data_offset + datalen;
	ut64 memory_size = create_align_up(image_end, MENUET_CREATE_PAGE_SIZE) + MENUET_CREATE_STACK_SIZE;
	if (memory_size > UT32_MAX) {
		RZ_LOG_ERROR("menuet: the code and the data do not fit the address space\n");
		return NULL;
	}
	MenuetHeader header = {
		.header_version = 1,
		.program_start = (ut32)code_offset,
		.image_end = (ut32)image_end,
		.memory_size = (ut32)memory_size,
		.stack_pointer = (ut32)memory_size,
	};
	memcpy(header.magic, MENUET_MAGIC "1", MENUET_MAGIC_SIZE);

	RzBuffer *b = rz_buf_new_empty(image_end);
	if (!b) {
		return NULL;
	}
	// the padding between the code and the data stays zero
	ut64 offset = 0;
	ut64 cursor = data_offset;
	if (!menuet_write_header(b, &offset, &header) ||
		(codelen && !rz_buf_write_offset(b, &offset, (ut8 *)code, codelen)) ||
		(datalen && !rz_buf_write_offset(b, &cursor, (ut8 *)data, datalen))) {
		RZ_LOG_ERROR("menuet: cannot write the binary\n");
		rz_buf_free(b);
		return NULL;
	}
	return b;
}
