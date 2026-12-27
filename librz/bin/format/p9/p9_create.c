// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file p9_create.c
 * Creation of minimal Plan 9 executables from code and data bytes (`rz-bin -C` and
 * `rz-gg -f p9`).
 *
 * The file is built from the same header the parser reads, filled with its final
 * values and written with the writer of p9_structs.c:
 *
 *     P9Header      sizes of the code and the data, entry point at the start of the code
 *     code          the text, right after the header
 *     data          the data, right after the text (only with data)
 *
 * The text segment maps the file from the header at the text address of the
 * architecture, as the linkers place it (8l, 6l, 5l and 7l); the data segment starts
 * at the next address aligned to the segment alignment. There is no bss, no symbol
 * table and no pc tables.
 */

#include "p9bin.h"
#include "p9_structs.h"

/**
 * \brief Finds the magic of the requested architecture
 * \param arch The architecture name, x86 or arm
 * \param bits The bits of the architecture, 32 or 64
 * \return The architecture, or NULL when it cannot be created
 */
static const P9Arch *create_find_arch(RZ_NONNULL const char *arch, st32 bits) {
	ut32 magic = 0;
	if (!strcmp(arch, "x86") && bits == 32) {
		magic = I_MAGIC;
	} else if (!strcmp(arch, "x86") && bits == 64) {
		magic = S_MAGIC;
	} else if (!strcmp(arch, "arm") && bits == 32) {
		magic = E_MAGIC;
	} else if (!strcmp(arch, "arm") && bits == 64) {
		magic = R_MAGIC;
	} else {
		RZ_LOG_ERROR("p9: cannot create a binary for %s with %" PFMT32d " bits\n", arch, bits);
		return NULL;
	}
	return p9_arch_from_magic(magic);
}

/**
 * \brief Creates a minimal Plan 9 executable that runs the given code
 * \param bin The RzBin instance, unused
 * \param code The code, at the entry point at the start of the text
 * \param codelen The size of the code
 * \param data The data, in the data segment; can be NULL
 * \param datalen The size of the data
 * \param opt The architecture and bits of the executable: x86 or arm, with 32 or 64 bits
 * \return The file, or NULL on failure
 *
 * See the head of this file for the layout of the executable.
 */
RZ_IPI RZ_OWN RzBuffer *p9_create(RZ_NULLABLE RzBin *bin, RZ_NULLABLE const ut8 *code, int codelen, RZ_NULLABLE const ut8 *data, int datalen, RZ_NONNULL RzBinArchOptions *opt) {
	rz_return_val_if_fail(opt && opt->arch && codelen >= 0 && datalen >= 0 && (code || !codelen), NULL);
	if (!data) {
		datalen = 0;
	}

	const P9Arch *arch = create_find_arch(opt->arch, opt->bits);
	if (!arch) {
		return NULL;
	}

	ut64 header_size = P9_HEADER_SIZE + (arch->magic & HDR_MAGIC ? P9_HEADER_EXPANSION_SIZE : 0);
	ut64 entry = arch->text_vaddr + header_size;
	ut64 text_end = entry + codelen;
	ut64 data_vaddr = (text_end + arch->segment_align - 1) & ~(arch->segment_align - 1);
	if (arch->bits == 32 && data_vaddr + datalen > UT32_MAX) {
		RZ_LOG_ERROR("p9: the code and the data do not fit the address space\n");
		return NULL;
	}
	P9Header header = {
		.magic = arch->magic,
		.text = codelen,
		.data = datalen,
		.entry = (ut32)entry,
		.entry64 = arch->magic & HDR_MAGIC ? entry : 0,
	};

	RzBuffer *b = rz_buf_new_empty(header_size + codelen + datalen);
	if (!b) {
		return NULL;
	}
	ut64 offset = 0;
	if (!p9_write_header(b, &offset, &header) ||
		(codelen && !rz_buf_write_offset(b, &offset, (ut8 *)code, codelen)) ||
		(datalen && !rz_buf_write_offset(b, &offset, (ut8 *)data, datalen))) {
		RZ_LOG_ERROR("p9: cannot write the binary\n");
		rz_buf_free(b);
		return NULL;
	}
	return b;
}
