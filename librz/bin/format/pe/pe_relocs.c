// SPDX-FileCopyrightText: 2024 Roee Toledano <roeetoledano10@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include "pe.h"

bool PE_(bin_pe_has_base_relocs)(RZ_NONNULL const PeObj *bin) {
	rz_return_val_if_fail(bin, false);

	return bin->relocs && (rz_vector_len(bin->relocs) > 0);
}

/**
 * \brief Reads the entries of a base relocation block
 * \param relocs The vector the entries are added to
 * \param b The buffer
 * \param block The block, whose header was just read
 * \param offset The offset of the first entry, moved past the block
 * \param big_endian Whether the entries are big endian
 * \return true on success, false when the buffer ends before the block
 */
static bool read_reloc_ent_from_block(RZ_NONNULL RzVector /*<PeRelocEnt>*/ *relocs,
	RZ_NONNULL RzBuffer *b, RZ_NONNULL const PeRelocBlock *block, RZ_NONNULL RZ_INOUT ut64 *offset, bool big_endian) {
	// the block size includes the 8 bytes of the header of the block
	if (block->block_size < 8) {
		return false;
	}
	const ut64 reloc_block_end = *offset + block->block_size - 8;
	do {
		PeRelocEnt reloc = { 0 };
		if (!rz_buf_read_ble16_offset(b, offset, &reloc.raw_val, big_endian)) {
			return false;
		}
		reloc.page_rva = block->page_rva;

		rz_vector_push(relocs, &reloc);

	} while (*offset < reloc_block_end);

	return true;
}

static bool get_relocs_from_data_dir(RZ_NONNULL PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf, RZ_BORROW RZ_NONNULL RzVector /*<PeRelocEnt>*/ *relocs) {
	rz_return_val_if_fail(buf && bin->nt_headers && bin->optional_header, false);
	RzBuffer *b = buf;

	// get offset in file of first reloc block
	ut64 offset = PE_(bin_pe_rva_to_paddr)(bin, bin->optional_header->DataDirectory[PE_IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress);
	const ut64 relocs_end_offset = offset + bin->optional_header->DataDirectory[PE_IMAGE_DIRECTORY_ENTRY_BASERELOC].Size;

	do {
		PeRelocBlock block = { 0 };
		if (!rz_buf_read_ble32_offset(b, &offset, &block.page_rva, bin->big_endian) ||
			!rz_buf_read_ble32_offset(b, &offset, &block.block_size, bin->big_endian) ||
			!read_reloc_ent_from_block(relocs, b, &block, &offset, bin->big_endian)) {
			return false;
		}

	} while (offset < relocs_end_offset);
	return true;
}

RZ_IPI bool PE_(bin_pe_init_relocs)(RZ_NONNULL PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf) {
	rz_return_val_if_fail(bin, false);

	RzVector *ret = rz_vector_new(sizeof(PeRelocEnt), NULL, NULL);
	if (!ret) {
		bin->relocs = NULL;
		return false;
	}

	if (PE_(bin_pe_is_stripped_relocs)(bin) || !get_relocs_from_data_dir(bin, buf, ret)) {
		rz_vector_free(ret);
		bin->relocs = NULL;
		return false;
	}

	bin->relocs = ret;

	return true;
}
