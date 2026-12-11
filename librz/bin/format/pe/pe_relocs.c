// SPDX-FileCopyrightText: 2024 Roee Toledano <roeetoledano10@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include "pe.h"

bool PE_(bin_pe_has_base_relocs)(RZ_NONNULL RzBinPEObj *bin) {
	rz_return_val_if_fail(bin, false);

	return bin->relocs && (rz_vector_len(bin->relocs) > 0);
}

static bool read_reloc_ent_from_block(RZ_NONNULL RzVector /*<RzBinPeRelocEnt>*/ *relocs,
	RzBuffer *b, RzBinPeRelocBlock *block, ut64 *offset, const int big_endian) {
	// block size includes the size of the next blocks entry, which is 8 bytes long
	const ut32 reloc_block_end = *offset + block->block_size - 8;
	do {
		RzBinPeRelocEnt reloc = { 0 };
		if (!rz_buf_read_ble16_offset(b, offset, &reloc.raw_val, big_endian)) {
			return false;
		}
		reloc.page_rva = block->page_rva;

		rz_vector_push(relocs, &reloc);

	} while (*offset < reloc_block_end);

	return true;
}

static bool get_relocs_from_data_dir(RZ_NONNULL RzBinPEObj *bin, RZ_BORROW RZ_NONNULL RzVector /*<RzBinPeRelocEnt>*/ *relocs) {
	rz_return_val_if_fail(bin->b && bin->nt_headers && bin->optional_header, false);
	RzBuffer *b = bin->b;
	const st64 o_addr = rz_buf_tell(b);

	// get offset in file of first reloc block
	ut64 offset = PE_(bin_pe_rva_to_paddr)(bin, bin->optional_header->DataDirectory[PE_IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress);
	const ut64 relocs_end_offset = offset + bin->optional_header->DataDirectory[PE_IMAGE_DIRECTORY_ENTRY_BASERELOC].Size;

	do {
		RzBinPeRelocBlock block = { 0 };
		if (!rz_buf_read_ble32_offset(b, &offset, &block.page_rva, bin->big_endian) ||
			!rz_buf_read_ble32_offset(b, &offset, &block.block_size, bin->big_endian) ||
			!read_reloc_ent_from_block(relocs, b, &block, &offset, bin->big_endian)) {
			return false;
		}

	} while (offset < relocs_end_offset);

	rz_buf_seek(b, o_addr, RZ_BUF_SET);

	return true;
}

int PE_(bin_pe_init_relocs)(RZ_NONNULL RzBinPEObj *bin) {
	rz_return_val_if_fail(bin, false);

	RzVector *ret = rz_vector_new(sizeof(RzBinPeRelocEnt), NULL, NULL);
	if (!ret) {
		bin->relocs = NULL;
		return false;
	}

	if (PE_(rz_bin_pe_is_stripped_relocs)(bin) || !get_relocs_from_data_dir(bin, ret)) {
		rz_vector_free(ret);
		bin->relocs = NULL;
		return false;
	}

	bin->relocs = ret;

	return true;
}

/**
 * \brief Apply PE base relocations into a sparse overlay buffer for a non-zero rebase delta.
 *
 * When a PE binary is loaded at a base address different from `OptionalHeader.ImageBase`
 * (`delta = baddr - ImageBase != 0`), absolute references recorded in the `.reloc` directory
 * (`IMAGE_REL_BASED_HIGHLOW` and `IMAGE_REL_BASED_DIR64`) are shifted by `delta` in
 * `bin->buf_patched` so virtual maps expose relocated IAT, string, and data pointers.
 */
bool PE_(bin_pe_patch_relocs)(RZ_NONNULL RzBinPEObj *bin, ut64 delta, RZ_NONNULL RzBuffer *orig_buf) {
	rz_return_val_if_fail(bin && orig_buf, false);
	if (bin->relocs_patched) {
		return bin->buf_patched != NULL;
	}
	bin->relocs_patched = true;
	if (!delta || !PE_(bin_pe_has_base_relocs)(bin)) {
		return false;
	}
	RzBuffer *patched = rz_buf_new_sparse_overlay(orig_buf, RZ_BUF_SPARSE_WRITE_MODE_SPARSE);
	if (!patched) {
		return false;
	}
	bool any_patched = false;
	const size_t n = rz_vector_len(bin->relocs);
	for (size_t i = 0; i < n; i++) {
		const RzBinPeRelocEnt *ent = rz_vector_index_ptr(bin->relocs, i);
		ut8 type = PE_RELOC_ENT_TYPE(ent->raw_val);
		if (type == PE_IMAGE_REL_BASED_ABSOLUTE) {
			continue;
		}
		ut64 rva = (ut64)ent->page_rva + PE_RELOC_ENT_OFFSET(ent->raw_val);
		ut64 paddr = PE_(bin_pe_rva_to_paddr)(bin, rva);
		ut8 tmp[8];
		switch (type) {
		case PE_IMAGE_REL_BASED_HIGHLOW: {
			ut32 val = 0;
			if (!rz_buf_read_ble32_at(patched, paddr, &val, bin->big_endian)) {
				break;
			}
			val += (ut32)delta;
			rz_write_ble32(tmp, val, bin->big_endian);
			if (rz_buf_write_at(patched, paddr, tmp, sizeof(ut32)) == sizeof(ut32)) {
				any_patched = true;
			}
			break;
		}
		case PE_IMAGE_REL_BASED_DIR64: {
			ut64 val = 0;
			if (!rz_buf_read_ble64_at(patched, paddr, &val, bin->big_endian)) {
				break;
			}
			val += delta;
			rz_write_ble64(tmp, val, bin->big_endian);
			if (rz_buf_write_at(patched, paddr, tmp, sizeof(ut64)) == sizeof(ut64)) {
				any_patched = true;
			}
			break;
		}
		default:
			break;
		}
	}
	if (!any_patched) {
		rz_buf_free(patched);
		return false;
	}
	bin->buf_patched = patched;
	return true;
}
