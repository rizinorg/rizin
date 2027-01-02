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
 *
 * A block can have no entries: its size is then the one of its header.
 */
static bool read_reloc_ent_from_block(RZ_NONNULL RzVector /*<PeRelocEnt>*/ *relocs,
	RZ_NONNULL RzBuffer *b, RZ_NONNULL const PeRelocBlock *block, RZ_NONNULL RZ_INOUT ut64 *offset, bool big_endian) {
	// the block size includes the 8 bytes of the header of the block
	if (block->block_size < 8) {
		return false;
	}
	const ut64 reloc_block_end = *offset + block->block_size - 8;
	while (*offset < reloc_block_end) {
		PeRelocEnt reloc = { 0 };
		if (!rz_buf_read_ble16_offset(b, offset, &reloc.raw_val, big_endian)) {
			return false;
		}
		reloc.page_rva = block->page_rva;

		rz_vector_push(relocs, &reloc);
	}
	return true;
}

/**
 * \brief Reads the blocks of the base relocation directory
 * \param bin The PE object
 * \param buf The buffer
 * \param relocs The vector the entries are added to
 * \return true on success, false when there is no directory or the buffer ends before its end
 */
static bool get_relocs_from_data_dir(RZ_NONNULL PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf, RZ_BORROW RZ_NONNULL RzVector /*<PeRelocEnt>*/ *relocs) {
	rz_return_val_if_fail(buf && bin->nt_headers && bin->optional_header, false);
	if (bin->optional_header->NumberOfRvaAndSizes <= PE_IMAGE_DIRECTORY_ENTRY_BASERELOC) {
		return false;
	}
	const PE_(image_data_directory) *dir = &bin->optional_header->DataDirectory[PE_IMAGE_DIRECTORY_ENTRY_BASERELOC];
	if (!dir->VirtualAddress || dir->Size < 8) {
		return false;
	}

	// get offset in file of first reloc block
	ut64 offset = PE_(bin_pe_rva_to_paddr)(bin, dir->VirtualAddress);
	const ut64 relocs_end_offset = offset + dir->Size;

	while (offset < relocs_end_offset) {
		PeRelocBlock block = { 0 };
		if (!rz_buf_read_ble32_offset(buf, &offset, &block.page_rva, bin->big_endian) ||
			!rz_buf_read_ble32_offset(buf, &offset, &block.block_size, bin->big_endian) ||
			!read_reloc_ent_from_block(relocs, buf, &block, &offset, bin->big_endian)) {
			return false;
		}
	}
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

static bool pe_reloc_rva_to_paddr(RZ_NONNULL const PeObj *bin, ut64 rva, ut64 width, ut64 buf_size, RZ_NONNULL ut64 *paddr_out) {
	if (!bin->sections) {
		return false;
	}
	for (size_t i = 0; !bin->sections[i].last; i++) {
		const struct pe_section_t *sec = &bin->sections[i];
		if (rva < sec->vaddr) {
			continue;
		}
		ut64 sec_off = rva - sec->vaddr;
		ut64 mapped_sz = sec->vsize ? RZ_MIN(sec->size, sec->vsize) : sec->size;
		if (sec_off > mapped_sz || width > mapped_sz - sec_off ||
			sec->paddr > buf_size || sec_off > buf_size - sec->paddr ||
			width > buf_size - sec->paddr - sec_off) {
			continue;
		}
		*paddr_out = sec->paddr + sec_off;
		return true;
	}
	return false;
}

#define PE_RELOC_HIGH_SHIFT            16
#define PE_RELOC_HIGHADJ_ROUNDING_BIAS 0x8000U

/**
 * \brief Apply PE base relocations into a sparse overlay buffer for a non-zero rebase delta.
 *
 * When a PE binary is loaded at a base address different from `OptionalHeader.ImageBase`
 * (`delta = baddr - ImageBase != 0`), absolute references recorded in the `.reloc` directory
 * (`IMAGE_REL_BASED_HIGH`, `IMAGE_REL_BASED_LOW`, `IMAGE_REL_BASED_HIGHLOW`,
 * `IMAGE_REL_BASED_HIGHADJ`, and `IMAGE_REL_BASED_DIR64`) are shifted by `delta` in
 * `bin->buf_patched` so virtual maps expose relocated IAT, string, and data pointers.
 * \param bin PE binary object holding parsed sections and base relocations.
 * \param delta Non-zero rebase delta (`baddr - ImageBase`).
 * \param orig_buf Underlying file buffer backing the sparse overlay.
 * \return true if at least one relocation was applied and `bin->buf_patched` is populated, false otherwise.
 */
bool PE_(bin_pe_patch_relocs)(RZ_NONNULL PeObj *bin, ut64 delta, RZ_NONNULL RzBuffer *orig_buf) {
	rz_return_val_if_fail(bin && orig_buf, false);
	if (bin->relocs_patched && bin->relocs_patched_delta == delta) {
		return bin->buf_patched != NULL;
	}
	if (bin->relocs_patched) {
		rz_buf_free(bin->buf_patched);
		bin->buf_patched = NULL;
		bin->relocs_patched = false;
		bin->relocs_patched_delta = 0;
	}
	if (!delta || !PE_(bin_pe_has_base_relocs)(bin)) {
		return false;
	}
	bin->relocs_patched = true;
	bin->relocs_patched_delta = delta;
	RzBuffer *patched = rz_buf_new_sparse_overlay(orig_buf, RZ_BUF_SPARSE_WRITE_MODE_SPARSE);
	if (!patched) {
		return false;
	}
	const ut64 buf_size = rz_buf_size(orig_buf);
	bool any_patched = false;
	const size_t n = rz_vector_len(bin->relocs);
	for (size_t i = 0; i < n; i++) {
		const PeRelocEnt *ent = rz_vector_index_ptr(bin->relocs, i);
		ut8 type = PE_RELOC_ENT_TYPE(ent->raw_val);
		if (type == PE_IMAGE_REL_BASED_ABSOLUTE) {
			continue;
		}
		ut64 rva = (ut64)ent->page_rva + PE_RELOC_ENT_OFFSET(ent->raw_val);
		ut64 paddr = 0;
		switch (type) {
		case PE_IMAGE_REL_BASED_HIGH: {
			ut16 val = 0;
			if (!pe_reloc_rva_to_paddr(bin, rva, sizeof(ut16), buf_size, &paddr) ||
				!rz_buf_read_ble16_at(patched, paddr, &val, bin->big_endian)) {
				break;
			}
			val += (ut16)((ut32)delta >> PE_RELOC_HIGH_SHIFT);
			if (rz_buf_write_ble16_at(patched, paddr, val, bin->big_endian)) {
				any_patched = true;
			}
			break;
		}
		case PE_IMAGE_REL_BASED_LOW: {
			ut16 val = 0;
			if (!pe_reloc_rva_to_paddr(bin, rva, sizeof(ut16), buf_size, &paddr) ||
				!rz_buf_read_ble16_at(patched, paddr, &val, bin->big_endian)) {
				break;
			}
			val += (ut16)delta;
			if (rz_buf_write_ble16_at(patched, paddr, val, bin->big_endian)) {
				any_patched = true;
			}
			break;
		}
		case PE_IMAGE_REL_BASED_HIGHLOW: {
			ut32 val = 0;
			if (!pe_reloc_rva_to_paddr(bin, rva, sizeof(ut32), buf_size, &paddr) ||
				!rz_buf_read_ble32_at(patched, paddr, &val, bin->big_endian)) {
				break;
			}
			val += (ut32)delta;
			if (rz_buf_write_ble32_at(patched, paddr, val, bin->big_endian)) {
				any_patched = true;
			}
			break;
		}
		case PE_IMAGE_REL_BASED_HIGHADJ: {
			if (i + 1 >= n) {
				break;
			}
			const PeRelocEnt *param_ent = rz_vector_index_ptr(bin->relocs, i + 1);
			if (param_ent->page_rva != ent->page_rva) {
				break;
			}
			// HIGHADJ occupies two 16-bit slots: consume the trailing low-half parameter word
			// so the loop never interprets it as a relocation entry.
			i++;
			ut16 val = 0;
			if (!pe_reloc_rva_to_paddr(bin, rva, sizeof(ut16), buf_size, &paddr) ||
				!rz_buf_read_ble16_at(patched, paddr, &val, bin->big_endian)) {
				break;
			}
			ut32 full = ((ut32)val << PE_RELOC_HIGH_SHIFT) + (ut32)(st32)(st16)param_ent->raw_val +
				(ut32)delta + PE_RELOC_HIGHADJ_ROUNDING_BIAS;
			if (rz_buf_write_ble16_at(patched, paddr, (ut16)(full >> PE_RELOC_HIGH_SHIFT), bin->big_endian)) {
				any_patched = true;
			}
			break;
		}
		case PE_IMAGE_REL_BASED_DIR64: {
			ut64 val = 0;
			if (!pe_reloc_rva_to_paddr(bin, rva, sizeof(ut64), buf_size, &paddr) ||
				!rz_buf_read_ble64_at(patched, paddr, &val, bin->big_endian)) {
				break;
			}
			val += delta;
			if (rz_buf_write_ble64_at(patched, paddr, val, bin->big_endian)) {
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
	rz_buf_sparse_set_write_mode(patched, RZ_BUF_SPARSE_WRITE_MODE_THROUGH);
	bin->buf_patched = patched;
	return true;
}

#undef PE_RELOC_HIGH_SHIFT
#undef PE_RELOC_HIGHADJ_ROUNDING_BIAS
