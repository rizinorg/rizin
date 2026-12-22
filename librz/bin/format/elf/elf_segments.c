// SPDX-FileCopyrightText: 2021 08A <dev@08a.re>
// SPDX-FileCopyrightText: 2021 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include "elf.h"

static bool get_phdr_entry(ELFOBJ *bin, Elf_(Phdr) * segment, ut64 offset) {
	if (!Elf_(rz_bin_elf_read_word)(bin, &offset, &segment->p_type) ||
#if RZ_BIN_ELF64
		!Elf_(rz_bin_elf_read_word)(bin, &offset, &segment->p_flags) ||
#endif
		!Elf_(rz_bin_elf_read_off)(bin, &offset, &segment->p_offset) ||
		!Elf_(rz_bin_elf_read_addr)(bin, &offset, &segment->p_vaddr) ||
		!Elf_(rz_bin_elf_read_addr)(bin, &offset, &segment->p_paddr) ||
		!Elf_(rz_bin_elf_read_word_xword)(bin, &offset, &segment->p_filesz) ||
		!Elf_(rz_bin_elf_read_word_xword)(bin, &offset, &segment->p_memsz) ||
#ifndef RZ_BIN_ELF64
		!Elf_(rz_bin_elf_read_word)(bin, &offset, &segment->p_flags) ||
#endif
		!Elf_(rz_bin_elf_read_word_xword)(bin, &offset, &segment->p_align)) {
		return false;
	}

	return true;
}

static bool verify_phdr_entry(ELFOBJ *bin, RzBinObjectLoadOptions *options, Elf_(Phdr) * entry) {
	if (!options->elf_checks_segments) {
		return true;
	}

	if (!entry->p_offset && !entry->p_vaddr && !entry->p_paddr && !entry->p_filesz && !entry->p_memsz) {
		return true;
	}

	bool ret = true;

	Elf_(Off) end_off;
	if (!Elf_(rz_bin_elf_add_off)(&end_off, entry->p_offset, entry->p_filesz) || end_off > bin->size) {
		RZ_LOG_WARN("phdr entry: p_offset (0x%" PFMTnx ") + p_filesz (%" PFMTnd " bytes) "
			    "> binary size (%" PFMT64d " bytes).\n",
			entry->p_offset, entry->p_filesz, bin->size);
		ret = false;
	}

	if (!Elf_(rz_bin_elf_add_addr)(NULL, entry->p_vaddr, entry->p_memsz)) {
		RZ_LOG_WARN("phdr entry: p_vaddr is invalid for p_memsz.\n");
		ret = false;
	}

	if (entry->p_flags == PT_LOAD && (!entry->p_memsz || entry->p_filesz > entry->p_memsz)) {
		RZ_LOG_WARN("phdr entry: p_memsz and/or p_filesz are invalid for a PT_LOAD segment.\n");
		ret = false;
	}

	if (entry->p_align && entry->p_offset % entry->p_align != entry->p_vaddr % entry->p_align) {
		RZ_LOG_WARN("phdr entry: p_offset (0x%" PFMTnx ") and p_vaddr (0x%" PFMTnx ") "
			    "are not congruent for p_align (0x%" PFMTnx ").\n",
			entry->p_offset, entry->p_vaddr, entry->p_align);
		ret = false;
	}

	return ret;
}

/**
 * \brief Check if a segment of a Microchip PIC object is in the program memory.
 *
 * XC8 marks every segment as RW: the program memory holds the segments with file
 * contents and the ones of SHT_PROGBITS sections without contents (like the reset
 * vector), the data memory holds the ones of SHT_NOBITS sections.
 * \param bin The ELF object
 * \param entry The program header, with p_vaddr not scaled yet
 * \param sections The section headers, if any
 * \return True if the segment is in the program memory
 */
static bool is_pic_program_segment(RZ_NONNULL ELFOBJ *bin, RZ_NONNULL Elf_(Phdr) * entry, RZ_NULLABLE RzVector /*<Elf_(Shdr)>*/ *sections) {
	if (bin->ehdr.e_machine != EM_MCHP_PIC || entry->p_type != PT_LOAD) {
		return false;
	}
	if (entry->p_filesz) {
		return true;
	}
	if (!sections) {
		return false;
	}
	Elf_(Shdr) * section;
	rz_vector_foreach (sections, section) {
		if (section->sh_type == SHT_PROGBITS && section->sh_size && section->sh_addr == entry->p_vaddr) {
			return true;
		}
	}
	return false;
}

/**
 * \brief Convert p_vaddr to bytes on the machines that write it in words.
 *
 * p_vaddr is the width of the file's address type, so unlike the other scaled fields
 * there is nowhere wider to put the product: a p_vaddr past half the address space
 * would wrap silently. Refuse the entry instead.
 * \param bin The ELF object
 * \param segment The segment, whose is_program is already set
 * \return False if the scaled p_vaddr does not fit
 */
static bool scale_phdr_vaddr(RZ_NONNULL ELFOBJ *bin, RZ_NONNULL RZ_INOUT RzBinElfSegment *segment) {
	Elf_(Phdr) *entry = &segment->data;
	const ut32 scale = segment->is_program ? Elf_(rz_bin_elf_program_addr_scale)(bin) : Elf_(rz_bin_elf_addr_scale)(bin);
	if (scale > 1 && entry->p_vaddr > (Elf_(Addr)) - 1 / scale) {
		RZ_LOG_WARN("phdr entry: p_vaddr (0x%" PFMTnx ") does not fit once scaled.\n",
			entry->p_vaddr);
		return false;
	}
	entry->p_vaddr *= scale;
	return true;
}

static bool get_elf_segment(ELFOBJ *bin, RzBinObjectLoadOptions *options, RzVector /*<Elf_(Shdr)>*/ *sections, RzBinElfSegment *segment, ut64 offset, size_t pos) {
	if (!get_phdr_entry(bin, &segment->data, offset)) {
		RZ_LOG_WARN("Failed to read segment entry at 0x%" PFMT64x ".\n", offset);
		return false;
	}

	segment->is_program = is_pic_program_segment(bin, &segment->data, sections);
	segment->is_valid = scale_phdr_vaddr(bin, segment) && verify_phdr_entry(bin, options, &segment->data);
	if (!segment->is_valid) {
		RZ_LOG_WARN("The segment %zu at 0x%" PFMT64x " seems to be invalid.\n", pos, offset);
	}

	return true;
}

static RzVector /*<RzBinElfSegment>*/ *get_segments_from_phdr(ELFOBJ *bin, size_t count, RzBinObjectLoadOptions *options, RzVector /*<Elf_(Shdr)>*/ *sections) {
	RzVector *result = rz_vector_new(sizeof(RzBinElfSegment), NULL, NULL);
	if (!result) {
		return NULL;
	}

	ut64 offset = bin->ehdr.e_phoff;

	for (size_t i = 0; i < count; i++) {
		RzBinElfSegment *segment = rz_vector_push(result, NULL);
		if (!segment) {
			rz_vector_free(result);
			return NULL;
		}

		if (!get_elf_segment(bin, options, sections, segment, offset, i)) {
			rz_vector_free(result);
			return NULL;
		}

		offset += sizeof(Elf_(Phdr));
	}

	if (!rz_vector_len(result)) {
		rz_vector_free(result);
		return NULL;
	}

	return result;
}

static size_t get_number_of_segments(ELFOBJ *bin, RzVector /*<Elf_(Shdr)>*/ *sections) {
	if (bin->ehdr.e_phnum != PN_XNUM) {
		return bin->ehdr.e_phnum;
	}

	if (!sections) {
		RZ_LOG_WARN("Failed to fetch the number of segments because there are no sections.\n");
		return 0;
	}

	Elf_(Shdr) *section = rz_vector_index_ptr(sections, 0);
	if (!section) {
		RZ_LOG_WARN("Failed to fetch the number of segments from the section 0.\n");
		return 0;
	}

	return section->sh_info;
}

RZ_BORROW RzBinElfSegment *Elf_(rz_bin_elf_get_segment_with_type)(RZ_NONNULL ELFOBJ *bin, Elf_(Word) type) {
	rz_return_val_if_fail(bin, NULL);

	RzBinElfSegment *iter;
	rz_bin_elf_foreach_segments(bin, iter) {
		if (iter->data.p_type == type) {
			return iter;
		}
	}

	return NULL;
}

RZ_OWN RzVector /*<RzBinElfSegment>*/ *Elf_(rz_bin_elf_segments_new)(RZ_NONNULL ELFOBJ *bin, RzVector /*<Elf_(Shdr)>*/ *sections, RZ_NONNULL RzBinObjectLoadOptions *options) {
	rz_return_val_if_fail(bin && options, NULL);

	size_t count = get_number_of_segments(bin, sections);
	if (!count) {
		return NULL;
	}

	if (!Elf_(rz_bin_elf_check_array)(bin, bin->ehdr.e_phoff, count, sizeof(Elf_(Phdr)))) {
		RZ_LOG_WARN("Invalid program header (check array failed).\n");
		return NULL;
	}

	return get_segments_from_phdr(bin, count, options, sections);
}

bool Elf_(rz_bin_elf_has_segments)(RZ_NONNULL ELFOBJ *bin) {
	rz_return_val_if_fail(bin, false);
	return bin->segments;
}
