// SPDX-FileCopyrightText: 2020 mrmacete <mrmacete@protonmail.ch>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file coresymbolication.c
 * \brief Parser of the CoreSymbolication cache element of Apple .symbols files
 *
 * CoreSymbolication is the private Apple framework used to symbolicate
 * addresses (crash reports, profilers, debuggers). The `symbols` tool shipped
 * with Xcode generates `.symbols` files: a compact copy of the symbols, the
 * segments, the sections and the source line information of a Mach-O binary,
 * keyed by the binary UUID, so a binary can be symbolicated without its dSYM.
 *
 * The outer container (magic `02ff01ff`, metadata, binary name and the
 * `1a2bb2a1` markers) is parsed by `bin_symbols.c`, which then calls
 * coresym_cache_element_new() on the cache element that follows it.
 *
 * Cache element format
 * ====================
 * All multi byte values are little endian. All offsets are relative to the
 * start of the element and must lie within hdr.size. A word is 32 or 64 bits
 * depending on the cpu type of the binary.
 *
 * Layout:
 * - header, 0x58 bytes in version 1 and 0x60 bytes in version 7 (see CoreSymCacheElementHdr):
 *   - 0x00 version (1 or 7, the one written by current Xcode)
 *   - 0x04 size of the whole element
 *   - 0x08 number of segments, sections, symbols, lined symbols and line infos
 *   - 0x28 offset of the binary file name
 *   - 0x2c offset of the binary version string
 *   - 0x34 UUID of the binary, 16 bytes
 *   - 0x44 cpu type and cpu subtype
 *   - 0x58 version 7 only: one ut64, meaning unknown
 * - segments, 0x20 bytes each, right after the header:
 *   - address (ut64), size (ut64), name (16 bytes, not NUL terminated when 16 characters long)
 * - sections, 3 words each on 64 bits, 4 words on 32 bits (the last one is unknown):
 *   - address, size, name offset
 * - symbols, 0x18 bytes each:
 *   - address, size, flags, name offset, mangled name offset, unknown (all ut32);
 *     see CORESYM_SYMBOL_FLAG_* for the known bits of the flags
 * - lined symbols, 0x24 bytes each:
 *   - a symbol, then source file name offset, line and column (all ut32)
 * - line infos, 0x14 bytes each:
 *   - address, size, source file name offset, line, column (all ut32)
 * - two arrays of "number of symbols" ut32 values, meaning unknown
 * - strings, NUL terminated
 *
 * Each table starts right after the previous one, using the counts as stored in the header.
 *
 * Strings:
 * the name offsets of the tables are relative to the start of their own entry,
 * unless the name offset of the first section is 0: then all of them are
 * relative to the start of the strings.
 *
 * Addresses:
 * all the addresses of the element (segments, sections, symbols, line infos) are in
 * an address space of its own, the "physical" addresses of CoreSymCacheElement: the
 * element can lay the segments out in a different order than the binary (version 7
 * files put `__DATA` before `__DATA_CONST`, for example). The real virtual address of
 * each segment comes from the segment list of the .symbols container, matched by
 * name (see CoreSymImageSegment); an address is converted by finding the element
 * segment that contains it, see coresym_cache_element_pa2va().
 * When a segment has no match in the container, the old heuristic is used: the
 * size of `__PAGEZERO` is added to the segment addresses lower than it.
 * The address and size of `__PAGEZERO` itself are set to 0.
 */

#include <rz_types.h>
#include <rz_util.h>
#include "coresymbolication.h"

#define CS_EL_HDR_SIZE_V1  0x58
#define CS_EL_HDR_SIZE_V7  0x60
#define CS_EL_SIZE_SEG     0x20
#define CS_EL_SIZE_SECT_64 0x18
#define CS_EL_SIZE_SECT_32 0x10
#define CS_EL_SIZE_SYM     0x18
#define CS_EL_SIZE_LSYM    0x24
#define CS_EL_SIZE_LINFO   0x14
#define CS_EL_SEG_NAME_LEN 16

/**
 * \brief Reads the header of a CoreSymbolication cache element and advances \p offset
 * \param b The buffer to read from
 * \param offset The cursor where the header starts
 * \param hdr The header to fill
 * \return true on success, false when the buffer is too short
 */
static bool coresym_init_header(RZ_NONNULL RZ_BORROW RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT CoreSymCacheElementHdr *hdr) {
	return rz_buf_read_le32_offset(b, offset, &hdr->version) &&
		rz_buf_read_le32_offset(b, offset, &hdr->size) &&
		rz_buf_read_le32_offset(b, offset, &hdr->n_segments) &&
		rz_buf_read_le32_offset(b, offset, &hdr->n_sections) &&
		rz_buf_read_le32_offset(b, offset, &hdr->n_symbols) &&
		rz_buf_read_le32_offset(b, offset, &hdr->n_lined_symbols) &&
		rz_buf_read_le32_offset(b, offset, &hdr->n_line_info) &&
		rz_buf_read_le32_offset(b, offset, &hdr->f) &&
		rz_buf_read_le32_offset(b, offset, &hdr->g) &&
		rz_buf_read_le32_offset(b, offset, &hdr->h) &&
		rz_buf_read_le32_offset(b, offset, &hdr->file_name_off) &&
		rz_buf_read_le32_offset(b, offset, &hdr->version_off) &&
		rz_buf_read_le32_offset(b, offset, &hdr->k) &&
		rz_buf_read_offset(b, offset, hdr->uuid, sizeof(hdr->uuid)) &&
		rz_buf_read_le32_offset(b, offset, &hdr->cputype) &&
		rz_buf_read_le32_offset(b, offset, &hdr->cpusubtype) &&
		rz_buf_read_le32_offset(b, offset, &hdr->o) &&
		rz_buf_read_le32_offset(b, offset, &hdr->strings_off) &&
		rz_buf_read_le32_offset(b, offset, &hdr->p);
}

/**
 * \brief Reads a little endian word of \p bits bits and advances \p offset
 * \param b The buffer to read from
 * \param offset The cursor to read at
 * \param value The value read, zero extended to 64 bits
 * \param bits The word size: 32 or 64
 * \return true on success, false when the buffer is too short
 */
static bool coresym_read_word_offset(RZ_NONNULL RZ_BORROW RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT ut64 *value, int bits) {
	if (bits != 32) {
		return rz_buf_read_le64_offset(b, offset, value);
	}
	ut32 word = 0;
	if (!rz_buf_read_le32_offset(b, offset, &word)) {
		return false;
	}
	*value = word;
	return true;
}

/**
 * \brief Duplicates the NUL terminated string at \p origin + \p off within the element
 * \param b The buffer holding the element (a slice of exactly the element size)
 * \param origin The offset the string offset is relative to
 * \param off The string offset, as read from the file
 * \return The string, or NULL when it starts outside the element or on allocation failure
 *
 * The string is truncated at the end of the element when it is not terminated.
 */
static RZ_OWN char *coresym_get_string(RZ_NONNULL RZ_BORROW RzBuffer *b, ut64 origin, ut64 off) {
	ut64 size = rz_buf_size(b);
	if (UT64_ADD_OVFCHK(origin, off) || origin + off >= size) {
		return NULL;
	}
	return rz_buf_get_nstring(b, origin + off, size - origin - off, false);
}

/**
 * \brief Reads a segment entry and advances \p offset
 * \param b The buffer holding the element
 * \param offset The cursor where the entry starts
 * \param seg The segment to fill; its name is allocated only on success
 * \return true on success, false when the buffer is too short or on allocation failure
 */
static bool coresym_init_segment(RZ_NONNULL RZ_BORROW RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT CoreSymCacheElementSegment *seg) {
	char name[CS_EL_SEG_NAME_LEN + 1] = { 0 };
	if (!rz_buf_read_le64_offset(b, offset, &seg->paddr) ||
		!rz_buf_read_le64_offset(b, offset, &seg->size) ||
		!rz_buf_read_offset(b, offset, (ut8 *)name, CS_EL_SEG_NAME_LEN)) {
		return false;
	}
	seg->vaddr = seg->paddr;
	seg->vsize = seg->size;
	seg->name = rz_str_dup(name);
	return seg->name != NULL;
}

/**
 * \brief Reads a section entry and advances \p offset
 * \param b The buffer holding the element
 * \param offset The cursor where the entry starts
 * \param sect The section to fill (without the name)
 * \param name_off The offset of the section name, as read from the file
 * \param bits The word size: 32 or 64; 32 bits entries have one more padding word
 * \return true on success, false when the buffer is too short
 */
static bool coresym_init_section(RZ_NONNULL RZ_BORROW RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT CoreSymCacheElementSection *sect, RZ_NONNULL RZ_OUT ut64 *name_off, int bits) {
	if (!coresym_read_word_offset(b, offset, &sect->paddr, bits) ||
		!coresym_read_word_offset(b, offset, &sect->size, bits) ||
		!coresym_read_word_offset(b, offset, name_off, bits)) {
		return false;
	}
	sect->vaddr = sect->paddr;
	ut32 padding = 0;
	return bits != 32 || rz_buf_read_le32_offset(b, offset, &padding);
}

/**
 * \brief Reads a symbol entry and advances \p offset
 * \param b The buffer holding the element
 * \param offset The cursor where the entry starts
 * \param sym The symbol to fill (without the names)
 * \param name_off The offset of the symbol name, as read from the file
 * \param mangled_name_off The offset of the mangled symbol name, as read from the file
 * \return true on success, false when the buffer is too short
 */
static bool coresym_init_symbol(RZ_NONNULL RZ_BORROW RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT CoreSymCacheElementSymbol *sym, RZ_NONNULL RZ_OUT ut32 *name_off, RZ_NONNULL RZ_OUT ut32 *mangled_name_off) {
	ut32 unk2 = 0;
	if (!rz_buf_read_le32_offset(b, offset, &sym->paddr) ||
		!rz_buf_read_le32_offset(b, offset, &sym->size) ||
		!rz_buf_read_le32_offset(b, offset, &sym->flags) ||
		!rz_buf_read_le32_offset(b, offset, name_off) ||
		!rz_buf_read_le32_offset(b, offset, mangled_name_off) ||
		!rz_buf_read_le32_offset(b, offset, &unk2)) {
		return false;
	}
	sym->unk2 = (st32)unk2;
	return true;
}

/**
 * \brief Reads a lined symbol entry and advances \p offset
 * \param b The buffer holding the element
 * \param offset The cursor where the entry starts
 * \param lsym The lined symbol to fill (without the names)
 * \param name_off The offset of the symbol name, as read from the file
 * \param mangled_name_off The offset of the mangled symbol name, as read from the file
 * \param file_name_off The offset of the source file name, as read from the file
 * \return true on success, false when the buffer is too short
 */
static bool coresym_init_lined_symbol(RZ_NONNULL RZ_BORROW RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT CoreSymCacheElementLinedSymbol *lsym, RZ_NONNULL RZ_OUT ut32 *name_off, RZ_NONNULL RZ_OUT ut32 *mangled_name_off, RZ_NONNULL RZ_OUT ut32 *file_name_off) {
	return coresym_init_symbol(b, offset, &lsym->sym, name_off, mangled_name_off) &&
		rz_buf_read_le32_offset(b, offset, file_name_off) &&
		rz_buf_read_le32_offset(b, offset, &lsym->flc.line) &&
		rz_buf_read_le32_offset(b, offset, &lsym->flc.col);
}

/**
 * \brief Reads a line info entry and advances \p offset
 * \param b The buffer holding the element
 * \param offset The cursor where the entry starts
 * \param info The line info to fill (without the file name)
 * \param file_name_off The offset of the source file name, as read from the file
 * \return true on success, false when the buffer is too short
 */
static bool coresym_init_line_info(RZ_NONNULL RZ_BORROW RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT CoreSymCacheElementLineInfo *info, RZ_NONNULL RZ_OUT ut32 *file_name_off) {
	return rz_buf_read_le32_offset(b, offset, &info->paddr) &&
		rz_buf_read_le32_offset(b, offset, &info->size) &&
		rz_buf_read_le32_offset(b, offset, file_name_off) &&
		rz_buf_read_le32_offset(b, offset, &info->flc.line) &&
		rz_buf_read_le32_offset(b, offset, &info->flc.col);
}

/**
 * \brief Frees the members of a segment
 * \param seg The segment
 */
static void coresym_cache_element_segment_fini(RZ_NULLABLE CoreSymCacheElementSegment *seg) {
	if (!seg) {
		return;
	}
	free(seg->name);
}

/**
 * \brief Frees the members of a section
 * \param sec The section
 */
static void coresym_cache_element_section_fini(RZ_NULLABLE CoreSymCacheElementSection *sec) {
	if (!sec) {
		return;
	}
	free(sec->name);
}

/**
 * \brief Frees the members of a file/line/column triple
 * \param flc The file/line/column triple
 */
static void coresym_cache_element_flc_fini(RZ_NULLABLE CoreSymCacheElementFLC *flc) {
	if (!flc) {
		return;
	}
	free(flc->file);
}

/**
 * \brief Frees the members of a symbol
 * \param sym The symbol
 */
static void coresym_cache_element_symbol_fini(RZ_NULLABLE CoreSymCacheElementSymbol *sym) {
	if (!sym) {
		return;
	}
	free(sym->name);
	free(sym->mangled_name);
}

/**
 * \brief Frees the members of a lined symbol
 * \param sym The lined symbol
 */
static void coresym_cache_element_lined_symbol_fini(RZ_NULLABLE CoreSymCacheElementLinedSymbol *sym) {
	if (!sym) {
		return;
	}
	coresym_cache_element_symbol_fini(&sym->sym);
	coresym_cache_element_flc_fini(&sym->flc);
}

/**
 * \brief Frees the members of a line info
 * \param line The line info
 */
static void coresym_cache_element_line_info_fini(RZ_NULLABLE CoreSymCacheElementLineInfo *line) {
	if (!line) {
		return;
	}
	coresym_cache_element_flc_fini(&line->flc);
}

/**
 * \brief Frees a CoreSymbolication cache element and everything it owns
 * \param element The element
 */
RZ_IPI void coresym_cache_element_free(RZ_NULLABLE RZ_OWN CoreSymCacheElement *element) {
	if (!element) {
		return;
	}
	size_t i;
	if (element->segments) {
		for (i = 0; i < element->hdr->n_segments; i++) {
			coresym_cache_element_segment_fini(&element->segments[i]);
		}
	}
	if (element->sections) {
		for (i = 0; i < element->hdr->n_sections; i++) {
			coresym_cache_element_section_fini(&element->sections[i]);
		}
	}
	if (element->symbols) {
		for (i = 0; i < element->hdr->n_symbols; i++) {
			coresym_cache_element_symbol_fini(&element->symbols[i]);
		}
	}
	if (element->lined_symbols) {
		for (i = 0; i < element->hdr->n_lined_symbols; i++) {
			coresym_cache_element_lined_symbol_fini(&element->lined_symbols[i]);
		}
	}
	if (element->line_info) {
		for (i = 0; i < element->hdr->n_line_info; i++) {
			coresym_cache_element_line_info_fini(&element->line_info[i]);
		}
	}
	free(element->segments);
	free(element->sections);
	free(element->symbols);
	free(element->lined_symbols);
	free(element->line_info);
	free(element->hdr);
	free(element->file_name);
	free(element->binary_version);
	free(element);
}

/**
 * \brief Converts a physical address of the element to a virtual address
 * \param element The element
 * \param pa The physical address
 * \return The virtual address, or \p pa when no segment contains it
 */
RZ_IPI ut64 coresym_cache_element_pa2va(RZ_NONNULL RZ_BORROW CoreSymCacheElement *element, ut64 pa) {
	rz_return_val_if_fail(element && element->hdr, pa);
	for (size_t i = 0; i < element->hdr->n_segments; i++) {
		CoreSymCacheElementSegment *seg = &element->segments[i];
		if (seg->size == 0) {
			continue;
		}
		if (seg->paddr <= pa && pa - seg->paddr < seg->size) {
			return pa - seg->paddr + seg->vaddr;
		}
	}
	return pa;
}

/**
 * \brief Limits \p count to the number of entries of \p entry_size bytes that fit in [start, size)
 */
static ut32 count_fitting(ut32 count, ut64 start, ut64 size, ut64 entry_size) {
	if (start >= size) {
		return 0;
	}
	return RZ_MIN(count, (size - start) / entry_size);
}

/**
 * \brief Finds a segment of the binary by name
 * \param image_segments The segments of the binary, as listed by the container
 * \param n_image_segments The number of entries of \p image_segments
 * \param name The segment name
 * \return The segment, or NULL when there is none with that name
 */
static const CoreSymImageSegment *coresym_find_image_segment(RZ_NULLABLE RZ_BORROW const CoreSymImageSegment *image_segments, size_t n_image_segments, RZ_NONNULL const char *name) {
	for (size_t i = 0; image_segments && i < n_image_segments; i++) {
		if (!strcmp(image_segments[i].name, name)) {
			return &image_segments[i];
		}
	}
	return NULL;
}

/**
 * \brief Parses the segments of the element and sets their virtual addresses
 * \param b The buffer holding the element
 * \param offset The offset of the segment table in \p b
 * \param result The element to fill; hdr->n_segments must already fit in \p b
 * \param image_segments The segments of the binary, giving the virtual addresses by name
 * \param n_image_segments The number of entries of \p image_segments
 * \return true on success, false on failure
 *
 * A segment without a match in \p image_segments is rebased after __PAGEZERO.
 */
static bool coresym_parse_segments(RZ_NONNULL RZ_BORROW RzBuffer *b, ut64 offset, RZ_NONNULL RZ_INOUT CoreSymCacheElement *result, RZ_NULLABLE RZ_BORROW const CoreSymImageSegment *image_segments, size_t n_image_segments) {
	const CoreSymCacheElementHdr *hdr = result->hdr;
	ut64 page_zero_size = 0;
	if (!hdr->n_segments) {
		return true;
	}
	result->segments = RZ_NEWS0(CoreSymCacheElementSegment, hdr->n_segments);
	if (!result->segments) {
		return false;
	}
	for (size_t i = 0; i < hdr->n_segments; i++) {
		CoreSymCacheElementSegment *seg = &result->segments[i];
		if (!coresym_init_segment(b, &offset, seg)) {
			RZ_LOG_ERROR("coresymbolication: cannot read segment %" PFMTSZu "\n", i);
			return false;
		}
		if (!strcmp(seg->name, "__PAGEZERO")) {
			page_zero_size = seg->size;
			seg->paddr = seg->vaddr = 0;
			seg->size = 0;
		}
	}
	for (size_t i = 0; i < hdr->n_segments; i++) {
		CoreSymCacheElementSegment *seg = &result->segments[i];
		if (!strcmp(seg->name, "__PAGEZERO")) {
			continue;
		}
		const CoreSymImageSegment *image = coresym_find_image_segment(image_segments, n_image_segments, seg->name);
		if (image) {
			seg->vaddr = image->vmaddr;
		} else if (seg->vaddr < page_zero_size) {
			seg->vaddr += page_zero_size;
		}
	}
	return true;
}

/**
 * \brief Parses a CoreSymbolication cache element
 * \param buf The buffer to read from
 * \param off The offset of the element in \p buf
 * \param bits The word size of the element: 32 or 64
 * \param file_name The name of the binary; when NULL the one stored in the element is used
 * \param image_segments The segments of the binary as listed by the container, giving the
 *        virtual address of the element segments by name; may be NULL
 * \param n_image_segments The number of entries of \p image_segments
 * \return The element, or NULL when it is invalid or on allocation failure
 *
 * All offsets in the element are relative to its start and must lie within its size.
 * Counts are limited to the number of entries that fit in the element.
 * Versions 1 and 7 of the element are supported.
 */
RZ_IPI RZ_OWN CoreSymCacheElement *coresym_cache_element_new(RZ_NONNULL RZ_BORROW RzBuffer *buf, ut64 off, int bits, RZ_NULLABLE RZ_BORROW const char *file_name, RZ_NULLABLE RZ_BORROW const CoreSymImageSegment *image_segments, size_t n_image_segments) {
	rz_return_val_if_fail(buf && (bits == 32 || bits == 64), NULL);
	CoreSymCacheElementHdr *hdr = RZ_NEW0(CoreSymCacheElementHdr);
	if (!hdr) {
		return NULL;
	}
	ut64 offset = off;
	if (!coresym_init_header(buf, &offset, hdr)) {
		RZ_LOG_ERROR("coresymbolication: cannot read header at 0x%" PFMT64x "\n", off);
		free(hdr);
		return NULL;
	}
	if (hdr->version != 1 && hdr->version != 7) {
		RZ_LOG_ERROR("coresymbolication: unsupported cache version (%u)\n", hdr->version);
		free(hdr);
		return NULL;
	}
	if (hdr->version == 7 && !rz_buf_read_le64_offset(buf, &offset, &hdr->v7_unknown)) {
		RZ_LOG_ERROR("coresymbolication: cannot read header at 0x%" PFMT64x "\n", off);
		free(hdr);
		return NULL;
	}
	const ut64 start_of_segments = hdr->version == 7 ? CS_EL_HDR_SIZE_V7 : CS_EL_HDR_SIZE_V1;
	if (hdr->size < start_of_segments || hdr->size > rz_buf_size(buf) - off) {
		RZ_LOG_ERROR("coresymbolication: corrupted header: size out of bounds (0x%x)\n", hdr->size);
		free(hdr);
		return NULL;
	}
	CoreSymCacheElement *result = RZ_NEW0(CoreSymCacheElement);
	if (!result) {
		free(hdr);
		return NULL;
	}
	result->hdr = hdr;

	// every offset below is relative to the start of the element and bound to its size
	RzBuffer *b = rz_buf_new_slice(buf, off, hdr->size);
	if (!b) {
		goto fail;
	}
	if (file_name) {
		result->file_name = rz_str_dup(file_name);
	} else if (hdr->file_name_off) {
		result->file_name = coresym_get_string(b, 0, hdr->file_name_off);
	}
	if (hdr->version_off) {
		result->binary_version = coresym_get_string(b, 0, hdr->version_off);
	}

	// the start of each table and of the strings depends on the counts as stored in the file
	const ut64 sect_size = (bits == 32) ? CS_EL_SIZE_SECT_32 : CS_EL_SIZE_SECT_64;
	const ut64 start_of_sections = start_of_segments + (ut64)hdr->n_segments * CS_EL_SIZE_SEG;
	const ut64 start_of_symbols = start_of_sections + (ut64)hdr->n_sections * sect_size;
	const ut64 start_of_lined_symbols = start_of_symbols + (ut64)hdr->n_symbols * CS_EL_SIZE_SYM;
	const ut64 start_of_line_info = start_of_lined_symbols + (ut64)hdr->n_lined_symbols * CS_EL_SIZE_LSYM;
	const ut64 start_of_unknown_pairs = start_of_line_info + (ut64)hdr->n_line_info * CS_EL_SIZE_LINFO;
	const ut64 start_of_strings = start_of_unknown_pairs + (ut64)hdr->n_symbols * 8;

	// the counts come from the file: do not allocate more entries than the data can hold
	hdr->n_segments = count_fitting(hdr->n_segments, start_of_segments, hdr->size, CS_EL_SIZE_SEG);
	hdr->n_sections = count_fitting(hdr->n_sections, start_of_sections, hdr->size, sect_size);
	hdr->n_symbols = count_fitting(hdr->n_symbols, start_of_symbols, hdr->size, CS_EL_SIZE_SYM);
	hdr->n_lined_symbols = count_fitting(hdr->n_lined_symbols, start_of_lined_symbols, hdr->size, CS_EL_SIZE_LSYM);
	hdr->n_line_info = count_fitting(hdr->n_line_info, start_of_line_info, hdr->size, CS_EL_SIZE_LINFO);

	if (!coresym_parse_segments(b, start_of_segments, result, image_segments, n_image_segments)) {
		goto fail;
	}

	bool relative_to_strings = false;
	if (hdr->n_sections) {
		result->sections = RZ_NEWS0(CoreSymCacheElementSection, hdr->n_sections);
		if (!result->sections) {
			goto fail;
		}
		offset = start_of_sections;
		for (size_t i = 0; i < hdr->n_sections; i++) {
			CoreSymCacheElementSection *sect = &result->sections[i];
			const ut64 entry = offset;
			ut64 name_off = 0;
			if (!coresym_init_section(b, &offset, sect, &name_off, bits)) {
				RZ_LOG_ERROR("coresymbolication: cannot read section %" PFMTSZu "\n", i);
				goto fail;
			}
			sect->vaddr = coresym_cache_element_pa2va(result, sect->paddr);
			if (!i && !name_off) {
				relative_to_strings = true;
			}
			sect->name = coresym_get_string(b, relative_to_strings ? start_of_strings : entry, name_off);
			if (!sect->name) {
				RZ_LOG_ERROR("coresymbolication: invalid name of section %" PFMTSZu "\n", i);
				goto fail;
			}
		}
	}

	if (hdr->n_symbols) {
		result->symbols = RZ_NEWS0(CoreSymCacheElementSymbol, hdr->n_symbols);
		if (!result->symbols) {
			goto fail;
		}
		offset = start_of_symbols;
		for (size_t i = 0; i < hdr->n_symbols; i++) {
			CoreSymCacheElementSymbol *sym = &result->symbols[i];
			const ut64 origin = relative_to_strings ? start_of_strings : offset;
			ut32 name_off = 0, mangled_name_off = 0;
			if (!coresym_init_symbol(b, &offset, sym, &name_off, &mangled_name_off)) {
				RZ_LOG_ERROR("coresymbolication: cannot read symbol %" PFMTSZu "\n", i);
				goto fail;
			}
			sym->name = coresym_get_string(b, origin, name_off);
			sym->mangled_name = coresym_get_string(b, origin, mangled_name_off);
			if (!sym->name || !sym->mangled_name) {
				RZ_LOG_ERROR("coresymbolication: invalid name of symbol %" PFMTSZu "\n", i);
				goto fail;
			}
		}
	}

	if (hdr->n_lined_symbols) {
		result->lined_symbols = RZ_NEWS0(CoreSymCacheElementLinedSymbol, hdr->n_lined_symbols);
		if (!result->lined_symbols) {
			goto fail;
		}
		offset = start_of_lined_symbols;
		for (size_t i = 0; i < hdr->n_lined_symbols; i++) {
			CoreSymCacheElementLinedSymbol *lsym = &result->lined_symbols[i];
			const ut64 origin = relative_to_strings ? start_of_strings : offset;
			ut32 name_off = 0, mangled_name_off = 0, file_name_off = 0;
			if (!coresym_init_lined_symbol(b, &offset, lsym, &name_off, &mangled_name_off, &file_name_off)) {
				RZ_LOG_ERROR("coresymbolication: cannot read lined symbol %" PFMTSZu "\n", i);
				goto fail;
			}
			lsym->sym.name = coresym_get_string(b, origin, name_off);
			lsym->sym.mangled_name = coresym_get_string(b, origin, mangled_name_off);
			lsym->flc.file = coresym_get_string(b, origin, file_name_off);
			if (!lsym->sym.name || !lsym->sym.mangled_name || !lsym->flc.file) {
				RZ_LOG_ERROR("coresymbolication: invalid name of lined symbol %" PFMTSZu "\n", i);
				goto fail;
			}
		}
	}

	if (hdr->n_line_info) {
		result->line_info = RZ_NEWS0(CoreSymCacheElementLineInfo, hdr->n_line_info);
		if (!result->line_info) {
			goto fail;
		}
		offset = start_of_line_info;
		for (size_t i = 0; i < hdr->n_line_info; i++) {
			CoreSymCacheElementLineInfo *info = &result->line_info[i];
			const ut64 origin = relative_to_strings ? start_of_strings : offset;
			ut32 file_name_off = 0;
			if (!coresym_init_line_info(b, &offset, info, &file_name_off)) {
				RZ_LOG_ERROR("coresymbolication: cannot read line info %" PFMTSZu "\n", i);
				goto fail;
			}
			info->flc.file = coresym_get_string(b, origin, file_name_off);
			if (!info->flc.file) {
				RZ_LOG_ERROR("coresymbolication: invalid file name of line info %" PFMTSZu "\n", i);
				goto fail;
			}
		}
	}

	/*
	 * TODO:
	 * Figure out the meaning of the 2 arrays of hdr->n_symbols
	 * 32-bit integers located at the end of line info.
	 * Those are the last info before the strings at the end.
	 */
	rz_buf_free(b);
	return result;

fail:
	rz_buf_free(b);
	coresym_cache_element_free(result);
	return NULL;
}
