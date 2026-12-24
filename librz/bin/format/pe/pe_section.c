// SPDX-FileCopyrightText: 2008-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2008-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008-2019 inisider <inisider@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include "pe.h"

#define PE_MEMDUMP_PROBE_LEN            64
#define PE_MEMDUMP_ENTRY_PROBE_LEN      16
#define PE_MEMDUMP_MIN_DLL_NAME_LEN     3
#define PE_MEMDUMP_MIN_SYM_NAME_LEN     1
#define PE_MEMDUMP_MAX_EXPORTS          0xffff
#define PE_EXPORT_DIR_NAME_OFFSET       12
#define PE_EXPORT_DIR_NUM_FUNCS_OFFSET  20
#define PE_EXPORT_DIR_NUM_NAMES_OFFSET  24
#define PE_EXPORT_DIR_ADDR_FUNCS_OFFSET 28
#define PE_CLR_HDR_METADATA_RVA_OFFSET  8
#define PE_CLR_HDR_PROBE_SIZE           12
#define PE_DEBUG_DIR_TYPE_OFFSET        12
#define PE_DEBUG_DIR_ADDR_RAW_OFFSET    20
#define PE_DEBUG_DIR_PTR_RAW_OFFSET     24

/**
 * \brief Fixes the sections so that one maps the entry point
 * \param bin The PE object, with its sections and its entry point
 *
 * When the .text section does not contain the entry point, it becomes a "blob" section
 * that does; without a .text section, the section that contains the entry point is used,
 * or a new "blob" section is added.
 */
RZ_IPI void PE_(bin_pe_check_sections)(RZ_NONNULL PeObj *bin) {
	rz_return_if_fail(bin);
	int i = 0;
	struct pe_section_t *sections = bin->sections;
	ut64 addr_beg, addr_end, new_section_size, new_perm, base_addr;
	const struct pe_addr_t *entry = bin->entrypoint;
	if (!entry || !sections) {
		return;
	}
	new_section_size = bin->size;
	new_section_size -= entry->paddr > bin->size ? 0 : entry->paddr;
	new_perm = (PE_IMAGE_SCN_MEM_READ | PE_IMAGE_SCN_MEM_WRITE | PE_IMAGE_SCN_MEM_EXECUTE);
	base_addr = PE_(bin_pe_get_image_base)(bin);

	for (i = 0; !sections[i].last; i++) {
		// strcmp against .text doesn't work in somes cases
		if (strstr((const char *)sections[i].name, "text")) {
			bool fix = false;
			int j;
			// check paddr boundaries
			addr_beg = sections[i].paddr;
			addr_end = addr_beg + sections[i].size;
			if (entry->paddr < addr_beg || entry->paddr > addr_end) {
				fix = true;
			}
			// check vaddr boundaries
			addr_beg = sections[i].vaddr + base_addr;
			addr_end = addr_beg + sections[i].vsize;
			if (entry->vaddr < addr_beg || entry->vaddr > addr_end) {
				fix = true;
			}
			// look for other segment with x that is already mapped and hold entrypoint
			for (j = 0; !sections[j].last; j++) {
				addr_beg = sections[j].paddr;
				addr_end = addr_beg + sections[j].size;
				if (addr_beg <= entry->paddr && entry->paddr < addr_end) {
					if (!sections[j].vsize) {
						sections[j].vsize = sections[j].size;
					}
					addr_beg = sections[j].vaddr + base_addr;
					addr_end = addr_beg + sections[j].vsize;
					if (addr_beg <= entry->vaddr || entry->vaddr < addr_end) {
						if (!(sections[j].perm & PE_IMAGE_SCN_MEM_EXECUTE)) {
							if (bin->verbose) {
								RZ_LOG_ERROR("Found entrypoint in non-executable section.\n");
							}
							sections[j].perm |= PE_IMAGE_SCN_MEM_EXECUTE;
						}
						fix = false;
						break;
					}
				}
			}
			// if either vaddr or paddr fail we should update this section
			if (fix) {
				strcpy((char *)sections[i].name, "blob");
				sections[i].paddr = entry->paddr;
				sections[i].vaddr = entry->vaddr - base_addr;
				sections[i].size = sections[i].vsize = new_section_size;
				sections[i].perm = new_perm;
			}
			return;
		}
	}
	// if we arrive til here means there is no text section find one that is holding the code
	for (i = 0; !sections[i].last; i++) {
		if (sections[i].size > bin->size) {
			continue;
		}
		addr_beg = sections[i].paddr;
		addr_end = addr_beg + sections[i].size;
		if (addr_beg <= entry->paddr && entry->paddr < addr_end) {
			if (!sections[i].vsize) {
				sections[i].vsize = sections[i].size;
			}
			addr_beg = sections[i].vaddr + base_addr;
			addr_end = addr_beg + sections[i].vsize;
			if (entry->vaddr < addr_beg || entry->vaddr > addr_end) {
				sections[i].vaddr = entry->vaddr - base_addr;
			}
			return;
		}
	}
	// we need to create another section in order to load the entrypoint
	void *ss = realloc(sections, (bin->num_sections + 2) * sizeof(struct pe_section_t));
	if (!ss) {
		return;
	}
	bin->sections = sections = ss;
	i = bin->num_sections;
	sections[i].last = 0;
	strcpy((char *)sections[i].name, "blob");
	sections[i].paddr = entry->paddr;
	sections[i].vaddr = entry->vaddr - base_addr;
	sections[i].size = sections[i].vsize = new_section_size;
	sections[i].perm = new_perm;
	sections[i + 1].last = 1;
}

#define ADD_FLAG_MASK(x, m) \
	if ((flag & m) == IMAGE_SCN_##x) { \
		rz_list_append(flag_list, RZ_STR(x)); \
	}

#define ADD_FLAG(x) \
	if (flag & IMAGE_SCN_##x) { \
		rz_list_append(flag_list, RZ_STR(x)); \
	}

RzList /*<char *>*/ *PE_(section_flag_to_rzlist)(ut64 flag) {
	RzList *flag_list = rz_list_new();
	ADD_FLAG_MASK(TYPE_REG, UT64_MAX);
	ADD_FLAG(TYPE_REG);
	ADD_FLAG(TYPE_D_SECT);
	ADD_FLAG(TYPE_NO_LOAD);
	ADD_FLAG(TYPE_GROUP);
	ADD_FLAG(TYPE_NO_PAD);
	ADD_FLAG(TYPE_COPY);
	ADD_FLAG(CNT_CODE);
	ADD_FLAG(CNT_INITIALIZED_DATA);
	ADD_FLAG(CNT_UNINITIALIZED_DATA);
	ADD_FLAG(LNK_OTHER);
	ADD_FLAG(LNK_INFO);
	ADD_FLAG(TYPE_OVER);
	ADD_FLAG(LNK_REMOVE);
	ADD_FLAG(LNK_COMDAT);
	ADD_FLAG(NO_DEFER_SPEC_EXC);
	// ADD_FLAG(MEM_PROTECTED); // this has the same value as NO_DEFER_SPEC_EXC
	ADD_FLAG(GPREL);
	// ADD_FLAG(MEM_FARDATA); // this has the same value as GPREL
	ADD_FLAG(MEM_SYSHEAP);
	ADD_FLAG(MEM_PURGEABLE);
	// ADD_FLAG(MEM_16BIT); // this has same value as MEM_PURGEABLE
	ADD_FLAG(MEM_LOCKED);
	ADD_FLAG(MEM_PRELOAD);
	ADD_FLAG_MASK(ALIGN_1BYTES, PE_SCN_ALIGN_MASK);
	ADD_FLAG_MASK(ALIGN_2BYTES, PE_SCN_ALIGN_MASK);
	ADD_FLAG_MASK(ALIGN_4BYTES, PE_SCN_ALIGN_MASK);
	ADD_FLAG_MASK(ALIGN_8BYTES, PE_SCN_ALIGN_MASK);
	ADD_FLAG_MASK(ALIGN_16BYTES, PE_SCN_ALIGN_MASK);
	ADD_FLAG_MASK(ALIGN_32BYTES, PE_SCN_ALIGN_MASK);
	ADD_FLAG_MASK(ALIGN_64BYTES, PE_SCN_ALIGN_MASK);
	ADD_FLAG_MASK(ALIGN_128BYTES, PE_SCN_ALIGN_MASK);
	ADD_FLAG_MASK(ALIGN_256BYTES, PE_SCN_ALIGN_MASK);
	ADD_FLAG_MASK(ALIGN_512BYTES, PE_SCN_ALIGN_MASK);
	ADD_FLAG_MASK(ALIGN_1024BYTES, PE_SCN_ALIGN_MASK);
	ADD_FLAG_MASK(ALIGN_2048BYTES, PE_SCN_ALIGN_MASK);
	ADD_FLAG_MASK(ALIGN_4096BYTES, PE_SCN_ALIGN_MASK);
	ADD_FLAG_MASK(ALIGN_8192BYTES, PE_SCN_ALIGN_MASK);
	ADD_FLAG(LNK_NRELOC_OVFL);
	ADD_FLAG(MEM_DISCARDABLE);
	ADD_FLAG(MEM_NOT_CACHED);
	ADD_FLAG(MEM_NOT_PAGED);

	// special check for no read
	if (!(flag & IMAGE_SCN_MEM_READ)) {
		rz_list_append(flag_list, "MEM_NO_READ");
	}
	return flag_list;
}

#undef ADD_FLAG_MASK
#undef ADD_FLAG

/**
 * \brief Reads a section header
 * \param b The buffer
 * \param offset The offset of the section header, moved past it
 * \param section_header The section header to fill
 * \return true on success, false when the buffer ends before the section header
 */
RZ_IPI bool PE_(read_image_section_header)(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT PE_(image_section_header) * section_header) {
	rz_return_val_if_fail(b && offset && section_header, false);
	return rz_buf_read_offset(b, offset, section_header->Name, sizeof(section_header->Name)) &&
		rz_buf_read_le32_offset(b, offset, &section_header->Misc.PhysicalAddress) &&
		rz_buf_read_le32_offset(b, offset, &section_header->VirtualAddress) &&
		rz_buf_read_le32_offset(b, offset, &section_header->SizeOfRawData) &&
		rz_buf_read_le32_offset(b, offset, &section_header->PointerToRawData) &&
		rz_buf_read_le32_offset(b, offset, &section_header->PointerToRelocations) &&
		rz_buf_read_le32_offset(b, offset, &section_header->PointerToLinenumbers) &&
		rz_buf_read_le16_offset(b, offset, &section_header->NumberOfRelocations) &&
		rz_buf_read_le16_offset(b, offset, &section_header->NumberOfLinenumbers) &&
		rz_buf_read_le32_offset(b, offset, &section_header->Characteristics);
}

/**
 * \brief Writes a section header
 * \param b The buffer
 * \param offset The offset of the section header, moved past it
 * \param section_header The section header to write
 * \return true on success, false when a write fails
 */
RZ_IPI bool PE_(write_image_section_header)(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const PE_(image_section_header) * section_header) {
	rz_return_val_if_fail(b && offset && section_header, false);
	return rz_buf_write_offset(b, offset, (ut8 *)section_header->Name, sizeof(section_header->Name)) &&
		rz_buf_write_le32_offset(b, offset, section_header->Misc.PhysicalAddress) &&
		rz_buf_write_le32_offset(b, offset, section_header->VirtualAddress) &&
		rz_buf_write_le32_offset(b, offset, section_header->SizeOfRawData) &&
		rz_buf_write_le32_offset(b, offset, section_header->PointerToRawData) &&
		rz_buf_write_le32_offset(b, offset, section_header->PointerToRelocations) &&
		rz_buf_write_le32_offset(b, offset, section_header->PointerToLinenumbers) &&
		rz_buf_write_le16_offset(b, offset, section_header->NumberOfRelocations) &&
		rz_buf_write_le16_offset(b, offset, section_header->NumberOfLinenumbers) &&
		rz_buf_write_le32_offset(b, offset, section_header->Characteristics);
}

/**
 * \brief Translates an RVA to a raw file offset using the parsed section table
 */
static ut64 section_rva_to_raw_paddr(RZ_NONNULL const struct pe_section_t *sections, int num_sections, ut32 rva) {
	for (int i = 0; i < num_sections && !sections[i].last; i++) {
		ut64 base = sections[i].vaddr;
		ut64 vsize = sections[i].vsize;
		if (rva >= base && rva < base + vsize) {
			return sections[i].paddr + (rva - base);
		}
	}
	return rva;
}

/**
 * \brief Translates an RVA using either virtual (1:1) or raw section mapping
 */
static inline ut64 probe_map_rva(RZ_NONNULL const struct pe_section_t *sections, int num_sections, ut32 rva, bool virt) {
	return virt ? (ut64)rva : section_rva_to_raw_paddr(sections, num_sections, rva);
}

/**
 * \brief Returns true if at least one non-zero byte exists in [offset, offset + len)
 */
static bool has_nonzero_bytes(RZ_BORROW RZ_NONNULL RzBuffer *buf, ut64 offset, size_t len) {
	ut8 tmp[PE_MEMDUMP_PROBE_LEN];
	size_t probe = RZ_MIN(len, sizeof(tmp));
	st64 n = rz_buf_read_at(buf, offset, tmp, probe);
	for (st64 i = 0; i < n; i++) {
		if (tmp[i] != 0) {
			return true;
		}
	}
	return false;
}

/**
 * \brief Checks whether offset points to a NUL-terminated printable ASCII PE name
 */
static bool is_valid_pe_ascii_name(RZ_BORROW RZ_NONNULL RzBuffer *buf, ut64 buf_size, ut64 offset, size_t min_len, bool require_dot) {
	if (offset >= buf_size) {
		return false;
	}
	char *str = rz_buf_get_nstring(buf, offset, PE_NAME_LENGTH, false);
	if (!str) {
		return false;
	}
	size_t len = 0;
	bool has_dot = false;
	bool ok = true;
	for (; str[len]; len++) {
		if (!IS_PRINTABLE(str[len])) {
			ok = false;
			break;
		}
		if (str[len] == '.') {
			has_dot = true;
		}
	}
	free(str);
	return ok && len >= min_len && (!require_dot || has_dot);
}

/**
 * \brief Probes whether the Import Directory resolves cleanly under raw or virtual mapping
 */
static bool probe_import_dir(RZ_NONNULL const PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf,
	RZ_NONNULL const struct pe_section_t *sections, ut32 rva, bool virt) {
	ut64 off = probe_map_rva(sections, bin->num_sections, rva, virt);
	PE_(image_import_directory)
	dir = { 0 };
	if (!PE_(read_image_import_directory)(buf, &off, &dir) ||
		!dir.Name || (!dir.FirstThunk && !dir.Characteristics)) {
		return false;
	}
	ut64 name_off = probe_map_rva(sections, bin->num_sections, dir.Name, virt);
	if (!is_valid_pe_ascii_name(buf, bin->size, name_off, PE_MEMDUMP_MIN_DLL_NAME_LEN, true)) {
		return false;
	}
	ut32 thunk_rva = dir.Characteristics ? dir.Characteristics : dir.FirstThunk;
	ut64 thunk_off = probe_map_rva(sections, bin->num_sections, thunk_rva, virt);
	PE_DWord thunk = 0;
	if (!RZ_BUF_READ_PE_DWORD_OFFSET(buf, &thunk_off, &thunk) || !thunk) {
		return false;
	}
	if (dir.Characteristics) {
		if (thunk & ILT_MASK1) {
			return (thunk & ILT_MASK2) <= UT16_MAX;
		}
		ut64 hint_off = probe_map_rva(sections, bin->num_sections, (ut32)thunk, virt);
		return hint_off + sizeof(PE_Word) < bin->size &&
			is_valid_pe_ascii_name(buf, bin->size, hint_off + sizeof(PE_Word), PE_MEMDUMP_MIN_SYM_NAME_LEN, false);
	}
	return true;
}

/**
 * \brief Probes whether the Export Directory resolves cleanly under raw or virtual mapping
 */
static bool probe_export_dir(RZ_NONNULL const PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf,
	RZ_NONNULL const struct pe_section_t *sections, ut32 rva, bool virt) {
	ut64 off = probe_map_rva(sections, bin->num_sections, rva, virt);
	ut8 hdr[PE_IMAGE_SIZEOF_EXPORT_DIRECTORY];
	if (rz_buf_read_at(buf, off, hdr, sizeof(hdr)) != (st64)sizeof(hdr)) {
		return false;
	}
	ut32 name_rva = rz_read_le32(hdr + PE_EXPORT_DIR_NAME_OFFSET);
	ut32 num_funcs = rz_read_le32(hdr + PE_EXPORT_DIR_NUM_FUNCS_OFFSET);
	ut32 num_names = rz_read_le32(hdr + PE_EXPORT_DIR_NUM_NAMES_OFFSET);
	ut32 addr_funcs = rz_read_le32(hdr + PE_EXPORT_DIR_ADDR_FUNCS_OFFSET);
	if (!name_rva || !num_funcs || num_funcs > PE_MEMDUMP_MAX_EXPORTS ||
		num_names > num_funcs || !addr_funcs) {
		return false;
	}
	ut64 func_off = probe_map_rva(sections, bin->num_sections, addr_funcs, virt);
	if (func_off + (ut64)num_funcs * sizeof(ut32) > bin->size) {
		return false;
	}
	ut64 name_off = probe_map_rva(sections, bin->num_sections, name_rva, virt);
	return is_valid_pe_ascii_name(buf, bin->size, name_off, PE_MEMDUMP_MIN_DLL_NAME_LEN, false);
}

/**
 * \brief Probes whether the CLR (.NET) Directory resolves to a BSJB metadata header
 */
static bool probe_clr_dir(RZ_NONNULL const PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf,
	RZ_NONNULL const struct pe_section_t *sections, ut32 rva, bool virt) {
	ut64 off = probe_map_rva(sections, bin->num_sections, rva, virt);
	ut8 hdr[PE_CLR_HDR_PROBE_SIZE];
	if (rz_buf_read_at(buf, off, hdr, sizeof(hdr)) != (st64)sizeof(hdr)) {
		return false;
	}
	ut32 cb = rz_read_le32(hdr);
	ut32 meta_rva = rz_read_le32(hdr + PE_CLR_HDR_METADATA_RVA_OFFSET);
	if (cb < PE_CLR_COR20_MIN_SIZE || cb > PE_CLR_COR20_MAX_SIZE || !meta_rva) {
		return false;
	}
	ut64 meta_off = probe_map_rva(sections, bin->num_sections, meta_rva, virt);
	ut32 sig = 0;
	return rz_buf_read_le32_offset(buf, &meta_off, &sig) && sig == PE_CLR_METADATA_MAGIC;
}

/**
 * \brief Probes whether the Debug Directory resolves to a CodeView RSDS/NB10 record
 */
static bool probe_debug_dir(RZ_NONNULL const PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf,
	RZ_NONNULL const struct pe_section_t *sections, ut32 rva, ut32 size, bool virt) {
	if (size < PE_IMAGE_SIZEOF_DEBUG_DIRECTORY) {
		return false;
	}
	ut64 off = probe_map_rva(sections, bin->num_sections, rva, virt);
	ut8 hdr[PE_IMAGE_SIZEOF_DEBUG_DIRECTORY];
	if (rz_buf_read_at(buf, off, hdr, sizeof(hdr)) != (st64)sizeof(hdr)) {
		return false;
	}
	ut32 type = rz_read_le32(hdr + PE_DEBUG_DIR_TYPE_OFFSET);
	ut32 addr_raw = rz_read_le32(hdr + PE_DEBUG_DIR_ADDR_RAW_OFFSET);
	ut32 ptr_raw = rz_read_le32(hdr + PE_DEBUG_DIR_PTR_RAW_OFFSET);
	ut64 cv_off = virt ? (ut64)addr_raw : (ut64)ptr_raw;
	if (type != IMAGE_DEBUG_TYPE_CODEVIEW || !cv_off) {
		return false;
	}
	ut32 sig = 0;
	return rz_buf_read_le32_offset(buf, &cv_off, &sig) &&
		(sig == PE_CV_RSDS_MAGIC || sig == PE_CV_NB10_MAGIC);
}

/**
 * \brief Probes whether the Base Relocation Directory resolves to a valid page-aligned block
 */
static bool probe_reloc_dir(RZ_NONNULL const PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf,
	RZ_NONNULL const struct pe_section_t *sections, ut32 rva, ut32 size, bool virt) {
	if (size < PE_RELOC_BLOCK_HDR_SIZE) {
		return false;
	}
	ut64 off = probe_map_rva(sections, bin->num_sections, rva, virt);
	ut8 hdr[PE_RELOC_BLOCK_HDR_SIZE];
	if (rz_buf_read_at(buf, off, hdr, sizeof(hdr)) != (st64)sizeof(hdr)) {
		return false;
	}
	ut32 page_rva = rz_read_le32(hdr);
	ut32 block_size = rz_read_le32(hdr + sizeof(ut32));
	ut32 img_size = bin->optional_header->SizeOfImage;
	return block_size >= PE_RELOC_BLOCK_HDR_SIZE &&
		(block_size & 1) == 0 &&
		block_size <= size &&
		off + block_size <= bin->size &&
		page_rva > 0 &&
		page_rva < img_size &&
		(page_rva & PE_PAGE_OFFSET_MASK) == 0;
}

/**
 * \brief Detects whether a PE buffer is laid out in virtual (memory-mapped) layout
 * \param bin The PE object with parsed headers and section headers
 * \param buf The input buffer
 * \param sections The initially parsed raw-layout section array
 * \return true when the buffer contains a virtual-mapped PE memory dump
 */
static bool pe_is_memdump_layout(RZ_NONNULL const PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf,
	RZ_NONNULL const struct pe_section_t *sections) {
	if (!bin->optional_header || !bin->data_directory || bin->num_sections < 1) {
		return false;
	}
	const PE_(image_section_header) *shdr = bin->section_header;
	bool has_layout_diff = false;
	for (int i = 0; i < bin->num_sections; i++) {
		if (!shdr[i].VirtualAddress) {
			continue;
		}
		if (shdr[i].PointerToRawData != shdr[i].VirtualAddress ||
			(shdr[i].SizeOfRawData == 0 && shdr[i].Misc.VirtualSize > 0 && shdr[i].VirtualAddress < bin->size)) {
			has_layout_diff = true;
			break;
		}
	}
	if (!has_layout_diff) {
		return false;
	}

	// Phase 1: probe distinguishing data directories under raw vs virtual mapping
	int raw_score = 0;
	int virt_score = 0;
	const PE_(image_data_directory) *dd = bin->data_directory;

	if (dd[PE_IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress) {
		ut32 rva = dd[PE_IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
		if (section_rva_to_raw_paddr(sections, bin->num_sections, rva) != rva) {
			raw_score += probe_import_dir(bin, buf, sections, rva, false) ? 1 : 0;
			virt_score += probe_import_dir(bin, buf, sections, rva, true) ? 1 : 0;
		}
	}
	if (dd[PE_IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress) {
		ut32 rva = dd[PE_IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
		if (section_rva_to_raw_paddr(sections, bin->num_sections, rva) != rva) {
			raw_score += probe_export_dir(bin, buf, sections, rva, false) ? 1 : 0;
			virt_score += probe_export_dir(bin, buf, sections, rva, true) ? 1 : 0;
		}
	}
	if (dd[PE_IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR].VirtualAddress) {
		ut32 rva = dd[PE_IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR].VirtualAddress;
		if (section_rva_to_raw_paddr(sections, bin->num_sections, rva) != rva) {
			raw_score += probe_clr_dir(bin, buf, sections, rva, false) ? 1 : 0;
			virt_score += probe_clr_dir(bin, buf, sections, rva, true) ? 1 : 0;
		}
	}
	if (dd[PE_IMAGE_DIRECTORY_ENTRY_DEBUG].VirtualAddress) {
		ut32 rva = dd[PE_IMAGE_DIRECTORY_ENTRY_DEBUG].VirtualAddress;
		ut32 sz = dd[PE_IMAGE_DIRECTORY_ENTRY_DEBUG].Size;
		if (section_rva_to_raw_paddr(sections, bin->num_sections, rva) != rva) {
			raw_score += probe_debug_dir(bin, buf, sections, rva, sz, false) ? 1 : 0;
			virt_score += probe_debug_dir(bin, buf, sections, rva, sz, true) ? 1 : 0;
		}
	}
	if (dd[PE_IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress) {
		ut32 rva = dd[PE_IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress;
		ut32 sz = dd[PE_IMAGE_DIRECTORY_ENTRY_BASERELOC].Size;
		if (section_rva_to_raw_paddr(sections, bin->num_sections, rva) != rva) {
			raw_score += probe_reloc_dir(bin, buf, sections, rva, sz, false) ? 1 : 0;
			virt_score += probe_reloc_dir(bin, buf, sections, rva, sz, true) ? 1 : 0;
		}
	}
	if (virt_score > raw_score) {
		return true;
	}
	if (raw_score > 0) {
		return false;
	}

	// Phase 2a: all virtual sections have zeroed/out-of-bounds raw pointers while VA bytes exist
	ut64 hdr_end = RZ_MAX((ut64)bin->optional_header->SizeOfHeaders,
		bin->section_header_offset + (ut64)bin->num_sections * PE_IMAGE_SIZEOF_SECTION_HEADER);
	int total_virt_secs = 0;
	int broken_raw_secs = 0;
	int populated_virt_secs = 0;
	for (int i = 0; i < bin->num_sections; i++) {
		if (!shdr[i].VirtualAddress || (!shdr[i].Misc.VirtualSize && !shdr[i].SizeOfRawData)) {
			continue;
		}
		total_virt_secs++;
		if (shdr[i].PointerToRawData == 0 || shdr[i].SizeOfRawData == 0 || shdr[i].PointerToRawData >= bin->size) {
			broken_raw_secs++;
		}
		if (shdr[i].VirtualAddress >= hdr_end && shdr[i].VirtualAddress < bin->size &&
			has_nonzero_bytes(buf, shdr[i].VirtualAddress, bin->size - shdr[i].VirtualAddress)) {
			populated_virt_secs++;
		}
	}
	if (total_virt_secs > 0 && broken_raw_secs == total_virt_secs && populated_virt_secs > 0) {
		return true;
	}

	// Phase 2b: directory-less mapped image matching SizeOfImage with zeroed header gap
	ut32 sa = bin->optional_header->SectionAlignment;
	ut32 fa = bin->optional_header->FileAlignment;
	ut32 img_size = bin->optional_header->SizeOfImage;
	if (sa >= PE_DEFAULT_PAGE_SIZE && fa < sa && img_size > 0 &&
		(bin->size == img_size || (bin->size > img_size && (bin->size % PE_DEFAULT_PAGE_SIZE) == 0))) {
		for (int i = 0; i < bin->num_sections; i++) {
			if (shdr[i].PointerToRawData > 0 && shdr[i].VirtualAddress > shdr[i].PointerToRawData &&
				shdr[i].VirtualAddress < bin->size) {
				ut64 gap_len = RZ_MIN((ut64)PE_MEMDUMP_PROBE_LEN, (ut64)shdr[i].VirtualAddress - shdr[i].PointerToRawData);
				if (has_nonzero_bytes(buf, shdr[i].PointerToRawData, gap_len) ||
					!has_nonzero_bytes(buf, shdr[i].VirtualAddress, bin->size - shdr[i].VirtualAddress)) {
					return false;
				}
				ut32 ep_rva = bin->optional_header->AddressOfEntryPoint;
				if (ep_rva && ep_rva < bin->size) {
					ut64 ep_raw = section_rva_to_raw_paddr(sections, bin->num_sections, ep_rva);
					if (ep_raw != ep_rva && ep_raw < bin->size) {
						size_t ep_len = RZ_MIN((size_t)PE_MEMDUMP_ENTRY_PROBE_LEN, (size_t)(bin->size - ep_rva));
						size_t raw_len = RZ_MIN((size_t)PE_MEMDUMP_ENTRY_PROBE_LEN, (size_t)(bin->size - ep_raw));
						if (!has_nonzero_bytes(buf, ep_rva, ep_len) || has_nonzero_bytes(buf, ep_raw, raw_len)) {
							return false;
						}
					}
				}
				return true;
			}
		}
	}
	return false;
}

/**
 * \brief Rewrites parsed sections to 1:1 virtual-mapped offsets for memory dumps
 */
static void pe_apply_memdump_sections(RZ_NONNULL const PeObj *bin, RZ_NONNULL struct pe_section_t *sections) {
	for (int i = 0; !sections[i].last; i++) {
		ut64 vaddr = sections[i].vaddr;
		ut64 vsize = sections[i].vsize;
		if (!sections[i + 1].last && sections[i + 1].vaddr > vaddr && vaddr + vsize > sections[i + 1].vaddr) {
			vsize = sections[i + 1].vaddr - vaddr;
		}
		sections[i].vsize = vsize;
		sections[i].paddr = vaddr;
		sections[i].size = vaddr < bin->size ? RZ_MIN(vsize, bin->size - vaddr) : 0;
	}
}

RZ_IPI RZ_OWN struct pe_section_t *PE_(bin_pe_parse_sections)(RZ_NONNULL PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf) {
	struct pe_section_t *sections = NULL;
	PE_(image_section_header) * shdr;
	int i, j;
	char sec_name[PE_IMAGE_SIZEOF_SHORT_NAME + 1];

	if (!bin || !bin->nt_headers) {
		return NULL;
	}
	shdr = bin->section_header;
	sections = calloc(bin->num_sections + 1, sizeof(struct pe_section_t));
	if (!sections) {
		rz_sys_perror("malloc (sections)");
		return NULL;
	}
	for (i = 0, j = 0; i < bin->num_sections; i++) {
		if (shdr[i].Name[0] == '\0') {
			char *new_name = rz_str_newf("sect_%d", j);
			strncpy((char *)sections[j].name, new_name, RZ_ARRAY_SIZE(sections[j].name) - 1);
			free(new_name);
		} else if (shdr[i].Name[0] == '/') {
			// long name is something deprecated but still used
			memcpy(sec_name, shdr[i].Name, PE_IMAGE_SIZEOF_SHORT_NAME);
			sec_name[PE_IMAGE_SIZEOF_SHORT_NAME] = '\0';
			int idx = atoi(sec_name + 1);
			ut64 sym_tbl_off = bin->nt_headers->file_header.PointerToSymbolTable;
			st64 num_symbols = bin->nt_headers->file_header.NumberOfSymbols;
			if (ST32_MUL_OVFCHK(num_symbols, COFF_SYMBOL_SIZE)) {
				continue;
			}
			st64 off = num_symbols * COFF_SYMBOL_SIZE;
			if (off > 0 && sym_tbl_off &&
				sym_tbl_off + off + idx < bin->size &&
				sym_tbl_off + off + idx > off) {
				// the name is in the string table, after the symbols
				ut64 name_offset = sym_tbl_off + off + idx;
				size_t name_size = RZ_MIN(sizeof(sections[j].name) - 1, bin->size - name_offset);
				if (!rz_buf_read_offset(buf, &name_offset, sections[j].name, name_size)) {
					name_size = 0;
				}
				sections[j].name[name_size] = '\0';
			}
		} else {
			memcpy(sections[j].name, shdr[i].Name, PE_IMAGE_SIZEOF_SHORT_NAME);
			sections[j].name[PE_IMAGE_SIZEOF_SHORT_NAME] = '\0';
		}
		sections[j].vaddr = shdr[i].VirtualAddress;
		sections[j].size = shdr[i].SizeOfRawData;
		if (shdr[i].Misc.VirtualSize) {
			sections[j].vsize = shdr[i].Misc.VirtualSize;
		} else {
			sections[j].vsize = shdr[i].SizeOfRawData;
		}
		sections[j].paddr = shdr[i].PointerToRawData;
		sections[j].flags = shdr[i].Characteristics;
		if (bin->optional_header) {
			ut32 sa = bin->optional_header->SectionAlignment;
			if (sa) {
				ut64 diff = sections[j].vsize % sa;
				if (diff) {
					sections[j].vsize += sa - diff;
				}
				if (sections[j].vaddr % sa) {
					RZ_LOG_INFO("section %s not aligned to SectionAlignment.\n",
						sections[j].name);
				}
			}
			const ut32 fa = bin->optional_header->FileAlignment;
			if (fa) {
				const ut64 diff = sections[j].paddr % fa;
				if (diff) {
					RZ_LOG_INFO("section %s not aligned to FileAlignment.\n", sections[j].name);
					sections[j].paddr -= diff;
					sections[j].size += diff;
				}
			}
		}
		sections[j].perm = shdr[i].Characteristics;
		sections[j].last = 0;
		j++;
	}
	sections[j].last = 1;
	if (pe_is_memdump_layout(bin, buf, sections)) {
		bin->is_memdump = true;
		pe_apply_memdump_sections(bin, sections);
		RZ_LOG_INFO("pe: detected virtual-mapped memory dump layout\n");
	}
	return sections;
}

RZ_IPI bool PE_(bin_pe_init_sections)(RZ_NONNULL PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf) {
	bin->num_sections = bin->nt_headers->file_header.NumberOfSections;
	if (bin->num_sections < 1) {
		return true;
	}
	ut64 sections_size = sizeof(PE_(image_section_header)) * bin->num_sections;
	if (!(bin->section_header = malloc(sections_size))) {
		rz_sys_perror("malloc (section header)");
		goto out_error;
	}
	bin->section_header_offset = bin->nt_header_offset + PE_NT_SIGNATURE_FIELD_SIZE + PE_IMAGE_SIZEOF_FILE_HEADER +
		bin->nt_headers->file_header.SizeOfOptionalHeader;
	int valid_sections = 0;
	for (size_t i = 0; i < bin->num_sections; i++) {
		ut64 offset = bin->section_header_offset + i * PE_IMAGE_SIZEOF_SECTION_HEADER;
		if (PE_(read_image_section_header)(buf, &offset, bin->section_header + valid_sections)) {
			valid_sections++;
		} else {
			RZ_LOG_WARN("pe: cannot read the section header at 0x%" PFMT64x "\n", bin->section_header_offset + i * PE_IMAGE_SIZEOF_SECTION_HEADER);
		}
	}
	bin->num_sections = valid_sections;
	/*
	 * Each symbol table entry includes a name, storage class, type, value and section number.Short names (8 characters or fewer) are stored directly in the symbol table;
	 * longer names are stored as an paddr into the string table at the end of the COFF object.
	 *
	 * ================================================================
	 * COFF SYMBOL TABLE RECORDS (18 BYTES)
	 * ================================================================
	 * record
	 * paddr
	 *
	 * struct symrec {
	 * 	union {
	 * 		char string[8]; // short name
	 * 		struct {
	 * 			ut32 seros;
	 * 			ut32 stridx;
	 * 		} stridx;
	 * 	} name;
	 * 	ut32 value;
	 * 	ut16 secnum;
	 * 	ut16 symtype;
	 * 	ut8 symclass;
	 * 	ut8 numaux;
	 * }
	 * ------------------------------------------------------ -
	 * 0 | 8 - char symbol name |
	 * | or 32 - bit zeroes followed by 32 - bit |
	 * | index into string table |
	 * ------------------------------------------------------ -
	 * 8 | symbol value |
	 * ------------------------------------------------------ -
	 * 0Ch | section number | symbol type |
	 * ------------------------------------------------------ -
	 * 10h | sym class | num aux |
	 * -------------------------- -
	 * 12h
	 */

	return true;
out_error:
	bin->num_sections = 0;
	return false;
}
