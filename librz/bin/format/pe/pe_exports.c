// SPDX-FileCopyrightText: 2008-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2008-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008-2019 inisider <inisider@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include "pe.h"

#define PE_MAX_EXPORTS 0xffff ///< limit of the functions and of the names, whose ordinals have 16 bits

typedef struct {
	char shortname[8];
	ut32 value;
	ut16 secnum;
	ut16 symtype;
	ut8 symclass;
	ut8 numaux;
} SymbolRecord;

/**
 * \brief Reads a record of the COFF symbol table
 * \param b The buffer
 * \param offset The offset of the record, moved past it
 * \param record The record to fill
 * \return true on success, false when the buffer ends before the record
 */
static bool read_symbol_record(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT SymbolRecord *record) {
	return rz_buf_read_offset(b, offset, (ut8 *)record->shortname, sizeof(record->shortname)) &&
		rz_buf_read_le32_offset(b, offset, &record->value) &&
		rz_buf_read_le16_offset(b, offset, &record->secnum) &&
		rz_buf_read_le16_offset(b, offset, &record->symtype) &&
		rz_buf_read8_offset(b, offset, &record->symclass) &&
		rz_buf_read8_offset(b, offset, &record->numaux);
}

/**
 * \brief Adds the functions of the .text section of the COFF symbol table to the exports
 * \param bin The PE object
 * \param buf The buffer
 * \param exports The exports, reallocated with the symbols after them; can be NULL
 * \param nexports The number of exports, without the last one that ends them
 * \return The exports, or NULL when there is no symbol table or on failure, in which
 *         case exports is untouched
 */
static RZ_OWN struct pe_export_t *parse_symbol_table(RZ_NONNULL const PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf, RZ_NULLABLE RZ_OWN struct pe_export_t *exports, size_t nexports) {
	if (!bin->nt_headers) {
		return NULL;
	}
	const ut64 sym_tbl_off = bin->nt_headers->file_header.PointerToSymbolTable;
	const ut64 num = bin->nt_headers->file_header.NumberOfSymbols;
	const ut64 sym_tbl_size = num * COFF_SYMBOL_SIZE;
	if (!sym_tbl_off || !sym_tbl_size || sym_tbl_off >= bin->size || sym_tbl_size > bin->size) {
		return NULL;
	}
	const ut64 max_records = RZ_MIN(num, (bin->size - sym_tbl_off) / COFF_SYMBOL_SIZE);
	if (!max_records) {
		return NULL;
	}
	const size_t max_alloc = SIZE_MAX / sizeof(struct pe_export_t);
	const size_t init_extra = (size_t)RZ_MIN(max_records, (ut64)64);
	if (nexports >= max_alloc - 1 || init_extra > max_alloc - 1 - nexports) {
		return NULL;
	}
	size_t cap = nexports + init_extra + 1;
	struct pe_export_t *new_exports = realloc(exports, cap * sizeof(struct pe_export_t));
	if (!new_exports) {
		return NULL;
	}
	exports = new_exports;
	const ut64 desired_max = (ut64)nexports + max_records + 1;
	const size_t max_cap = desired_max < (ut64)max_alloc ? (size_t)desired_max : max_alloc;

	ut64 text_off = 0;
	ut64 text_rva = 0;
	ut32 textn = 0;
	for (ut32 i = 0; i < bin->num_sections; i++) {
		// XXX search by section with +x permission since the section can be left blank
		if (!strcmp((char *)bin->sections[i].name, ".text")) {
			text_rva = bin->sections[i].vaddr;
			text_off = bin->sections[i].paddr;
			textn = i + 1;
		}
	}

	const ut64 str_tbl_off = sym_tbl_off + sym_tbl_size;
	ut64 str_tbl_limit = 0;
	if (str_tbl_off <= bin->size && bin->size - str_tbl_off >= 4) {
		ut32 str_tbl_size = 0;
		if (rz_buf_read_le32_at(buf, str_tbl_off, &str_tbl_size) && str_tbl_size >= 4) {
			str_tbl_limit = RZ_MIN((ut64)str_tbl_size, bin->size - str_tbl_off);
		}
	}
	size_t symctr = 0;
	ut64 offset = sym_tbl_off;
	for (ut64 i = 0; i < max_records; i++) {
		SymbolRecord sr;
		if (!read_symbol_record(buf, &offset, &sr)) {
			break;
		}
		if (sr.numaux) {
			ut64 aux = RZ_MIN((ut64)sr.numaux, max_records - 1 - i);
			offset += aux * COFF_SYMBOL_SIZE;
			i += aux;
		}
		if (sr.secnum != textn || sr.symtype != 32) {
			continue;
		}
		if (nexports + symctr + 1 >= cap) {
			if (cap >= max_cap) {
				break;
			}
			size_t next_cap = (cap <= max_cap / 2) ? (cap * 2) : max_cap;
			if (next_cap <= nexports + symctr + 1) {
				break;
			}
			struct pe_export_t *grown = realloc(exports, next_cap * sizeof(struct pe_export_t));
			if (!grown) {
				break;
			}
			exports = grown;
			cap = next_cap;
		}
		struct pe_export_t *e = &exports[nexports + symctr];
		if (rz_read_le32((const ut8 *)sr.shortname) != 0) {
			// the name has 8 bytes at most and ends with a null byte only when it is shorter
			e->name = rz_str_ndup(sr.shortname, sizeof(sr.shortname));
		} else {
			// the name is in the string table, which follows the symbol table
			ut32 index = rz_read_le32((const ut8 *)sr.shortname + 4);
			char *name = NULL;
			if (index >= 4 && index < str_tbl_limit) {
				size_t max_len = (size_t)RZ_MIN((ut64)PE_MAX_SYMBOL_NAME_LEN, str_tbl_limit - index);
				name = rz_buf_get_nstring(buf, str_tbl_off + index, max_len, false);
			}
			e->name = name ? name : rz_str_newf("unk_%" PFMTSZu, symctr);
		}
		if (!e->name) {
			break;
		}
		e->libname[0] = '\0';
		e->vaddr = PE_(bin_pe_rva_to_va)(bin, text_rva + sr.value);
		e->paddr = text_off + sr.value;
		e->ordinal = symctr;
		e->forwarder[0] = '\0';
		e->last = 0;
		symctr++;
	}
	exports[nexports + symctr].name = NULL;
	exports[nexports + symctr].last = 1;
	struct pe_export_t *shrunk = realloc(exports, (nexports + symctr + 1) * sizeof(struct pe_export_t));
	if (shrunk) {
		exports = shrunk;
	}
	return exports;
}

/**
 * \brief Reads the export directory
 * \param b The buffer
 * \param offset The offset of the directory, moved past it
 * \param export_dir The directory to fill
 * \return true on success, false when the buffer ends before the directory
 */
static bool read_image_export_directory(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT PE_(image_export_directory) * export_dir) {
	return rz_buf_read_le32_offset(b, offset, &export_dir->Characteristics) &&
		rz_buf_read_le32_offset(b, offset, &export_dir->TimeDateStamp) &&
		rz_buf_read_le16_offset(b, offset, &export_dir->MajorVersion) &&
		rz_buf_read_le16_offset(b, offset, &export_dir->MinorVersion) &&
		rz_buf_read_le32_offset(b, offset, &export_dir->Name) &&
		rz_buf_read_le32_offset(b, offset, &export_dir->Base) &&
		rz_buf_read_le32_offset(b, offset, &export_dir->NumberOfFunctions) &&
		rz_buf_read_le32_offset(b, offset, &export_dir->NumberOfNames) &&
		rz_buf_read_le32_offset(b, offset, &export_dir->AddressOfFunctions) &&
		rz_buf_read_le32_offset(b, offset, &export_dir->AddressOfNames) &&
		rz_buf_read_le32_offset(b, offset, &export_dir->AddressOfOrdinals);
}

/**
 * \brief Reads the export directory, which DLLs have
 * \param bin The PE object
 * \param buf The buffer
 * \return true when the file has an export directory, false otherwise
 */
RZ_IPI bool PE_(bin_pe_init_exports)(RZ_NONNULL PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf) {
	rz_return_val_if_fail(bin && bin->data_directory, false);
	const PE_(image_data_directory) *data_dir_export = &bin->data_directory[PE_IMAGE_DIRECTORY_ENTRY_EXPORT];
	ut64 offset = PE_(bin_pe_rva_to_paddr)(bin, data_dir_export->VirtualAddress);
	if (!offset) {
		return false;
	}
	bin->export_directory = RZ_NEW0(PE_(image_export_directory));
	if (!bin->export_directory) {
		return false;
	}
	if (!read_image_export_directory(buf, &offset, bin->export_directory)) {
		RZ_LOG_INFO("pe: cannot read the export directory\n");
		RZ_FREE(bin->export_directory);
		return false;
	}
	return true;
}

/**
 * \brief Reads the exports of the export directory and the functions of the COFF symbol table
 * \param bin The PE object
 * \param buf The buffer
 * \return The exports, ended by one whose `last` is set, or NULL when there are none
 */
static RZ_OWN struct pe_export_t *read_exports(RZ_NONNULL const PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf) {
	if (!bin->data_directory) {
		return NULL;
	}
	const PE_(image_data_directory) *data_dir_export = &bin->data_directory[PE_IMAGE_DIRECTORY_ENTRY_EXPORT];
	const PE_VWord export_dir_rva = data_dir_export->VirtualAddress;
	const PE_VWord export_dir_size = data_dir_export->Size;
	const PE_(image_export_directory) *dir = bin->export_directory;
	struct pe_export_t *exports = NULL;
	PE_VWord *func_rvas = NULL;
	PE_Word *ordinals = NULL;
	char *dll_name = NULL;
	size_t nexports = 0;
	if (dir) {
		// pe_export_t is more than 768 bytes, so the counts are limited to avoid huge
		// allocations on broken files
		if (dir->NumberOfFunctions >= PE_MAX_EXPORTS || dir->NumberOfNames > PE_MAX_EXPORTS) {
			RZ_LOG_INFO("pe: too many exports\n");
			return NULL;
		}
		ordinals = RZ_NEWS(PE_Word, RZ_MAX(dir->NumberOfNames, 1));
		func_rvas = RZ_NEWS(PE_VWord, RZ_MAX(dir->NumberOfFunctions, 1));
		if (!ordinals || !func_rvas) {
			goto beach;
		}
		exports = RZ_NEWS0(struct pe_export_t, dir->NumberOfFunctions + 1);
		if (!exports) {
			goto beach;
		}
		exports[0].last = 1;
		ut64 dll_name_offset = PE_(bin_pe_rva_to_paddr)(bin, dir->Name);
		dll_name = dll_name_offset < bin->size ? rz_buf_get_nstring(buf, dll_name_offset, PE_NAME_LENGTH, false) : NULL;
		if (!dll_name) {
			// the exports are read even without the name of the library
			RZ_LOG_INFO("pe: cannot read the name of the library of the exports\n");
		}
		const ut64 names_paddr = PE_(bin_pe_rva_to_paddr)(bin, dir->AddressOfNames);
		ut64 offset = PE_(bin_pe_rva_to_paddr)(bin, dir->AddressOfOrdinals);
		if (!rz_buf_read_ble16_array_offset(buf, &offset, ordinals, dir->NumberOfNames, bin->big_endian)) {
			goto beach;
		}
		offset = PE_(bin_pe_rva_to_paddr)(bin, dir->AddressOfFunctions);
		if (!rz_buf_read_ble32_array_offset(buf, &offset, func_rvas, dir->NumberOfFunctions, bin->big_endian)) {
			goto beach;
		}
		for (ut32 i = 0; i < dir->NumberOfFunctions; i++) {
			const PE_VWord function_rva = func_rvas[i];
			PE_Word function_ordinal = i;
			char *function_name = NULL;
			// the export has a name when its index is in AddressOfOrdinals
			for (ut32 n = 0; n < dir->NumberOfNames; n++) {
				if (ordinals[n] != i) {
					continue;
				}
				ut64 name_rva_offset = names_paddr + (ut64)n * sizeof(PE_VWord);
				PE_VWord name_rva = 0;
				if (!rz_buf_read_le32_offset(buf, &name_rva_offset, &name_rva)) {
					goto beach;
				}
				if (!name_rva) {
					break;
				}
				ut64 name_offset = PE_(bin_pe_rva_to_paddr)(bin, name_rva);
				function_name = name_offset < bin->size ? rz_buf_get_nstring(buf, name_offset, PE_MAX_SYMBOL_NAME_LEN, false) : NULL;
				if (!function_name) {
					RZ_LOG_INFO("pe: cannot read the name of the export %" PFMT32u "\n", i);
					exports[i].last = 1;
					goto end;
				}
				break;
			}
			if (!function_name) {
				function_name = rz_str_newf("Ordinal_%" PFMT32u, i + dir->Base);
				if (!function_name) {
					goto beach;
				}
			}
			// the RVA of a forwarder points to the name of the forwarded function, in the export directory
			char *forwarder_name = NULL;
			if (function_rva >= export_dir_rva && function_rva < (ut64)export_dir_rva + export_dir_size) {
				ut64 forwarder_offset = PE_(bin_pe_rva_to_paddr)(bin, function_rva);
				forwarder_name = forwarder_offset < bin->size ? rz_buf_get_nstring(buf, forwarder_offset, PE_NAME_LENGTH, false) : NULL;
				if (!forwarder_name) {
					free(function_name);
					exports[i].last = 1;
					goto end;
				}
			}
			exports[i].vaddr = PE_(bin_pe_rva_to_va)(bin, function_rva);
			exports[i].paddr = PE_(bin_pe_rva_to_paddr)(bin, function_rva);
			exports[i].ordinal = function_ordinal + dir->Base;
			pe_copy_name(exports[i].forwarder, forwarder_name ? forwarder_name : "NONE", PE_NAME_LENGTH);
			exports[i].name = function_name;
			pe_copy_name(exports[i].libname, dll_name ? dll_name : "", PE_NAME_LENGTH);
			exports[i].last = 0;
			exports[i + 1].last = 1;
			free(forwarder_name);
		}
		nexports = dir->NumberOfFunctions;
		RZ_FREE(ordinals);
		RZ_FREE(func_rvas);
		RZ_FREE(dll_name);
	}
	struct pe_export_t *exp = parse_symbol_table(bin, buf, exports, nexports);
	if (exp) {
		exports = exp;
	}
	return exports;

end:
	free(ordinals);
	free(func_rvas);
	free(dll_name);
	return exports;

beach:
	PE_(bin_pe_free_exports)(exports);
	free(ordinals);
	free(func_rvas);
	free(dll_name);
	return NULL;
}

/**
 * \brief Frees the exports array and the heap-allocated name of each entry
 * \param exports The exports array, ended by one whose `last` is set; can be NULL
 */
RZ_IPI void PE_(bin_pe_free_exports)(RZ_NULLABLE RZ_OWN struct pe_export_t *exports) {
	if (!exports) {
		return;
	}
	for (size_t i = 0; !exports[i].last; i++) {
		free(exports[i].name);
	}
	free(exports);
}

/**
 * \brief Reads the exports of the file into the object
 * \param bin The PE object, with its export directory
 * \param buf The buffer
 */
RZ_IPI void PE_(bin_pe_parse_exports)(RZ_NONNULL PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf) {
	rz_return_if_fail(bin && buf);
	PE_(bin_pe_free_exports)(bin->exports);
	bin->exports = read_exports(bin, buf);
}

/**
 * \brief Returns the exports of the file
 * \param bin The PE object
 * \return The exports, ended by one whose `last` is set, or NULL when there are none
 */
RZ_BORROW const struct pe_export_t *PE_(bin_pe_get_exports)(RZ_NONNULL const PeObj *bin) {
	rz_return_val_if_fail(bin, NULL);
	return bin->exports;
}
