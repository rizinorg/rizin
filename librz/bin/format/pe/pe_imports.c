// SPDX-FileCopyrightText: 2008-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2008-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008-2019 inisider <inisider@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include "pe.h"

/**
 * \brief Reads an import descriptor
 * \param b The buffer
 * \param offset The offset of the descriptor, moved past it
 * \param import_dir The descriptor to fill
 * \return true on success, false when the buffer ends before the descriptor
 */
RZ_IPI bool PE_(read_image_import_directory)(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT PE_(image_import_directory) * import_dir) {
	rz_return_val_if_fail(b && offset && import_dir, false);
	return rz_buf_read_le32_offset(b, offset, &import_dir->Characteristics) &&
		rz_buf_read_le32_offset(b, offset, &import_dir->TimeDateStamp) &&
		rz_buf_read_le32_offset(b, offset, &import_dir->ForwarderChain) &&
		rz_buf_read_le32_offset(b, offset, &import_dir->Name) &&
		rz_buf_read_le32_offset(b, offset, &import_dir->FirstThunk);
}

/**
 * \brief Reads a delay import descriptor
 * \param b The buffer
 * \param offset The offset of the descriptor, moved past it
 * \param directory The descriptor to fill
 * \return true on success, false when the buffer ends before the descriptor
 */
RZ_IPI bool PE_(read_image_delay_import_directory)(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT PE_(image_delay_import_directory) * directory) {
	rz_return_val_if_fail(b && offset && directory, false);
	return rz_buf_read_le32_offset(b, offset, &directory->Attributes) &&
		rz_buf_read_le32_offset(b, offset, &directory->Name) &&
		rz_buf_read_le32_offset(b, offset, &directory->ModulePlugin) &&
		rz_buf_read_le32_offset(b, offset, &directory->DelayImportAddressTable) &&
		rz_buf_read_le32_offset(b, offset, &directory->DelayImportNameTable) &&
		rz_buf_read_le32_offset(b, offset, &directory->BoundDelayImportTable) &&
		rz_buf_read_le32_offset(b, offset, &directory->UnloadDelayImportTable) &&
		rz_buf_read_le32_offset(b, offset, &directory->TimeStamp);
}

/**
 * \brief Returns whether an import descriptor is the empty one that ends the directory
 */
static bool import_directory_is_empty(RZ_NONNULL const PE_(image_import_directory) * dir) {
	return !dir->FirstThunk && !dir->Name && !dir->TimeDateStamp && !dir->Characteristics && !dir->ForwarderChain;
}

/**
 * \brief Finds the name of an import by its ordinal in the sdb of its library
 * \param db The sdb of the library
 * \param ordinal The ordinal of the import
 * \return The name, or NULL when the sdb does not know the ordinal
 */
static RZ_OWN char *resolve_module_ordinal(RZ_NONNULL Sdb *db, ut32 ordinal) {
	char tmpbuf[32];
	char *name = sdb_get(db, rz_strf(tmpbuf, "%" PFMT32u, ordinal));
	if (RZ_STR_ISEMPTY(name)) {
		free(name);
		return NULL;
	}
	return name;
}

/**
 * \brief Reads the imports of a library from its lookup table
 * \param sys_path The rizin paths, to find the sdb files of the libraries
 * \param bin The PE object
 * \param buf The buffer
 * \param importp The array of imports, reallocated with the new imports
 * \param nimp The number of imports in the array, increased by the new imports
 * \param dll_name The name of the library
 * \param OriginalFirstThunk The RVA of the import lookup table
 * \param FirstThunk The RVA of the import address table, used when there is no lookup table
 * \return The number of imports read, 0 when there are none or on failure
 */
static size_t parse_library_imports(RZ_BORROW RZ_NONNULL RzPath *sys_path,
	RZ_NONNULL const PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf,
	RZ_NONNULL RZ_INOUT struct pe_import_t **importp, RZ_NONNULL RZ_INOUT size_t *nimp,
	RZ_NULLABLE const char *dll_name,
	PE_DWord OriginalFirstThunk,
	PE_DWord FirstThunk,
	bool is_delay) {
	rz_return_val_if_fail(sys_path && bin && importp && nimp, 0);
	char import_name[PE_NAME_LENGTH + 1];
	char name[PE_NAME_LENGTH + 1];
	PE_Word import_hint = 0;
	PE_Word import_ordinal = 0;
	PE_DWord import_table = 0;
	size_t i = 0;
	Sdb *db = NULL;
	char *sdb_module = NULL;
	char *symname = NULL;
	char *filename = NULL;
	char *symdllname = NULL;

	if (!dll_name || !*dll_name || *dll_name == '0') {
		return 0;
	}

	ut64 off = PE_(bin_pe_rva_to_paddr)(bin, OriginalFirstThunk);
	if (!off && !(off = PE_(bin_pe_rva_to_paddr)(bin, FirstThunk))) {
		return 0;
	}
	ut64 thunk_offset = off;
	do {
		if (import_ordinal >= UT16_MAX || thunk_offset > bin->size) {
			break;
		}
		if (!RZ_BUF_READ_PE_DWORD_OFFSET(buf, &thunk_offset, &import_table)) {
			RZ_LOG_INFO("pe: cannot read the import lookup table\n");
			goto error;
		}
		if (!import_table) {
			break;
		}
		if (import_table & ILT_MASK1) {
			import_ordinal = import_table & ILT_MASK2;
			import_hint = 0;
			snprintf(import_name, PE_NAME_LENGTH, "Ordinal_%" PFMT32u, (ut32)import_ordinal);
			free(symdllname);
			strncpy(name, dll_name, sizeof(name) - 1);
			name[sizeof(name) - 1] = 0;
			symdllname = rz_str_dup(name);

			// remove the trailling ".dll"
			size_t len = rz_str_nlen(symdllname, PE_NAME_LENGTH);
			rz_str_case(symdllname, 0);
			len = len < 4 ? 0 : len - 4;
			symdllname[len] = 0;

			if (!sdb_module || strcmp(symdllname, sdb_module)) {
				sdb_free(db);
				db = NULL;
				free(sdb_module);
				sdb_module = rz_str_dup(symdllname);
				filename = rz_str_newf("%s.sdb", symdllname);
				if (filename && rz_file_exists(filename)) {
					db = sdb_new(NULL, filename, 0);
				} else {
					free(filename);
					char *formats_dir = rz_path_system(sys_path, RZ_SDB_FORMAT);
					if (!formats_dir) {
						goto error;
					}
					filename = rz_str_newf(RZ_JOIN_3_PATHS("%s", "dll", "%s.sdb"), formats_dir, symdllname);
					free(formats_dir);
					if (rz_file_exists(filename)) {
						db = sdb_new(NULL, filename, 0);
					}
				}
			}
			if (db) {
				symname = resolve_module_ordinal(db, import_ordinal);
				if (symname) {
					snprintf(import_name, PE_NAME_LENGTH, "%s", symname);
					RZ_FREE(symname);
				}
			} else {
				RZ_LOG_INFO("pe: cannot find %s\n", filename);
			}
			RZ_FREE(filename);
		} else {
			import_ordinal++;
			ut64 hint_offset = PE_(bin_pe_rva_to_paddr)(bin, import_table);
			if (hint_offset > bin->size || (hint_offset + sizeof(PE_Word)) > bin->size) {
				RZ_LOG_INFO("pe: the import name is after the end of the file\n");
				goto error;
			}
			if (!rz_buf_read_le16_offset(buf, &hint_offset, &import_hint)) {
				RZ_LOG_INFO("pe: cannot read the import hint at 0x%08" PFMT64x "\n", hint_offset);
				goto error;
			}
			char *hint_name = hint_offset < bin->size ? rz_buf_get_nstring(buf, hint_offset, PE_NAME_LENGTH, false) : NULL;
			if (!hint_name) {
				RZ_LOG_INFO("pe: cannot read the import name\n");
				goto error;
			}
			if (!*hint_name) {
				free(hint_name);
				break;
			}
			size_t len = snprintf(import_name, sizeof(import_name), "%s", hint_name);
			free(hint_name);
			if (len >= sizeof(import_name)) {
				RZ_LOG_WARN("pe: import name '%s' has been truncated\n", import_name);
			}
		}
		struct pe_import_t *new_importp = realloc(*importp, (*nimp + 1) * sizeof(struct pe_import_t));
		if (!new_importp) {
			goto error;
		}
		*importp = new_importp;
		struct pe_import_t *import = &(*importp)[*nimp];
		pe_copy_name(import->name, import_name, sizeof(import_name));
		pe_copy_name(import->libname, dll_name, PE_NAME_LENGTH);
		import->vaddr = PE_(bin_pe_rva_to_va)(bin, FirstThunk + i * sizeof(PE_DWord));
		import->paddr = PE_(bin_pe_rva_to_paddr)(bin, FirstThunk) + i * sizeof(PE_DWord);
		import->hint = import_hint;
		import->ordinal = import_ordinal;
		import->is_ordinal = (import_table & ILT_MASK1) != 0;
		import->is_delay = is_delay;
		import->last = 0;
		(*nimp)++;
		i++;
	} while (import_table);

	sdb_free(db);
	free(symdllname);
	free(sdb_module);
	return i;

error:
	sdb_free(db);
	free(symdllname);
	free(sdb_module);
	return 0;
}

/**
 * \brief Reads the imports of the import directory and of the delay import directory
 * \param bin The PE object
 * \param buf The buffer
 * \return The imports, ended by one whose `last` is set, or NULL when there are none
 */
static RZ_OWN struct pe_import_t *read_imports(RZ_NONNULL const PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf) {
	struct pe_import_t *imports = NULL;
	size_t nimp = 0;

	if (bin->import_directory_offset >= bin->size ||
		bin->import_directory_offset + PE_IMAGE_SIZEOF_IMPORT_DIRECTORY > bin->size) {
		return NULL;
	}

	RzPath *sys_path = rz_path_new();
	if (!sys_path) {
		return NULL;
	}

	ut64 offset = bin->import_directory_offset;
	if (offset && bin->import_directory_size) {
		const ut64 end = bin->import_directory_offset + bin->import_directory_size;
		while (offset + PE_IMAGE_SIZEOF_IMPORT_DIRECTORY <= end) {
			PE_(image_import_directory)
			dir;
			if (!PE_(read_image_import_directory)(buf, &offset, &dir) || import_directory_is_empty(&dir)) {
				break;
			}
			ut64 dll_name_offset = PE_(bin_pe_rva_to_paddr)(bin, dir.Name);
			char *dll_name = dll_name_offset < bin->size ? rz_buf_get_nstring(buf, dll_name_offset, PE_NAME_LENGTH, false) : NULL;
			if (!dll_name) {
				goto beach;
			}
			size_t count = parse_library_imports(sys_path, bin, buf, &imports, &nimp, dll_name, dir.Characteristics, dir.FirstThunk, false);
			free(dll_name);
			if (!count) {
				break;
			}
		}
	}

	offset = bin->delay_import_directory_offset;
	if (offset && offset < bin->size) {
		ut64 image_base = PE_(bin_pe_get_image_base)(bin);
		while (true) {
			PE_(image_delay_import_directory)
			dir;
			if (!PE_(read_image_delay_import_directory)(buf, &offset, &dir) ||
				!dir.Name || !dir.DelayImportAddressTable) {
				break;
			}
			// without attributes, the addresses are virtual addresses instead of RVAs
			ut64 dll_name_offset = PE_(bin_pe_rva_to_paddr)(bin, dir.Attributes ? dir.Name : dir.Name - image_base);
			PE_DWord name_table = dir.Attributes ? dir.DelayImportNameTable : dir.DelayImportNameTable - image_base;
			if (dll_name_offset > bin->size || dll_name_offset + PE_NAME_LENGTH > bin->size) {
				break;
			}
			char *dll_name = rz_buf_get_nstring(buf, dll_name_offset, PE_NAME_LENGTH, false);
			if (!dll_name) {
				break;
			}
			size_t count = parse_library_imports(sys_path, bin, buf, &imports, &nimp, dll_name, name_table, dir.DelayImportAddressTable, true);
			free(dll_name);
			if (!count) {
				break;
			}
		}
	}

beach:
	rz_path_free(sys_path);
	if (!nimp) {
		free(imports);
		return NULL;
	}
	struct pe_import_t *imps = realloc(imports, (nimp + 1) * sizeof(struct pe_import_t));
	if (!imps) {
		free(imports);
		return NULL;
	}
	imps[nimp].last = 1;
	return imps;
}

/**
 * \brief Reads the imports of the file into the object
 * \param bin The PE object
 * \param buf The buffer
 */
RZ_IPI void PE_(bin_pe_parse_imports)(RZ_NONNULL PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf) {
	rz_return_if_fail(bin && buf);
	bin->imports = read_imports(bin, buf);
}

/**
 * \brief Returns the imports of the file
 * \param bin The PE object
 * \return The imports, ended by one whose `last` is set, or NULL when there are none
 */
RZ_BORROW const struct pe_import_t *PE_(bin_pe_get_imports)(RZ_NONNULL const PeObj *bin) {
	rz_return_val_if_fail(bin, NULL);
	return bin->imports;
}

/**
 * \brief Computes the PE import hash (imphash) of the file
 * \param bin The PE object
 * \return Newly allocated lowercase MD5 hex string, or NULL when there are no non-delay imports
 */
RZ_IPI RZ_OWN char *PE_(bin_pe_compute_imphash)(RZ_NONNULL const PeObj *bin) {
	rz_return_val_if_fail(bin && bin->hash, NULL);
	return rz_bin_pe_compute_imphash(bin->hash, bin->imports);
}

/**
 * \brief Finds the import directory and the delay import directory in the file
 * \param bin The PE object, with its headers and sections
 * \return true on success, false on invalid arguments
 *
 * The loader ignores the size of the import directory and reads the descriptors up to
 * the empty one, so when the size is 0 or goes past the end of the file, the descriptors
 * are read up to the end of the file. The data directories are left as in the file.
 */
RZ_IPI bool PE_(bin_pe_init_imports)(RZ_NONNULL PeObj *bin) {
	rz_return_val_if_fail(bin && bin->data_directory, false);
	const PE_(image_data_directory) *import_dir = &bin->data_directory[PE_IMAGE_DIRECTORY_ENTRY_IMPORT];
	const PE_(image_data_directory) *delay_import_dir = &bin->data_directory[PE_IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT];

	ut64 import_offset = PE_(bin_pe_rva_to_paddr)(bin, import_dir->VirtualAddress);
	if (import_offset && import_offset < bin->size) {
		ut64 max_size = bin->size - import_offset;
		ut64 size = import_dir->Size;
		if (size > max_size) {
			RZ_LOG_INFO("pe: invalid import directory size: 0x%" PFMT64x " is now 0x%" PFMT64x "\n", size, max_size);
		}
		bin->import_directory_offset = import_offset;
		bin->import_directory_size = !size || size > max_size ? max_size : size;
	}

	ut64 delay_import_offset = PE_(bin_pe_rva_to_paddr)(bin, delay_import_dir->VirtualAddress);
	if (delay_import_offset && delay_import_offset < bin->size) {
		bin->delay_import_directory_offset = delay_import_offset;
	}
	return true;
}
