// SPDX-FileCopyrightText: 2016-2018 Davis
// SPDX-FileCopyrightText: 2016-2018 Alex Kornitzer <alex.kornitzer@countercept.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include <rz_list.h>

#include "mdmp_pe.h"

/**
 * \brief Adds the TLS callbacks of a module, found at load in its sdb, to the entries
 * \param bin The decoded module
 * \param vec The entries
 */
static void add_tls_callbacks(RZ_NONNULL const struct PE_(obj_t) * bin, RZ_NONNULL RzPVector /*<RzBinAddr *>*/ *vec) {
	char *key;
	ut32 count = 0;
	PE_DWord haddr, paddr, vaddr;
	RzBinAddr *ptr = NULL;
	char tmpbuf[64];

	do {
		key = rz_strf(tmpbuf, "pe.tls_callback%" PFMT32u "_paddr", count);
		paddr = sdb_num_get(bin->kv, key);
		if (!paddr) {
			break;
		}

		key = rz_strf(tmpbuf, "pe.tls_callback%" PFMT32u "_vaddr", count);
		vaddr = sdb_num_get(bin->kv, key);
		if (!vaddr) {
			break;
		}

		key = rz_strf(tmpbuf, "pe.tls_callback%" PFMT32u "_haddr", count);
		haddr = sdb_num_get(bin->kv, key);
		if (!haddr) {
			break;
		}
		if ((ptr = RZ_NEW0(RzBinAddr))) {
			ptr->paddr = paddr;
			ptr->vaddr = vaddr;
			ptr->hpaddr = haddr;
			ptr->type = RZ_BIN_ENTRY_TYPE_TLS;
			rz_pvector_push(vec, ptr);
		}
		count++;
	} while (vaddr);
}

/**
 * \brief Returns the entry point and the TLS callbacks of a module, at its address in the dump
 * \param pe_bin The module
 * \return The entries, or NULL when the module has no entry point
 */
RZ_IPI RZ_OWN RzPVector /*<RzBinAddr *>*/ *PE_(mdmp_pe_get_entrypoint)(RZ_NONNULL const struct PE_(mdmp_pe_bin) * pe_bin) {
	rz_return_val_if_fail(pe_bin, NULL);
	ut64 offset;
	const struct pe_addr_t *entry = NULL;
	RzBinAddr *ptr = NULL;
	RzPVector *ret;

	if (!(entry = PE_(bin_pe_get_entrypoint)(pe_bin->bin))) {
		return NULL;
	}
	if (!(ret = rz_pvector_new(NULL))) {
		return NULL;
	}

	if ((ptr = RZ_NEW0(RzBinAddr))) {
		offset = entry->vaddr;
		if (offset > pe_bin->vaddr) {
			offset -= pe_bin->vaddr;
		}
		ptr->paddr = offset + pe_bin->paddr;
		ptr->vaddr = offset + pe_bin->vaddr;
		ptr->hpaddr = pe_bin->paddr + entry->haddr;
		ptr->type = RZ_BIN_ENTRY_TYPE_PROGRAM;

		rz_pvector_push(ret, ptr);
	}

	add_tls_callbacks(pe_bin->bin, ret);

	return ret;
}

/**
 * \brief Cuts the name of an import at its first character that is not printable
 * \param n The name, at most PE_NAME_LENGTH characters; can be NULL
 */
static void filter_import(RZ_NULLABLE char *n) {
	for (size_t i = 0; n && i < PE_NAME_LENGTH && n[i]; i++) {
		if (!IS_PRINTABLE(n[i])) {
			n[i] = 0;
			break;
		}
	}
}

/**
 * \brief Returns the imports of a module
 * \param pe_bin The module
 * \return The imports, or NULL when the module has none
 */
RZ_IPI RZ_OWN RzPVector /*<RzBinImport *>*/ *PE_(mdmp_pe_get_imports)(RZ_NONNULL const struct PE_(mdmp_pe_bin) * pe_bin) {
	rz_return_val_if_fail(pe_bin, NULL);
	const struct pe_import_t *imports = PE_(bin_pe_get_imports)(pe_bin->bin);
	if (!imports) {
		return NULL;
	}
	RzPVector *ret = rz_pvector_new(NULL);
	if (!ret) {
		return NULL;
	}
	RzBinImport *ptr = NULL;
	for (size_t i = 0; !imports[i].last; i++) {
		if (!(ptr = RZ_NEW0(RzBinImport))) {
			break;
		}
		ptr->name = rz_str_dup((const char *)imports[i].name);
		filter_import(ptr->name);
		ptr->libname = RZ_STR_ISNOTEMPTY(imports[i].libname) ? rz_str_dup((const char *)imports[i].libname) : NULL;
		ptr->bind = "NONE";
		ptr->type = RZ_BIN_TYPE_FUNC_STR;
		ptr->ordinal = imports[i].ordinal;
		rz_pvector_push(ret, ptr);
	}
	return ret;
}

/**
 * \brief Returns the sections of a module, at their addresses in the dump
 * \param pe_bin The module
 * \return The sections, or NULL when the module has none
 */
RZ_IPI RZ_OWN RzPVector /*<RzBinSection *>*/ *PE_(mdmp_pe_get_sections)(RZ_NONNULL const struct PE_(mdmp_pe_bin) * pe_bin) {
	rz_return_val_if_fail(pe_bin, NULL);
	/* TODO: Vet code, taken verbatim(ish) from bin_pe.c */
	ut64 ba = pe_bin->vaddr; // baddr (arch);
	const struct pe_section_t *sections = NULL;
	RzBinSection *ptr;
	RzPVector *ret;

	if (!(ret = rz_pvector_new(NULL))) {
		return NULL;
	}
	if (!pe_bin->bin || !(sections = pe_bin->bin->sections)) {
		rz_pvector_free(ret);
		return NULL;
	}
	for (size_t i = 0; !sections[i].last; i++) {
		if (!(ptr = RZ_NEW0(RzBinSection))) {
			break;
		}
		if (sections[i].name[0]) {
			ptr->name = rz_str_dup((char *)sections[i].name);
		} else {
			ptr->name = rz_str_dup("");
		}
		ptr->size = sections[i].size;
		if (ptr->size > pe_bin->bin->size) {
			if (sections[i].vsize < pe_bin->bin->size) {
				ptr->size = sections[i].vsize;
			} else {
				// hack give it page size
				ptr->size = 4096;
			}
		}
		ptr->vsize = sections[i].vsize;
		if (!ptr->vsize && ptr->size) {
			ptr->vsize = ptr->size;
		}
		ptr->paddr = sections[i].paddr + pe_bin->paddr;
		ptr->vaddr = sections[i].vaddr + ba;
		ptr->perm = 0;
		if (RZ_BIN_PE_SCN_IS_EXECUTABLE(sections[i].perm)) {
			ptr->perm |= RZ_PERM_X;
		}
		if (RZ_BIN_PE_SCN_IS_WRITABLE(sections[i].perm)) {
			ptr->perm |= RZ_PERM_W;
		}
		if (RZ_BIN_PE_SCN_IS_READABLE(sections[i].perm)) {
			ptr->perm |= RZ_PERM_R;
		}
		if (RZ_BIN_PE_SCN_IS_SHAREABLE(sections[i].perm)) {
			ptr->perm |= RZ_PERM_SHAR;
		}
		if ((ptr->perm & RZ_PERM_R) && !(ptr->perm & RZ_PERM_X) && ptr->size > 0) {
			if (!strncmp(ptr->name, ".rsrc", 5) ||
				!strncmp(ptr->name, ".data", 5) ||
				!strncmp(ptr->name, ".rdata", 6)) {
				ptr->is_data = true;
			}
		}
		rz_pvector_push(ret, ptr);
	}
	return ret;
}

/**
 * \brief Returns the exports and the imports of a module as symbols, at their addresses in the dump
 * \param rbin The RzBin instance, for the pool of the forwarder names
 * \param pe_bin The module
 * \return The symbols
 */
RZ_IPI RZ_OWN RzPVector /*<RzBinSymbol *>*/ *PE_(mdmp_pe_get_symbols)(RZ_NONNULL RzBin *rbin, RZ_NONNULL const struct PE_(mdmp_pe_bin) * pe_bin) {
	rz_return_val_if_fail(rbin && pe_bin, NULL);
	ut64 offset;
	const struct pe_export_t *symbols = NULL;
	const struct pe_import_t *imports = NULL;
	RzBinSymbol *ptr = NULL;
	RzPVector *ret;

	if (!(ret = rz_pvector_new((RzPVectorFree)rz_bin_symbol_free))) {
		return NULL;
	}
	if (!pe_bin->bin) {
		return ret;
	}

	/* TODO: Load symbol table from pdb file */
	if ((symbols = PE_(bin_pe_get_exports)(pe_bin->bin))) {
		for (size_t i = 0; !symbols[i].last; i++) {
			if (!(ptr = RZ_NEW0(RzBinSymbol))) {
				break;
			}
			offset = symbols[i].vaddr;
			if (offset > pe_bin->vaddr) {
				offset -= pe_bin->vaddr;
			}
			ptr->name = rz_str_dup((char *)symbols[i].name);
			ptr->libname = RZ_STR_ISNOTEMPTY(symbols[i].libname) ? rz_str_dup((char *)symbols[i].libname) : NULL;
			ptr->forwarder = rz_str_constpool_get(&rbin->constpool, (char *)symbols[i].forwarder);
			ptr->bind = RZ_BIN_BIND_GLOBAL_STR;
			ptr->type = RZ_BIN_TYPE_FUNC_STR;
			ptr->size = 0;
			ptr->vaddr = offset + pe_bin->vaddr;
			ptr->paddr = symbols[i].paddr + pe_bin->paddr;
			ptr->ordinal = symbols[i].ordinal;

			if (!rz_pvector_push(ret, ptr)) {
				rz_bin_symbol_free(ptr);
				break;
			}
		}
	}
	/* Calling imports is unstable at the moment, I think this is an issue in pe.c */
	if ((imports = PE_(bin_pe_get_imports)(pe_bin->bin))) {
		for (size_t i = 0; !imports[i].last; i++) {
			if (!(ptr = RZ_NEW0(RzBinSymbol))) {
				break;
			}
			offset = imports[i].vaddr;
			if (offset > pe_bin->vaddr) {
				offset -= pe_bin->vaddr;
			}
			ptr->name = rz_str_dup((const char *)imports[i].name);
			ptr->libname = RZ_STR_ISNOTEMPTY(imports[i].libname) ? rz_str_dup((const char *)imports[i].libname) : NULL;
			ptr->is_imported = true;
			ptr->bind = "NONE";
			ptr->type = RZ_BIN_TYPE_FUNC_STR;
			ptr->size = 0;
			ptr->vaddr = offset + pe_bin->vaddr;
			ptr->paddr = imports[i].paddr + pe_bin->paddr;
			ptr->ordinal = imports[i].ordinal;

			if (!rz_pvector_push(ret, ptr)) {
				rz_bin_symbol_free(ptr);
				break;
			}
		}
	}

	return ret;
}
