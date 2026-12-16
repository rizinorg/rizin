// SPDX-FileCopyrightText: 2008-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2008-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008-2019 inisider <inisider@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <rz_types.h>
#include <rz_util.h>
#include <rz_hash.h>
#include "pe.h"
#include <time.h>

PE_DWord PE_(bin_pe_rva_to_paddr)(RZ_NONNULL const PeObj *bin, PE_DWord rva) {
	PE_DWord section_base;
	int i, section_size;
	for (i = 0; i < bin->num_sections; i++) {
		section_base = bin->sections[i].vaddr;
		section_size = bin->sections[i].vsize;
		if (rva >= section_base && rva < section_base + section_size) {
			return bin->sections[i].paddr + (rva - section_base);
		}
	}
	return rva;
}

PE_DWord PE_(bin_pe_rva_to_va)(RZ_NONNULL const PeObj *bin, PE_DWord rva) {
	return PE_(bin_pe_get_image_base)(bin) + rva;
}

PE_DWord PE_(bin_pe_va_to_rva)(RZ_NONNULL const PeObj *bin, PE_DWord va) {
	ut64 imageBase = PE_(bin_pe_get_image_base)(bin);
	if (va < imageBase) {
		return va;
	}
	return va - imageBase;
}

/**
 * \brief Decodes the parts of the file that the rest of it is located through
 * \param bin The PE object
 * \param buf The buffer of the file, only read here
 * \return false when the file is not a PE file
 */
static bool bin_pe_init_headers(RZ_NONNULL PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf) {
	if (!PE_(bin_pe_init_hdr)(bin, buf)) {
		RZ_LOG_ERROR("pe: the file is not a PE file\n");
		return false;
	}
	if (!PE_(bin_pe_init_sections)(bin, buf)) {
		RZ_LOG_ERROR("pe: cannot read the sections\n");
		return false;
	}
	bin->sections = PE_(bin_pe_parse_sections)(bin, buf);
	PE_(bin_pe_init_imports)(bin);
	PE_(bin_pe_init_exports)(bin, buf);
	return true;
}

/**
 * \brief Decodes the whole file into the object
 * \param bin The PE object
 * \param buf The buffer of the file, only read here
 * \return false when the file is not a PE file
 *
 * The parsers run in the order the plugin used to call them, since fixing the sections to
 * map the entry point changes the addresses of what is read after it.
 */
static bool bin_pe_init(RZ_NONNULL PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf) {
	if (!bin_pe_init_headers(bin, buf)) {
		return false;
	}
	PE_(bin_pe_init_resource)(bin, buf);
	PE_(bin_pe_init_security)(bin, buf);
	PE_(bin_pe_init_relocs)(bin, buf);
	bin->big_endian = PE_(bin_pe_is_big_endian)(bin);
	PE_(bin_pe_init_rich_info)(bin, buf);
	PE_(bin_pe_init_tls)(bin, buf);
	PE_(bin_pe_init_clr)(bin, buf);
	PE_(bin_pe_init_overlay)(bin);
	PE_(bin_pe_parse_resource)(bin, buf);

	// what is read with the sections as they are in the file
	PE_(bin_pe_init_entrypoint)(bin, buf);
	PE_(bin_pe_init_libs)(bin, buf);
	PE_(bin_pe_init_canary)(bin, buf);
	PE_(bin_pe_init_actual_checksum)(bin, buf);
	PE_(bin_pe_init_debug_data)(bin, buf);

	// what is read with the sections that map the entry point
	PE_(bin_pe_check_sections)(bin);
	PE_(bin_pe_parse_imports)(bin, buf);
	PE_(bin_pe_parse_exports)(bin, buf);
	PE_(bin_pe_init_clr_data)(bin, buf);
	PE_(bin_pe_init_go_pclntab)(bin, buf);
#if RZ_BIN_PE64
	PE_(bin_pe_init_exceptions)(bin, buf);
#endif
	return true;
}

/**
 * \brief Frees a PE object
 */
void PE_(bin_pe_free)(RZ_NULLABLE RZ_OWN PeObj *bin) {
	if (!bin) {
		return;
	}
#ifndef RZ_BIN_PE64
	vb6_free(bin->vb6);
#endif
	free(bin->dos_header);
	free(bin->nt_headers);
	free(bin->section_header);
	free(bin->export_directory);
	free(bin->resource_directory);
	PE_(free_security_directory)(bin->security_directory);
	rz_bin_dotnet_free(bin->clr);
	free(bin->tls_directory);
	free(bin->sections);
	free(bin->authentihash);
	rz_list_free(bin->rich_entries);
	rz_list_free(bin->resources);
	rz_vector_free(bin->relocs);
	rz_pkcs7_cms_free(bin->cms);
	rz_pkcs7_spcinfo_free(bin->spcinfo);
	rz_hash_free(bin->hash);
	free(bin->entrypoint);
	free(bin->main_addr);
	free(bin->imports);
	free(bin->exports);
	rz_pvector_free(bin->libs);
	free(bin->debug_info);
	rz_vector_free(bin->clr_resources);
	rz_vector_free(bin->clr_strings);
	rz_vector_free(bin->clr_methods);
	rz_vector_free(bin->clr_exceptions);
	free(bin->clr_entrypoint);
	rz_vector_free(bin->exceptions);
	sdb_free(bin->kv);
	free(bin);
}

/**
 * \brief Decodes a PE file
 * \param buf The buffer of the file: it is only read while decoding, and not kept
 * \param verbose Whether to log more
 * \return The PE object, or NULL when the buffer is not a PE file
 */
RZ_OWN PeObj *PE_(bin_pe_new_buf)(RZ_BORROW RZ_NONNULL RzBuffer *buf, bool verbose) {
	rz_return_val_if_fail(buf, NULL);
	PeObj *bin = RZ_NEW0(PeObj);
	if (!bin) {
		return NULL;
	}
	bin->kv = sdb_new0();
	bin->verbose = verbose;
	bin->size = rz_buf_size(buf);
	bin->hash = rz_hash_new();
	if (!bin->kv || !bin->hash || !bin_pe_init(bin, buf)) {
		PE_(bin_pe_free)(bin);
		return NULL;
	}
	return bin;
}

/**
 * \brief Decodes only the headers, sections, imports, exports, libraries and entry point
 * \param buf The buffer of the file: it is only read while decoding, and not kept
 * \return The PE object, or NULL when the buffer is not a PE file
 *
 * They are the same as in a complete object, without the cost of the resources,
 * relocations and signature. Nothing else changes them before the sections are
 * fixed to map the entry point, so the sections are fixed here too.
 */
RZ_OWN PeObj *PE_(bin_pe_new_buf_headers)(RZ_BORROW RZ_NONNULL RzBuffer *buf) {
	rz_return_val_if_fail(buf, NULL);
	PeObj *bin = RZ_NEW0(PeObj);
	if (!bin) {
		return NULL;
	}
	bin->kv = sdb_new0();
	bin->size = rz_buf_size(buf);
	if (!bin->kv || !bin_pe_init_headers(bin, buf)) {
		PE_(bin_pe_free)(bin);
		return NULL;
	}
	PE_(bin_pe_init_entrypoint)(bin, buf);
	PE_(bin_pe_init_libs)(bin, buf);
	PE_(bin_pe_check_sections)(bin);
	return bin;
}
