// SPDX-FileCopyrightText: 2008-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2008-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008-2019 inisider <inisider@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include "pe.h"
#include <rz_util/rz_set.h>
#include <rz_util/rz_utf16.h>

RZ_OWN RzList /*<RzBinSymbol *>*/ *PE_(rz_bin_pe_get_clr_symbols)(RzBinPEObj *bin) {
	if (!bin || !bin->clr || !bin->clr->methoddefs) {
		return NULL;
	}
	RzList /*<RzBinSymbol *>*/ *methods = rz_list_newf((RzListFree)rz_bin_symbol_free);
	if (!methods) {
		return NULL;
	}

	// Namespace and classes

	// Each typedef contains a methodlist field which indexes into
	// the MethodDef table and marks the start of methods
	// belonging to that type

	// In order to determine the end of the methods of that type,
	// we mark the start of the next run with `type_methods_end`
	RzListIter *type_it = rz_list_iterator(bin->clr->typedefs);

	char *type_name = NULL;
	char *type_namespace = NULL;

	ut32 type_methods_start = rz_pvector_len(bin->clr->methoddefs) + 1;
	ut32 type_methods_end = type_methods_start;

	if (type_it) {
		Pe_image_metadata_typedef *typedef_ = rz_list_val(type_it);
		type_name = rz_buf_get_string(bin->clr->strings, typedef_->name);
		type_namespace = rz_buf_get_string(bin->clr->strings, typedef_->namespace);

		type_methods_start = typedef_->methodlist;
		type_methods_end = rz_pvector_len(bin->clr->methoddefs) + 1;

		type_it = rz_list_next(type_it);
		if (type_it) {
			Pe_image_metadata_typedef *itypedef_ = rz_list_val(type_it);
			type_methods_end = itypedef_->methodlist;
		}
	}

	int i = 1;
	void **it;
	rz_pvector_foreach (bin->clr->methoddefs, it) {
		Pe_image_metadata_methoddef *methoddef = *it;

		if ((type_name || type_namespace) && i >= type_methods_start && i >= type_methods_end) {
			rz_break_if_fail(type_it);

			// Update class and namespace
			free(type_name);
			free(type_namespace);

			Pe_image_metadata_typedef *typedef_ = rz_list_val(type_it);
			type_name = rz_buf_get_string(bin->clr->strings, typedef_->name);
			type_namespace = rz_buf_get_string(bin->clr->strings, typedef_->namespace);

			// Update next end
			type_it = rz_list_next(type_it);
			if (type_it) {
				Pe_image_metadata_typedef *next_typedef_ = rz_list_val(type_it);
				type_methods_end = next_typedef_->methodlist;
			} else {
				type_methods_end = rz_pvector_len(bin->clr->methoddefs) + 1;
			}
		}

		RzBinSymbol *sym;
		if (!(sym = RZ_NEW0(RzBinSymbol))) {
			break;
		}
		char *name = rz_buf_get_string(bin->clr->strings, methoddef->name);
		sym->name = rz_str_newf("%s%s%s::%s",
			type_namespace ? type_namespace : "",
			type_namespace && type_namespace[0] != '\x00' ? "::" : "", // separator
			type_name ? type_name : "",
			name ? name : "");
		free(name);

		sym->type = RZ_BIN_TYPE_FUNC_STR;
		sym->vaddr = PE_(bin_pe_rva_to_va)(bin, methoddef->rva);
		sym->paddr = PE_(bin_pe_rva_to_paddr)(bin, methoddef->rva);

		if (!(methoddef->implflags & 0x01) && methoddef->rva) { // not native
			if (bin_pe_dotnet_read_method_header(bin->clr, bin->b, sym) < 0) {
				free(sym->name);
				free(sym);
				break;
			}
		}

		rz_list_append(methods, sym);
		i++;
	}

	// Cleanup class / namespace strings
	free(type_name);
	free(type_namespace);

	return methods;
}

ut64 PE_(rz_bin_pe_get_clr_methoddef_offset)(RzBinPEObj *bin, Pe_image_metadata_methoddef *methoddef) {
	if (!bin || !bin->clr || !methoddef) {
		return UT64_MAX;
	}

	RzBinSymbol sym;
	sym.vaddr = PE_(bin_pe_rva_to_va)(bin, methoddef->rva);
	sym.paddr = PE_(bin_pe_rva_to_paddr)(bin, methoddef->rva);

	if (!(methoddef->implflags & 0x01) && methoddef->rva) { // not native
		if (bin_pe_dotnet_read_method_header(bin->clr, bin->b, &sym) < 0) {
			return UT64_MAX;
		}
	}

	return sym.vaddr;
}

int PE_(bin_pe_init_clr)(RzBinPEObj *bin) {
	PE_(image_data_directory) *clr_dir = &bin->data_directory[PE_IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR];
	PE_DWord image_clr_hdr_paddr = PE_(bin_pe_rva_to_paddr)(bin, clr_dir->VirtualAddress);

	Pe_image_clr *clr = RZ_NEW0(Pe_image_clr);
	if (!clr) {
		return -1;
	}

	if (bin_pe_dotnet_init_clr(clr, bin->b, image_clr_hdr_paddr)) {
		return -1;
	}

	if (clr->header) {
		PE_DWord metadata_directory = PE_(bin_pe_rva_to_paddr)(bin, clr->header->MetaDataDirectoryAddress);
		bin_pe_dotnet_init_metadata(clr, bin->big_endian, bin->b, metadata_directory);
	}

	bin->clr = clr;
	return 0;
}

/**
 * \brief Append embedded .NET CLR ManifestResource entries to \p out.
 */
void PE_(rz_bin_pe_get_clr_resources)(RzBinPEObj *bin, RzPVector /*<RzBinResource *>*/ *out, size_t *index) {
	if (!bin->clr || !bin->clr->header || !bin->clr->manifestresources || !bin->clr->strings) {
		return;
	}
	ut32 rsrc_rva = bin->clr->header->ResourcesDirectoryAddress;
	ut32 rsrc_size = bin->clr->header->ResourcesDirectorySize;
	if (!rsrc_rva || rsrc_size < 4) {
		return;
	}
	ut64 image_base = PE_(rz_bin_pe_get_image_base)(bin);
	void **it;
	rz_pvector_foreach (bin->clr->manifestresources, it) {
		Pe_image_metadata_manifestresource *mr = *it;
		if (mr->implementation != 0 || mr->offset > rsrc_size || rsrc_size - mr->offset < 4 || UT32_ADD_OVFCHK(rsrc_rva, mr->offset)) {
			continue;
		}
		ut32 entry_rva = rsrc_rva + mr->offset;
		ut64 entry_paddr = PE_(bin_pe_rva_to_paddr)(bin, entry_rva);
		ut32 res_len = 0;
		if (!rz_buf_read_le32_at(bin->b, entry_paddr, &res_len) || res_len > rsrc_size - mr->offset - 4) {
			continue;
		}
		char *name = rz_buf_get_string(bin->clr->strings, mr->name);
		if (!name) {
			continue;
		}
		RzBinResource *br = RZ_NEW0(RzBinResource);
		if (!br) {
			free(name);
			return;
		}
		br->index = (*index)++;
		br->name = name;
		br->time = rz_str_dup("");
		br->type = rz_str_dup("CLR_MANIFEST");
		br->language = rz_str_dup((mr->flags & 0x07) == 1 ? "PUBLIC" : "PRIVATE");
		br->paddr = entry_paddr + 4;
		br->vaddr = image_base + (ut64)entry_rva + 4;
		br->size = res_len;
		if (!br->time || !br->type || !br->language) {
			rz_bin_resource_free(br);
			return;
		}
		rz_pvector_push(out, br);
	}
}

static bool clr_read_compressed_u32(RzBuffer *b, ut64 off, ut32 *val_out, ut32 *hdr_len_out) {
	ut8 buf[4] = { 0 };
	st64 n = rz_buf_read_at(b, off, buf, sizeof(buf));
	if (n < 1) {
		return false;
	}
	if ((buf[0] & 0x80) == 0) {
		*val_out = buf[0];
		*hdr_len_out = 1;
		return true;
	}
	if ((buf[0] & 0xC0) == 0x80 && n >= 2) {
		*val_out = ((ut32)(buf[0] & 0x3F) << 8) | buf[1];
		*hdr_len_out = 2;
		return true;
	}
	if ((buf[0] & 0xE0) == 0xC0 && n >= 4) {
		*val_out = ((ut32)(buf[0] & 0x1F) << 24) | ((ut32)buf[1] << 16) | ((ut32)buf[2] << 8) | buf[3];
		*hdr_len_out = 4;
		return true;
	}
	return false;
}

/**
 * \brief Append decoded UTF-16LE entries from the .NET CLR `#US` user-string heap to \p out.
 */
void PE_(rz_bin_pe_get_clr_user_strings)(RzBinPEObj *bin, RzPVector /*<RzBinString *>*/ *out) {
	if (!bin->clr || !bin->clr->header || !bin->clr->us || !bin->clr->us_stream) {
		return;
	}
	ut64 us_size = rz_buf_size(bin->clr->us);
	ut64 md_paddr = PE_(bin_pe_rva_to_paddr)(bin, bin->clr->header->MetaDataDirectoryAddress);
	ut64 us_paddr_base = md_paddr + bin->clr->us_stream->Offset;
	ut64 us_vaddr_base = PE_(rz_bin_pe_get_image_base)(bin) +
		(ut64)bin->clr->header->MetaDataDirectoryAddress + bin->clr->us_stream->Offset;

	RzSetU *seen = rz_set_u_new();
	if (!seen) {
		return;
	}
	void **it;
	rz_pvector_foreach (out, it) {
		RzBinString *existing = *it;
		rz_set_u_add(seen, existing->paddr);
	}

	ut64 off = 1;
	while (off < us_size) {
		ut32 blob_len = 0;
		ut32 hdr_len = 0;
		if (!clr_read_compressed_u32(bin->clr->us, off, &blob_len, &hdr_len) ||
			hdr_len > us_size - off || blob_len > us_size - off - hdr_len) {
			break;
		}
		ut32 str_bytes = blob_len & ~1u;
		ut64 str_paddr = us_paddr_base + off + hdr_len;
		if (str_bytes >= 2 && !rz_set_u_contains(seen, str_paddr)) {
			ut8 *raw = malloc(str_bytes);
			if (!raw) {
				break;
			}
			if (rz_buf_read_at(bin->clr->us, off + hdr_len, raw, str_bytes) == (st64)str_bytes) {
				ut8 *utf8 = rz_str_utf16_to_utf8(raw, str_bytes, false);
				if (RZ_STR_ISNOTEMPTY(utf8)) {
					RzBinString *bs = RZ_NEW0(RzBinString);
					if (bs) {
						bs->string = (char *)utf8;
						bs->paddr = str_paddr;
						bs->vaddr = us_vaddr_base + off + hdr_len;
						bs->size = str_bytes;
						bs->length = str_bytes / 2;
						bs->type = RZ_STRING_ENC_UTF16LE;
						rz_pvector_push(out, bs);
						rz_set_u_add(seen, str_paddr);
					} else {
						free(utf8);
					}
				} else {
					free(utf8);
				}
			}
			free(raw);
		}
		off += (ut64)hdr_len + blob_len;
	}
	rz_set_u_free(seen);
}
