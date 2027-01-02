// SPDX-FileCopyrightText: 2009-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2019 alvarofe <alvaro.felipe91@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_types.h>
#include <rz_util.h>
#include <rz_util/rz_set.h>
#include <rz_lib.h>
#include <rz_bin.h>
#include "../i/private.h"
#include "pe/pe.h"

static Sdb *pe_get_sdb(RzBinFile *bf) {
	RzBinObject *o = bf->o;
	const struct PE_(obj_t) * bin;
	if (!o || !o->bin_obj) {
		return NULL;
	}
	bin = (const struct PE_(obj_t) *)o->bin_obj;
	return bin ? bin->kv : NULL;
}

static bool pe_load_buffer(RzBinFile *bf, RzBinObject *obj, RzBuffer *buf, Sdb *sdb) {
	rz_return_val_if_fail(bf && obj && buf, false);
	struct PE_(obj_t) *res = PE_(bin_pe_new_buf)(buf, bf->rbin->verbose);
	if (res) {
		sdb_ns_set(sdb, "info", res->kv);
		obj->bin_obj = res;
		return true;
	}
	return false;
}

static void pe_destroy(RzBinFile *bf) {
	PE_(bin_pe_free)((struct PE_(obj_t) *)bf->o->bin_obj);
}

static ut64 pe_baddr(RzBinFile *bf) {
	return PE_(bin_pe_get_image_base)(bf->o->bin_obj);
}

static RzBinAddr *pe_binsym(RzBinFile *bf, RzBinSpecialSymbol type) {
	const struct pe_addr_t *peaddr = NULL;
	RzBinAddr *ret = NULL;
	if (bf && bf->o && bf->o->bin_obj) {
		switch (type) {
		case RZ_BIN_SPECIAL_SYMBOL_MAIN:
			peaddr = PE_(bin_pe_get_clr_entrypoint)(bf->o->bin_obj);
			if (!peaddr) {
				peaddr = PE_(bin_pe_get_main_vaddr)(bf->o->bin_obj);
			}
			break;
		default:
			break;
		}
	}
	if (peaddr && (ret = RZ_NEW0(RzBinAddr))) {
		ret->paddr = peaddr->paddr;
		ret->vaddr = peaddr->vaddr;
	}
	return ret;
}

static void add_tls_callbacks(RzBinFile *bf, RzPVector /*<RzBinAddr *>*/ *vec) {
	PE_DWord paddr, vaddr, haddr;
	int count = 0;
	RzBinAddr *ptr = NULL;
	const struct PE_(obj_t) *bin = (const struct PE_(obj_t) *)(bf->o->bin_obj);
	char *key;
	char tmpbuf[128];

	do {
		key = rz_strf(tmpbuf, "pe.tls_callback%d_paddr", count);
		paddr = sdb_num_get(bin->kv, key);
		if (!paddr) {
			break;
		}

		key = rz_strf(tmpbuf, "pe.tls_callback%d_vaddr", count);
		vaddr = sdb_num_get(bin->kv, key);
		if (!vaddr) {
			break;
		}

		key = rz_strf(tmpbuf, "pe.tls_callback%d_haddr", count);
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

static RzPVector /*<RzBinAddr *>*/ *pe_entries(RzBinFile *bf) {
	const struct pe_addr_t *entry = NULL;
	RzBinAddr *ptr = NULL;
	RzPVector *ret;

	if (!(ret = rz_pvector_new(free))) {
		return NULL;
	}
	if (!(entry = PE_(bin_pe_get_entrypoint)(bf->o->bin_obj))) {
		return ret;
	}
	if ((ptr = RZ_NEW0(RzBinAddr))) {
		ptr->paddr = entry->paddr;
		ptr->vaddr = entry->vaddr;
		ptr->hpaddr = entry->haddr;
		ptr->type = RZ_BIN_ENTRY_TYPE_PROGRAM;
		rz_pvector_push(ret, ptr);
	}
	// get TLS callback addresses
	add_tls_callbacks(bf, ret);

	// the managed entry point of a .NET file
	const struct pe_addr_t *clr_entry = PE_(bin_pe_get_clr_entrypoint)(bf->o->bin_obj);
	if (clr_entry && clr_entry->vaddr && clr_entry->vaddr != entry->vaddr && (ptr = RZ_NEW0(RzBinAddr))) {
		ptr->paddr = clr_entry->paddr;
		ptr->vaddr = clr_entry->vaddr;
		ptr->type = RZ_BIN_ENTRY_TYPE_MAIN;
		rz_pvector_push(ret, ptr);
	}

	return ret;
}

static ut32 perm_of_section_perm(ut64 perm) {
	ut32 r = 0;
	if (RZ_BIN_PE_SCN_IS_EXECUTABLE(perm)) {
		r |= RZ_PERM_X;
		r |= RZ_PERM_R; // implicit
	}
	if (RZ_BIN_PE_SCN_IS_WRITABLE(perm)) {
		r |= RZ_PERM_W;
	}
	if (RZ_BIN_PE_SCN_IS_READABLE(perm)) {
		r |= RZ_PERM_R;
	}
	if (RZ_BIN_PE_SCN_IS_SHAREABLE(perm)) {
		r |= RZ_PERM_SHAR;
	}
	return r;
}

static RzPVector /*<RzBinMap *>*/ *pe_maps(RzBinFile *bf) {
	const struct PE_(obj_t) *bin = (const struct PE_(obj_t) *)bf->o->bin_obj;
	struct pe_section_t *sections = NULL;
	if (!bin || !(sections = bin->sections)) {
		return NULL;
	}
	RzPVector *ret = rz_pvector_new((RzPVectorFree)rz_bin_map_free);
	if (!ret) {
		return NULL;
	}
	ut64 ba = pe_baddr(bf);
	RzBinMap *map = RZ_NEW0(RzBinMap);
	if (!map) {
		return ret;
	}
	map->name = rz_str_dup("header");
	map->paddr = 0;
	ut32 aligned_hdr_size = UT32_MAX;
	if (bin->nt_headers->optional_header.FileAlignment != 0) {
		aligned_hdr_size = RZ_ROUND(bin->nt_headers->optional_header.SizeOfHeaders, bin->nt_headers->optional_header.FileAlignment);
	}
	map->psize = RZ_MIN(bin->size, aligned_hdr_size);
	map->vaddr = ba;
	map->vsize = RZ_ROUND(map->psize, 4096);
	map->perm = RZ_PERM_R;
	rz_pvector_push(ret, map);
	for (size_t i = 0; !sections[i].last; i++) {
		RzBinMap *map = RZ_NEW0(RzBinMap);
		if (!map) {
			break;
		}
		map->paddr = sections[i].paddr;
		map->name = rz_str_dup((char *)sections[i].name);
		map->psize = sections[i].size;
		if (map->psize > bin->size) {
			if (sections[i].vsize < bin->size) {
				map->psize = sections[i].vsize;
			} else {
				// hack give it page size
				map->psize = 4096;
			}
		}
		map->vsize = sections[i].vsize;
		if (!map->vsize && map->psize) {
			map->vsize = map->psize;
		}
		map->vaddr = sections[i].vaddr + ba;
		map->perm = perm_of_section_perm(sections[i].perm);
		rz_pvector_push(ret, map);
	}
	return ret;
}

static RzPVector /*<RzBinSection *>*/ *pe_sections(RzBinFile *bf) {
	RzPVector *ret = NULL;
	RzBinSection *ptr = NULL;
	struct pe_section_t *sections = NULL;
	const struct PE_(obj_t) *bin = (const struct PE_(obj_t) *)bf->o->bin_obj;
	ut64 ba = pe_baddr(bf);
	int n_nonzero = 0;
	int i;
	if (!(ret = rz_pvector_new((RzPVectorFree)rz_bin_section_free))) {
		return NULL;
	}
	if (!bin || !(sections = bin->sections)) {
		rz_pvector_free(ret);
		return NULL;
	}
	for (i = 0; !sections[i].last; i++) {
		if (!(ptr = RZ_NEW0(RzBinSection))) {
			break;
		}
		ptr->name = rz_str_dup((char *)sections[i].name);
		ptr->size = sections[i].size;
		ptr->vsize = sections[i].vsize;
		ptr->flags = sections[i].flags;
		ptr->paddr = sections[i].paddr;
		ptr->vaddr = sections[i].vaddr + ba;
		ptr->perm = perm_of_section_perm(sections[i].perm);
		if ((ptr->perm & RZ_PERM_R) && !(ptr->perm & RZ_PERM_X) && ptr->size > 0) {
			ptr->is_data = true;
		}
		if (ptr->size != 0) {
			n_nonzero++;
		}
		rz_pvector_push(ret, ptr);
	}
	if (n_nonzero == 1 && ptr && ptr->perm & RZ_PERM_R) {
		// if there is only one section, then we expect to have data in here also.
		ptr->is_data = true;
	}
	return ret;
}

static void find_pe_overlay(RzBinFile *bf) {
	ut64 pe_overlay_size;
	ut64 pe_overlay_offset = PE_(bin_pe_get_overlay)(bf->o->bin_obj, &pe_overlay_size);
	if (pe_overlay_offset) {
		sdb_num_set(bf->sdb, "pe_overlay.offset", pe_overlay_offset);
		sdb_num_set(bf->sdb, "pe_overlay.size", pe_overlay_size);
	}
}

static inline bool is_thumb(const struct PE_(obj_t) * bin, ut64 address) {
	switch (bin->nt_headers->file_header.Machine) {
	case PE_IMAGE_FILE_MACHINE_ARM:
	case PE_IMAGE_FILE_MACHINE_ARMNT:
		return address & 1;
	default:
		return false;
	}
}

/**
 * \brief Checks whether a buffer is a PE file with the given magic of the optional header
 * \param b The buffer
 * \param magic The magic of the optional header: PE_IMAGE_FILE_TYPE_PE32 or PE_IMAGE_FILE_TYPE_PE32PLUS
 * \param accept_pl Whether to accept the PL signature of the Phar Lap TNT DOS extender
 * \return true when the buffer has the MZ signature, then a PE (or PL) signature
 */
static bool pe_check_buffer_magic(RZ_NONNULL RzBuffer *b, ut16 magic, bool accept_pl) {
	ut64 length = rz_buf_size(b);
	ut8 mz[PE_SIGNATURE_SIZE] = { 0 };
	ut64 offset = 0;
	if (!rz_buf_read_offset(b, &offset, mz, sizeof(mz)) || memcmp(mz, PE_DOS_SIGNATURE, PE_SIGNATURE_SIZE)) {
		return false;
	}
	// the NT headers must have room for the signature, the file header and the magic of
	// the optional header
	ut32 e_lfanew = 0;
	offset = PE_DOS_HEADER_LFANEW_OFFSET;
	const ut64 magic_end = PE_NT_SIGNATURE_FIELD_SIZE + PE_IMAGE_SIZEOF_FILE_HEADER + sizeof(ut16);
	if (!rz_buf_read_le32_offset(b, &offset, &e_lfanew) || (ut64)e_lfanew + magic_end >= length) {
		return false;
	}
	ut8 signature[PE_SIGNATURE_SIZE] = { 0 };
	offset = e_lfanew;
	if (!rz_buf_read_offset(b, &offset, signature, sizeof(signature))) {
		return false;
	}
	// TODO: Add one more indicator, to prevent false positives
	if (!memcmp(signature, PE_PHARLAP_SIGNATURE, PE_SIGNATURE_SIZE)) {
		return accept_pl;
	}
	if (memcmp(signature, PE_NT_SIGNATURE, PE_SIGNATURE_SIZE)) {
		return false;
	}
	// the magic is the first field of the optional header, after the file header
	ut16 optional_magic = 0;
	offset = (ut64)e_lfanew + PE_NT_SIGNATURE_FIELD_SIZE + PE_IMAGE_SIZEOF_FILE_HEADER;
	return rz_buf_read_le16_offset(b, &offset, &optional_magic) && optional_magic == magic;
}

static void add_load_config_table_symbols(const struct PE_(obj_t) * bin, int file_bits, RzPVector /*<RzBinSymbol *>*/ *ret, RzSetU *seen_vaddr,
	RZ_NULLABLE const RzVector /*<ut64>*/ *targets, const char *prefix) {
	if (!targets || rz_vector_empty(targets)) {
		return;
	}
	ut64 *va_ptr;
	rz_vector_foreach (targets, va_ptr) {
		const ut64 va = *va_ptr;
		const bool thumb = is_thumb(bin, va);
		const ut64 norm_va = thumb ? va - 1 : va;
		if (!norm_va || rz_set_u_contains(seen_vaddr, norm_va)) {
			continue;
		}
		RzBinSymbol *ptr = RZ_NEW0(RzBinSymbol);
		if (!ptr) {
			break;
		}
		ptr->name = rz_str_newf("%s.0x%" PFMT64x, prefix, norm_va);
		if (!ptr->name) {
			rz_bin_symbol_free(ptr);
			break;
		}
		ptr->bind = RZ_BIN_BIND_LOCAL_STR;
		ptr->type = RZ_BIN_TYPE_FUNC_STR;
		ptr->size = 0;
		ut64 paddr = PE_(bin_pe_rva_to_paddr)(bin, PE_(bin_pe_va_to_rva)(bin, va));
		if (thumb) {
			ptr->bits = 16;
			ptr->vaddr = norm_va;
			ptr->paddr = paddr ? paddr - 1 : 0;
		} else {
			ptr->bits = file_bits;
			ptr->vaddr = norm_va;
			ptr->paddr = paddr;
		}
		if (!rz_pvector_push(ret, ptr)) {
			rz_bin_symbol_free(ptr);
			break;
		}
		rz_set_u_add(seen_vaddr, norm_va);
	}
}

static void add_load_config_symbols(const struct PE_(obj_t) * bin, int file_bits, RzPVector /*<RzBinSymbol *>*/ *ret) {
	const PeLoadConfig *lc = PE_(bin_pe_get_load_config)(bin);
	if (!lc || (!lc->seh_handlers && !lc->guard_cf_functions && !lc->guard_eh_continuations && !lc->guard_longjmp_targets)) {
		return;
	}
	RzSetU *seen_vaddr = rz_set_u_new();
	if (!seen_vaddr) {
		return;
	}
	void **it;
	rz_pvector_foreach (ret, it) {
		const RzBinSymbol *s = *it;
		if (s && s->vaddr) {
			rz_set_u_add(seen_vaddr, s->vaddr);
		}
	}
	add_load_config_table_symbols(bin, file_bits, ret, seen_vaddr, lc->seh_handlers, "seh");
	add_load_config_table_symbols(bin, file_bits, ret, seen_vaddr, lc->guard_cf_functions, "guardcf");
	add_load_config_table_symbols(bin, file_bits, ret, seen_vaddr, lc->guard_eh_continuations, "guardeh");
	add_load_config_table_symbols(bin, file_bits, ret, seen_vaddr, lc->guard_longjmp_targets, "guardlj");
	rz_set_u_free(seen_vaddr);
}

static RzPVector /*<RzBinSymbol *>*/ *pe_symbols(RzBinFile *bf) {
	RzPVector *ret = NULL;
	RzBinSymbol *ptr = NULL;
	const struct pe_export_t *symbols = NULL;
	const struct pe_import_t *imports = NULL;
	const struct PE_(obj_t) *bin = bf->o->bin_obj;
	int i;

	if (!(ret = rz_pvector_new((RzPVectorFree)rz_bin_symbol_free))) {
		return NULL;
	}
	int file_bits = PE_(bin_pe_get_bits(bin));
	if ((symbols = PE_(bin_pe_get_exports)(bf->o->bin_obj))) {
		for (i = 0; !symbols[i].last; i++) {
			if (!(ptr = RZ_NEW0(RzBinSymbol))) {
				break;
			}
			ptr->name = rz_str_dup((char *)symbols[i].name);
			ptr->libname = RZ_STR_ISNOTEMPTY(symbols[i].libname) ? rz_str_dup((char *)symbols[i].libname) : NULL;
			ptr->forwarder = rz_str_constpool_get(&bf->rbin->constpool, (char *)symbols[i].forwarder);
			// strncpy (ptr->bind, "NONE", RZ_BIN_SIZEOF_STRINGS);
			ptr->bind = RZ_BIN_BIND_GLOBAL_STR;
			ptr->type = RZ_BIN_TYPE_FUNC_STR;
			ptr->size = 0;
			if (is_thumb(bin, symbols[i].vaddr)) {
				ptr->bits = 16;
				ptr->vaddr = symbols[i].vaddr - 1;
				ptr->paddr = symbols[i].paddr - 1;
			} else {
				ptr->bits = file_bits;
				ptr->vaddr = symbols[i].vaddr;
				ptr->paddr = symbols[i].paddr;
			}
			ptr->ordinal = symbols[i].ordinal;
			rz_pvector_push(ret, ptr);
		}
	}

	if (bin->go_pclntab_paddr) {
		if (!(ptr = RZ_NEW0(RzBinSymbol))) {
			return ret;
		}
		ptr->name = rz_str_dup("gopclntab");
		ptr->bind = RZ_BIN_BIND_GLOBAL_STR;
		ptr->type = RZ_BIN_TYPE_NOTYPE_STR;
		ptr->size = bin->go_pclntab_size;
		ptr->bits = file_bits;
		ptr->vaddr = bin->go_pclntab_vaddr;
		ptr->paddr = bin->go_pclntab_paddr;
		rz_pvector_push(ret, ptr);
	}

	if ((imports = PE_(bin_pe_get_imports)(bf->o->bin_obj))) {
		for (i = 0; !imports[i].last; i++) {
			if (!(ptr = RZ_NEW0(RzBinSymbol))) {
				break;
			}
			// strncpy (ptr->name, (char*)symbols[i].name, RZ_BIN_SIZEOF_STRINGS);
			ptr->name = rz_str_dup((const char *)imports[i].name);
			ptr->libname = rz_str_dup((const char *)imports[i].libname);
			ptr->is_imported = true;
			// strncpy (ptr->forwarder, (char*)imports[i].forwarder, RZ_BIN_SIZEOF_STRINGS);
			ptr->bind = "NONE";
			ptr->type = RZ_BIN_TYPE_FUNC_STR;
			ptr->size = 0;
			ptr->vaddr = imports[i].vaddr;
			ptr->paddr = imports[i].paddr;
			ptr->ordinal = imports[i].ordinal;
			rz_pvector_push(ret, ptr);
		}
	}

	// CLR symbols
	RzList *clr_symbols = PE_(bin_pe_get_clr_symbols)(bf->o->bin_obj);
	RzListIter *iter;
	RzBinSymbol *sym;
	if (clr_symbols) {
		rz_list_foreach (clr_symbols, iter, sym) {
			rz_pvector_push(ret, sym);
		}
		clr_symbols->free = NULL;
		rz_list_free(clr_symbols);
	}

	add_load_config_symbols(bin, file_bits, ret);

	find_pe_overlay(bf);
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

static RzPVector /*<RzBinImport *>*/ *pe_imports(RzBinFile *bf) {
	RzBinImport *ptr = NULL;
	const struct pe_import_t *imports = NULL;

	if (!bf || !bf->o || !bf->o->bin_obj) {
		return NULL;
	}
	const PeObj *bin = (const PeObj *)bf->o->bin_obj;
	RzPVector *ret = rz_pvector_new((RzListFree)rz_bin_import_free);
	if (!ret) {
		return NULL;
	}

	if (!(imports = PE_(bin_pe_get_imports)(bin))) {
		PE_(bin_pe_get_clr_imports)(bin, ret);
		return ret;
	}
	for (size_t i = 0; !imports[i].last; i++) {
		if (!(ptr = RZ_NEW0(RzBinImport))) {
			break;
		}
		ptr->name = rz_str_dup((const char *)imports[i].name);
		filter_import(ptr->name);
		ptr->libname = rz_str_dup((char *)imports[i].libname);
		ptr->bind = "NONE";
		ptr->type = "FUNC";
		ptr->ordinal = imports[i].ordinal;
		// NOTE(eddyb) a PE hint is just an optional possible DLL export table
		// index for the import. There is no point in exposing it.
		// ptr->hint = imports[i].hint;
		rz_pvector_push(ret, ptr);
	}
	PE_(bin_pe_get_clr_imports)(bin, ret);
	return ret;
}

static const char *get_reloc_type_name(const ut8 reloc_type, const ut32 machine_type) {
	switch (reloc_type) {
	case PE_IMAGE_REL_BASED_ABSOLUTE:
		return "IMAGE_REL_BASED_ABSOLUTE";
	case PE_IMAGE_REL_BASED_HIGH:
		return "IMAGE_REL_BASED_HIGH";
	case PE_IMAGE_REL_BASED_LOW:
		return "IMAGE_REL_BASED_LOW";
	case PE_IMAGE_REL_BASED_HIGHLOW:
		return "IMAGE_REL_BASED_HIGHLOW";
	case PE_IMAGE_REL_BASED_HIGHADJ:
		return "IMAGE_REL_BASED_HIGHADJ";
	case PE_IMAGE_REL_BASED_MIPS_JMPADDR_ARM_MOV32_RISCV_HIGH20:
		switch (machine_type) {
		case PE_IMAGE_FILE_MACHINE_MIPS16:
		case PE_IMAGE_FILE_MACHINE_MIPSFPU:
		case PE_IMAGE_FILE_MACHINE_MIPSFPU16:
		case PE_IMAGE_FILE_MACHINE_R4000:
		case PE_IMAGE_FILE_MACHINE_WCEMIPSV2:
			return "IMAGE_REL_BASED_MIPS_JMPADDR";
		case PE_IMAGE_FILE_MACHINE_ARM:
		case PE_IMAGE_FILE_MACHINE_ARM64:
		case PE_IMAGE_FILE_MACHINE_ARMNT:
		case PE_IMAGE_FILE_MACHINE_THUMB:
			return "IMAGE_REL_BASED_ARM_MOV32";
		case PE_IMAGE_FILE_MACHINE_RISCV32:
		case PE_IMAGE_FILE_MACHINE_RISCV64:
		case PE_IMAGE_FILE_MACHINE_RISCV128:
			return "IMAGE_REL_BASED_RISCV_HIGH20";
		default:
			RZ_LOG_WARN("Unknown machine type for PE relocation type number: %d\n", reloc_type);
			return "IMAGE_REL_BASED_UNKNOWN";
		}

	case PE_IMAGE_REL_BASED_THUMB_MOV32_RISCV_LOW12I:
		switch (machine_type) {
		case PE_IMAGE_FILE_MACHINE_ARMNT:
		case PE_IMAGE_FILE_MACHINE_THUMB:
			return "IMAGE_REL_BASED_THUMB_MOV32";
		case PE_IMAGE_FILE_MACHINE_RISCV32:
		case PE_IMAGE_FILE_MACHINE_RISCV64:
		case PE_IMAGE_FILE_MACHINE_RISCV128:
			return "IMAGE_REL_BASED_RISCV_LOW12I";
		default:
			RZ_LOG_WARN("Unknown machine type for PE relocation type number: %d\n", reloc_type);
			return "IMAGE_REL_BASED_UNKNOWN";
		}
	case PE_IMAGE_REL_BASED_RISCV_LOW12S_LOONGARCH32_MARK_LA:
		switch (machine_type) {
		case PE_IMAGE_FILE_MACHINE_RISCV32:
		case PE_IMAGE_FILE_MACHINE_RISCV64:
		case PE_IMAGE_FILE_MACHINE_RISCV128:
			return "IMAGE_REL_BASED_RISCV_LOW12S";
		case PE_IMAGE_FILE_MACHINE_LOONGARCH32:
		case PE_IMAGE_FILE_MACHINE_LOONGARCH64:
			return "IMAGE_REL_BASED_LOONGARCH32_MARK_LA";
		default:
			RZ_LOG_WARN("Unknown machine type for PE relocation type number: %d\n", reloc_type);
			return "IMAGE_REL_BASED_UNKNOWN";
		}
	case PE_IMAGE_REL_BASED_MIPS_JMPADDR16:
		switch (machine_type) {
		case PE_IMAGE_FILE_MACHINE_MIPS16:
		case PE_IMAGE_FILE_MACHINE_MIPSFPU:
		case PE_IMAGE_FILE_MACHINE_MIPSFPU16:
		case PE_IMAGE_FILE_MACHINE_R4000:
		case PE_IMAGE_FILE_MACHINE_WCEMIPSV2:
			return "IMAGE_REL_BASED_MIPS_JMPADDR16";
		default:
			RZ_LOG_WARN("Unknown machine type for PE relocation type number: %d\n", reloc_type);
			return "IMAGE_REL_BASED_UNKNOWN";
		}
	case PE_IMAGE_REL_BASED_DIR64:
		return "IMAGE_REL_BASED_DIR64";
	default:
		RZ_LOG_WARN("Unknown PE relocation type number: %d\n", reloc_type);
		return "IMAGE_REL_BASED_UNKNOWN";
	}
}

// NOTE: No patching is needed because base relocations (as their name suggests) patch relocations based off the delta
// between the executable expected load address, and the actual load address. And since Rizin always loads
// the binaries at their preferred base address, the delta is always 0 and so no patching is needed.
static RzPVector /*<RzBinReloc *>*/ *pe_relocs(RzBinFile *bf) {
	rz_return_val_if_fail(bf && bf->o && bf->o->bin_obj, NULL);
	const PeObj *bin = bf->o->bin_obj;

	if (!bin->relocs) {
		return NULL;
	}

	RzPVector *ret = NULL;
	if (!(ret = rz_pvector_new((RzPVectorFree)rz_bin_reloc_free))) {
		return NULL;
	}

	if (!PE_(bin_pe_has_base_relocs)(bin)) {
		rz_pvector_free(ret);
		return NULL;
	}

	PeRelocEnt *pe_reloc;
	rz_vector_foreach (bin->relocs, pe_reloc) {
		RzBinReloc *general_reloc = RZ_NEW0(RzBinReloc);
		if (!general_reloc) {
			RZ_LOG_ERROR("Failed to allocate PE RzBinReloc\n");
			return ret;
		}

		general_reloc->vaddr = PE_RELOC_ENT_OFFSET(pe_reloc->raw_val) + pe_reloc->page_rva;
		general_reloc->paddr = PE_(bin_pe_rva_to_paddr(bin, general_reloc->vaddr));
		general_reloc->type = PE_RELOC_ENT_TYPE(pe_reloc->raw_val);
		general_reloc->print_name = get_reloc_type_name(PE_RELOC_ENT_TYPE(pe_reloc->raw_val), bin->nt_headers->file_header.Machine);

		// Allocating symbol just so we can have a name for the reloc
		general_reloc->symbol = RZ_NEW0(RzBinSymbol);
		if (!general_reloc->symbol) {
			rz_bin_reloc_free(general_reloc);
			return ret;
		}
		general_reloc->symbol->name = rz_str_newf("pe_%08" PFMT64x, general_reloc->vaddr);
		if (!general_reloc->symbol->name || !rz_pvector_push(ret, general_reloc)) {
			rz_bin_reloc_free(general_reloc);
			return ret;
		}
	}

	return ret;
}

static RzPVector /*<char *>*/ *pe_libs(RzBinFile *bf) {
	const PeObj *bin = bf->o->bin_obj;
	const RzPVector *libs = PE_(bin_pe_get_libs)(bin);
	if (!libs && !bin->clr) {
		return NULL;
	}
	RzPVector *ret = rz_pvector_new(free);
	if (!ret) {
		return NULL;
	}
	void **it;
	if (libs) {
		rz_pvector_foreach (libs, it) {
			char *name = rz_str_dup(*it);
			if (!name || !rz_pvector_push(ret, name)) {
				free(name);
				break;
			}
		}
	}
	PE_(bin_pe_get_clr_libs)(bin, ret);
	return ret;
}

static RzPVector /*<RzBinResource *>*/ *pe_resources(RzBinFile *bf) {
	const struct PE_(obj_t) *obj = bf->o->bin_obj;
	if (!obj) {
		return NULL;
	}

	RzPVector *res = rz_pvector_new((RzPVectorFree)rz_bin_resource_free);
	if (!res) {
		return NULL;
	}
	PeResource *rs;
	RzListIter *it;
	size_t index = 0;
	rz_list_foreach (obj->resources, it, rs) {
		RzBinResource *br = RZ_NEW0(RzBinResource);
		if (!br) {
			goto err;
		}

		br->index = index++;
		br->name = rz_str_dup(rs->name);
		if (!br->name) {
			rz_bin_resource_free(br);
			goto err;
		}
		br->time = rz_str_dup(rs->timestr);
		if (!br->time) {
			rz_bin_resource_free(br);
			goto err;
		}
		br->vaddr = PE_(bin_pe_get_image_base)(obj) + rs->data->OffsetToData;
		br->paddr = PE_(bin_pe_rva_to_paddr)(obj, rs->data->OffsetToData);
		br->size = rs->data->Size;
		br->type = rz_str_dup(rs->type);
		if (!br->type) {
			rz_bin_resource_free(br);
			goto err;
		}
		br->language = rz_str_dup(rs->language);
		if (!br->language) {
			rz_bin_resource_free(br);
			goto err;
		}

		rz_pvector_push(res, br);
	}
	const RzVector *clr_resources = PE_(bin_pe_get_clr_resources)(obj);
	const PeClrResource *clr_resource;
	if (clr_resources) {
		rz_vector_foreach (clr_resources, clr_resource) {
			RzBinResource *br = RZ_NEW0(RzBinResource);
			if (!br) {
				goto err;
			}
			br->index = index++;
			br->name = rz_str_dup(clr_resource->name);
			br->time = rz_str_dup("");
			br->type = rz_str_dup("CLR_MANIFEST");
			br->language = rz_str_dup(clr_resource->is_public ? "PUBLIC" : "PRIVATE");
			br->paddr = clr_resource->paddr;
			br->vaddr = clr_resource->vaddr;
			br->size = clr_resource->size;
			if (!br->name || !br->time || !br->type || !br->language || !rz_pvector_push(res, br)) {
				rz_bin_resource_free(br);
				goto err;
			}
		}
	}
	return res;

err:
	rz_pvector_free(res);
	return NULL;
}

static inline bool haschr(const struct PE_(obj_t) * bin, ut16 dllCharacteristic) {
	return bin->nt_headers->optional_header.DllCharacteristics & dllCharacteristic;
}

static int compare_strings(const void *a, const void *b, RZ_UNUSED void *user) {
	return strcmp((const char *)a, (const char *)b);
}

static RzBinInfo *pe_info(RzBinFile *bf) {
	const struct PE_(obj_t) * bin;
	RzBinInfo *ret = RZ_NEW0(RzBinInfo);
	ut32 claimed_checksum, actual_checksum;
	ut64 pe_overlay;

	if (!ret) {
		return NULL;
	}
	bin = bf->o->bin_obj;
	ret->file = rz_str_dup(bf->file);
	ret->bclass = PE_(bin_pe_get_class)(bf->o->bin_obj);
	ret->rclass = rz_str_dup("pe");
	ret->os = PE_(bin_pe_get_os)(bf->o->bin_obj);
	ret->arch = PE_(bin_pe_get_arch)(bf->o->bin_obj);
	ret->cpu = PE_(bin_pe_get_cpu)(bf->o->bin_obj);
	ret->machine = PE_(bin_pe_get_machine)(bf->o->bin_obj);
	ret->subsystem = PE_(bin_pe_get_subsystem)(bf->o->bin_obj);
	ret->default_cc = PE_(bin_pe_get_cc)(bf->o->bin_obj);
	ret->compiler = PE_(bin_pe_get_compiler)(bf->o->bin_obj);

	const RzPVector *libs = PE_(bin_pe_get_libs)(bf->o->bin_obj);
	if ((bin->clr && bin->clr->has_metadata) ||
		(libs && rz_pvector_find((RzPVector *)libs, "mscoree.dll", compare_strings, NULL))) {
		ret->lang = "cil";
	}
	if (libs && rz_pvector_find((RzPVector *)libs, "msvbvm60.dll", compare_strings, NULL)) {
		ret->lang = "vb";
	}

	if (PE_(bin_pe_is_dll)(bf->o->bin_obj)) {
		ret->type = rz_str_dup("DLL (Dynamic Link Library)");
	} else {
		ret->type = rz_str_dup("EXEC (Executable file)");
	}
	claimed_checksum = PE_(bin_pe_get_claimed_checksum)(bf->o->bin_obj);
	actual_checksum = PE_(bin_pe_get_actual_checksum)(bf->o->bin_obj);
	pe_overlay = sdb_num_get(bin->kv, "pe_overlay.size");
	ret->bits = PE_(bin_pe_get_bits)(bf->o->bin_obj);
	ret->big_endian = PE_(bin_pe_is_big_endian)(bf->o->bin_obj);
	ret->dbg_info = 0;
	ret->has_canary = PE_(bin_pe_has_canary)(bf->o->bin_obj);
	ret->has_nx = haschr(bin, IMAGE_DLL_CHARACTERISTICS_NX_COMPAT);
	ret->has_pie = PE_(bin_pe_is_pie)(bf->o->bin_obj);
	ret->claimed_checksum = rz_str_newf("0x%08x", claimed_checksum);
	ret->actual_checksum = rz_str_newf("0x%08x", actual_checksum);
	ret->pe_overlay = pe_overlay > 0;
	ret->is_signed = bin ? bin->is_signed : false;
	Sdb *db = sdb_ns(bf->sdb, "pe", true);
	sdb_bool_set(db, "canary", ret->has_canary);
	sdb_bool_set(db, "highva", haschr(bin, IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA));
	sdb_bool_set(db, "aslr", haschr(bin, IMAGE_DLL_CHARACTERISTICS_DYNAMIC_BASE));
	sdb_bool_set(db, "forceintegrity", haschr(bin, IMAGE_DLL_CHARACTERISTICS_FORCE_INTEGRITY));
	sdb_bool_set(db, "nx", haschr(bin, IMAGE_DLL_CHARACTERISTICS_NX_COMPAT));
	sdb_bool_set(db, "isolation", !haschr(bin, IMAGE_DLLCHARACTERISTICS_NO_ISOLATION));
	sdb_bool_set(db, "seh", !haschr(bin, IMAGE_DLLCHARACTERISTICS_NO_SEH));
	sdb_bool_set(db, "bind", !haschr(bin, IMAGE_DLLCHARACTERISTICS_NO_BIND));
	sdb_bool_set(db, "appcontainer", haschr(bin, IMAGE_DLLCHARACTERISTICS_APPCONTAINER));
	sdb_bool_set(db, "wdmdriver", haschr(bin, IMAGE_DLLCHARACTERISTICS_WDM_DRIVER));
	sdb_bool_set(db, "guardcf", haschr(bin, IMAGE_DLLCHARACTERISTICS_GUARD_CF));
	sdb_bool_set(db, "terminalserveraware", haschr(bin, IMAGE_DLLCHARACTERISTICS_TERMINAL_SERVER_AWARE));
	sdb_num_set(db, "bits", ret->bits);
	sdb_set(db, "claimed_checksum", ret->claimed_checksum);
	sdb_set(db, "actual_checksum", ret->actual_checksum);
	sdb_bool_set(db, "is_authhash_valid", PE_(bin_pe_is_authhash_valid)(bf->o->bin_obj));

	ret->has_va = true;

	if (PE_(bin_pe_is_stripped_debug)(bf->o->bin_obj)) {
		ret->dbg_info |= RZ_BIN_DBG_STRIPPED;
	}
	if (PE_(bin_pe_is_stripped_line_nums)(bf->o->bin_obj)) {
		ret->dbg_info |= RZ_BIN_DBG_LINENUMS;
	}
	if (PE_(bin_pe_is_stripped_local_syms)(bf->o->bin_obj)) {
		ret->dbg_info |= RZ_BIN_DBG_SYMS;
	}
	if (PE_(bin_pe_is_stripped_relocs)(bf->o->bin_obj)) {
		ret->dbg_info |= RZ_BIN_DBG_RELOCS;
	}
	const SDebugInfo *di = PE_(bin_pe_get_debug_data)(bf->o->bin_obj);
	if (di) {
		ret->guid = rz_str_ndup(di->guidstr, GUIDSTR_LEN);
		if (ret->guid) {
			ret->debug_file_name = rz_str_ndup(di->file_name, DBG_FILE_NAME_LEN);
			if (!ret->debug_file_name) {
				RZ_FREE(ret->guid);
			}
		}
	}

	return ret;
}

static ut64 pe_get_vaddr(RzBinFile *bf, ut64 baddr, ut64 paddr, ut64 vaddr) {
	return baddr + vaddr;
}

static RzPVector /*<RzBinFileHash *>*/ *pe_compute_hashes(RzBinFile *bf) {
	RzPVector *file_hashes = rz_pvector_new((RzPVectorFree)rz_bin_file_hash_free);
	const char *authentihash = PE_(bin_pe_get_authentihash)(bf->o->bin_obj);
	if (authentihash) {
		RzBinFileHash *authhash = RZ_NEW0(RzBinFileHash);
		if (authhash) {
			authhash->type = rz_str_dup("authentihash");
			authhash->hex = rz_str_dup(authentihash);
			rz_pvector_push(file_hashes, authhash);
		}
	}

	return file_hashes;
}

/**
 * \brief Returns the address of an item of the .NET metadata, used to disassemble CIL
 *
 * \param bf The binary file
 * \param type 'd' for the code of a MethodDef, 's' for a string of the \#US heap
 * \param idx Row of the method, or offset of the string in the heap
 * \return The address, or UT64_MAX when there is no such item
 */
static ut64 pe_get_offset(RzBinFile *bf, int type, int idx) {
	rz_return_val_if_fail(bf && bf->o, UT64_MAX);
	const PeObj *bin = bf->o->bin_obj;
	if (!bin || !bin->clr || idx <= 0 || (ut32)idx > DOTNET_TOKEN_RID_MASK) {
		return UT64_MAX;
	}
	ut64 vaddr = UT64_MAX;
	if (type == 'd') {
		vaddr = PE_(bin_pe_get_clr_methoddef_offset)(bin, idx);
	} else if (type == 's') {
		vaddr = PE_(bin_pe_get_clr_us_offset)(bin, idx);
	}
	return vaddr == UT64_MAX ? UT64_MAX : rz_bin_object_addr_with_base(bf->o, vaddr);
}

/**
 * \brief Returns the name of an item of the .NET metadata, used to disassemble CIL
 *
 * \param bf The binary file
 * \param type 'c' TypeDef, 't' TypeRef, 'T' TypeSpec, 'd' MethodDef, 'M' MethodSpec,
 *             'm' MemberRef, 'f' Field or 's' string of the \#US heap
 * \param idx Row of the table, or offset of the string in the heap
 * \return The name, or the quoted string; NULL when there is no such item
 */
static RZ_OWN char *pe_get_name(RzBinFile *bf, int type, int idx) {
	rz_return_val_if_fail(bf && bf->o, NULL);
	const PeObj *bin = bf->o->bin_obj;
	if (!bin || !bin->clr || idx <= 0 || (ut32)idx > DOTNET_TOKEN_RID_MASK) {
		return NULL;
	}
	ut32 table = 0;
	switch (type) {
	case 'c':
		table = DOTNET_TABLE_TYPE_DEF;
		break;
	case 'd':
		table = DOTNET_TABLE_METHOD_DEF;
		break;
	case 'm':
		table = DOTNET_TABLE_MEMBER_REF;
		break;
	case 'f':
		table = DOTNET_TABLE_FIELD;
		break;
	case 't':
		table = DOTNET_TABLE_TYPE_REF;
		break;
	case 'T':
		table = DOTNET_TABLE_TYPE_SPEC;
		break;
	case 'M':
		table = DOTNET_TABLE_METHOD_SPEC;
		break;
	case 's':
		table = DOTNET_TOKEN_USER_STRING;
		break;
	default:
		return NULL;
	}
	return rz_bin_dotnet_resolve_token(bin->clr, DOTNET_TOKEN_MAKE(table, idx));
}

static RzPVector /*<RzBinClass *>*/ *pe_classes(RzBinFile *bf) {
	rz_return_val_if_fail(bf && bf->o && bf->o->bin_obj, NULL);
	return PE_(bin_pe_get_clr_classes)(bf->o->bin_obj);
}

/**
 * \brief Appends exception handlers to the try/catch of a file
 *
 * \param exceptions The handlers, with RVAs; can be NULL
 * \param base Base address of the file
 * \param out The try/catch entries are appended here
 */
static void add_trycatch(RZ_NULLABLE const RzVector /*<PeException>*/ *exceptions, ut64 base,
	RZ_NONNULL RzPVector /*<RzBinTrycatch *>*/ *out) {
	if (!exceptions) {
		return;
	}
	const PeException *e;
	rz_vector_foreach (exceptions, e) {
		RzBinTrycatch *tc = rz_bin_trycatch_new(e->source + base, e->from + base, e->to + base, e->handler + base, e->has_filter ? e->filter + base : 0);
		if (!tc || !rz_pvector_push(out, tc)) {
			rz_bin_trycatch_free(tc);
			break;
		}
	}
}

/**
 * \brief Returns the handlers of the x64 exception data and of the .NET methods
 */
static RzPVector /*<RzBinTrycatch *>*/ *pe_trycatch(RzBinFile *bf) {
	rz_return_val_if_fail(bf && bf->o && bf->o->bin_obj, NULL);
	const PeObj *bin = bf->o->bin_obj;
	if (!bin->exceptions && !bin->clr_exceptions) {
		return NULL;
	}
	RzPVector *tc_vec = rz_pvector_new((RzPVectorFree)rz_bin_trycatch_free);
	if (!tc_vec) {
		return NULL;
	}
	add_trycatch(bin->exceptions, bf->o->opts.baseaddr, tc_vec);
	add_trycatch(bin->clr_exceptions, bf->o->opts.baseaddr, tc_vec);
	return tc_vec;
}

/**
 * \brief Adds the strings of the \#US heap of the .NET metadata that the search did not find
 * \param bin The PE object
 * \param out The strings found by the search
 */
static void add_clr_user_strings(RZ_NONNULL const PeObj *bin, RZ_NONNULL RzPVector /*<RzBinString *>*/ *out) {
	const RzVector *clr_strings = PE_(bin_pe_get_clr_user_strings)(bin);
	if (!clr_strings) {
		return;
	}
	RzSetU *seen = rz_set_u_new();
	if (!seen) {
		return;
	}
	void **it;
	rz_pvector_foreach (out, it) {
		RzBinString *existing = *it;
		rz_set_u_add(seen, existing->paddr);
	}
	const PeClrString *string;
	rz_vector_foreach (clr_strings, string) {
		if (rz_set_u_contains(seen, string->paddr)) {
			continue;
		}
		RzBinString *bs = RZ_NEW0(RzBinString);
		if (!bs) {
			break;
		}
		bs->string = rz_str_dup(string->string);
		bs->paddr = string->paddr;
		bs->vaddr = string->vaddr;
		bs->size = string->size;
		bs->length = string->length;
		bs->type = RZ_STRING_ENC_UTF16LE;
		if (!bs->string || !rz_pvector_push(out, bs)) {
			rz_bin_string_free(bs);
			break;
		}
		rz_set_u_add(seen, string->paddr);
	}
	rz_set_u_free(seen);
}

static RzPVector /*<RzBinString *>*/ *pe_strings(RzBinFile *bf) {
	RzBinStringSearchOpt opt;
	rz_bin_string_search_opt_init(&opt);
	opt.mode = RZ_BIN_STRING_SEARCH_MODE_AUTO;
	opt.min_length = RZ_BIN_STRING_SEARCH_MIN_STRING;
	// Sticking with string guessing for now.
	// PE doesn't specifiy the encoding, but commonly it is UTF-8 for symbol names
	// and such, but UTF-16-le for Windows strings.
	// Doing two searches here is easily possible
	// but breaks a few tests which need investigation.
	// So it should be done in a separated PR.
	opt.string_encoding = RZ_STRING_ENC_GUESS;

	RzPVector *strings = rz_bin_file_strings(bf, &opt);
	if (!strings) {
		RZ_LOG_ERROR("Failed to search for strings. Abort.\n");
		return NULL;
	}
	add_clr_user_strings(bf->o->bin_obj, strings);
	return strings;
}
