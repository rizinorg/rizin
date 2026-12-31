// SPDX-FileCopyrightText: 2019-2025 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2014-2019 Fedor Sakharov <fedor.sakharov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_types.h>
#include <rz_util.h>
#include <rz_lib.h>
#include <rz_bin.h>
#include <rz_util/ht_uu.h>

#include "coff/coff.h"
#include "../i/private.h"

#define VFILE_NAME_RELOC_TARGETS "reloc-targets"
#define VFILE_NAME_PATCHED       "patched"

static void coff_populate_symbols(RzBinFile *bf);

static Sdb *coff_get_sdb(RzBinFile *bf) {
	RzBinObject *o = bf->o;
	if (!o) {
		return NULL;
	}
	struct rz_bin_coff_obj *bin = (struct rz_bin_coff_obj *)o->bin_obj;
	if (bin->kv) {
		return bin->kv;
	}
	return NULL;
}

static bool coff_is_stripped(struct rz_bin_coff_obj *obj) {
	return !!(obj->hdr.f_flags & (COFF_FLAGS_TI_F_RELFLG | COFF_FLAGS_TI_F_LNNO | COFF_FLAGS_TI_F_LSYMS));
}

static bool coff_check_buffer(RzBuffer *buf) {
	return rz_coff_supported_arch(buf);
}

static bool coff_load_buffer(RzBinFile *bf, RzBinObject *obj, RzBuffer *buf, Sdb *sdb) {
	obj->bin_obj = rz_bin_coff_new_buf(buf);
	return obj->bin_obj != NULL;
}

static void coff_destroy(RzBinFile *bf) {
	rz_bin_coff_free((struct rz_bin_coff_obj *)bf->o->bin_obj);
}

#define DTYPE_IS_FUNCTION(type) (COFF_SYM_GET_DTYPE(type) == COFF_SYM_DTYPE_FUNCTION)

static bool is_imported_symbol(struct coff_symbol *s) {
	return s->n_scnum == COFF_SYM_SCNUM_UNDEF && s->n_sclass == COFF_SYM_CLASS_EXTERNAL;
}

/**
 * \brief Tells whether the object is a TI COFF: COFF1/COFF2 (0xc1/0xc2) or the
 * first-generation COFF0 of the C1x/C2x/C5x, whose target id is the magic.
 * \param obj The COFF object
 * \return true for a TI COFF
 */
static bool coff_is_ti_magic(RZ_NONNULL const struct rz_bin_coff_obj *obj) {
	return obj->hdr.f_magic == COFF_FILE_MACHINE_TI_1 || obj->hdr.f_magic == COFF_FILE_MACHINE_TI_2 ||
		obj->hdr.f_magic == COFF_FILE_TARGET_TI_TMS320C1x2x5x;
}

/**
 * Symbols the TI linker defines at the bounds of the sections (besides their
 * ___name__ forms, matched by coff_is_ti_linker_symbol()).
 */
static const char *const coff_ti_linker_section_bound_symbols[] = {
	".text", ".data", ".bss", "etext", "edata", "end", "cinit", "pinit", "binit",
	"__STACK_END", "__SYSSTACK_END", "$bss"
};

/**
 * \brief Tells whether a symbol is one the TI linker defines at the bounds of
 * the sections: .text / .data / .bss, etext / edata / end, cinit / pinit /
 * binit, __STACK_END / __SYSSTACK_END, the ___name__ forms of all of them
 * (___text__, ___etext__, ...) and the C6000 $bss. The linker leaves them
 * untyped, as the assembler leaves its labels: only the name tells them apart.
 * \param bin The COFF object
 * \param s The COFF symbol
 * \param name Its name
 * \return true for a linker defined symbol of a linked file
 */
static bool coff_is_ti_linker_symbol(RZ_NONNULL const struct rz_bin_coff_obj *bin, RZ_NONNULL const struct coff_symbol *s, RZ_NONNULL const char *name) {
	if (!(bin->hdr.f_flags & COFF_FLAGS_TI_F_EXEC) || s->n_type) {
		return false;
	}
	// "___x__" has at least six characters
	if (rz_str_nlen(name, 6) == 6 && rz_str_startswith(name, "___") && rz_str_endswith(name, "__")) {
		return true;
	}
	for (size_t i = 0; i < RZ_ARRAY_SIZE(coff_ti_linker_section_bound_symbols); i++) {
		if (!strcmp(name, coff_ti_linker_section_bound_symbols[i])) {
			return true;
		}
	}
	return false;
}

static bool coff_fill_bin_symbol(RzBin *rbin, struct rz_bin_coff_obj *bin, size_t idx, RzBinSymbol **sym) {
	RzBinSymbol *ptr = *sym;
	struct coff_scn_hdr *sc_hdr = NULL;
	if (idx < 0 || idx > bin->hdr.f_nsyms) {
		return false;
	}
	if (!bin->symbols) {
		return false;
	}
	char tmpbuf[32];
	struct coff_symbol *s = rz_vector_index_ptr(bin->symbols, idx);
	char *coffname = rz_coff_symbol_name(bin, (const ut8 *)&s->n_name);
	if (!coffname) {
		return false;
	}
	ptr->size = 4;
	ptr->ordinal = 0;
	ptr->name = coffname;
	ptr->forwarder = "NONE";
	ptr->bind = RZ_BIN_BIND_LOCAL_STR;
	ptr->is_imported = is_imported_symbol(s);
	ptr->vaddr = UT64_MAX;
	if (s->n_scnum < bin->hdr.f_nscns + 1 && s->n_scnum > 0) {
		// first index is 0 that is why -1
		sc_hdr = rz_vector_index_ptr(bin->scn_hdrs, s->n_scnum - 1);
		// In a fully linked executable (F_EXEC), a defined symbol's n_value is
		// already the absolute virtual address, so it must not be re-based onto
		// the section VA (that would double-count). The file offset is the
		// section's file pointer plus the symbol's offset within the section.
		if ((bin->hdr.f_flags & COFF_FLAGS_TI_F_EXEC) != 0) {
			const ut32 loadable = COFF_SCN_CNT_CODE | COFF_SCN_CNT_INIT_DATA | COFF_SCN_CNT_UNIN_DATA;
			if (sc_hdr->s_flags & loadable) {
				const ut32 scale = rz_coff_addr_scale(bin);
				ptr->vaddr = (ut64)s->n_value * scale;
				ptr->paddr = sc_hdr->s_scnptr + (ut64)(s->n_value - sc_hdr->s_vaddr) * scale;
			} else {
				// Symbol belongs to a non-loadable section (DWARF/debug, build
				// attributes, .pinit). Its n_value is not an address in the
				// loaded target space: TI in particular emits many .debug_line
				// entries whose n_value is the *code* address of a source line.
				// Placing those as flags drops a label in the middle of a real
				// instruction, and "asm.flags.middle" then splits the
				// instruction there and desyncs all following disassembly. Keep
				// the symbol for reference but give it no loadable vaddr.
				ptr->vaddr = UT64_MAX;
				ptr->paddr = sc_hdr->s_scnptr + s->n_value;
			}
		} else {
			const ut32 loadable = COFF_SCN_CNT_CODE | COFF_SCN_CNT_INIT_DATA | COFF_SCN_CNT_UNIN_DATA;
			const ut32 scale = (sc_hdr->s_flags & loadable) ? rz_coff_addr_scale(bin) : 1;
			ptr->paddr = sc_hdr->s_scnptr + (ut64)s->n_value * scale;
			if (bin->scn_va) {
				ptr->vaddr = bin->scn_va[s->n_scnum - 1] + (ut64)s->n_value * scale;
			}
		}
	}
	if (ptr->is_imported) {
		// if the symbol is an import and it will be assigned an artificial target,
		// assign this target as the vaddr of the symbol.
		bool found;
		ut64 imp_idx = ht_uu_find(bin->imp_index, idx, &found);
		if (found) {
			ptr->vaddr = rz_coff_import_index_addr(bin, imp_idx);
		}
	}

	const bool is_ti = coff_is_ti_magic(bin);
	switch (s->n_sclass) {
	case COFF_SYM_CLASS_FUNCTION:
		ptr->type = RZ_BIN_TYPE_FUNC_STR;
		break;
	case COFF_SYM_CLASS_FILE:
		ptr->type = RZ_BIN_TYPE_FILE_STR;
		break;
	case COFF_SYM_CLASS_SECTION:
		ptr->type = RZ_BIN_TYPE_SECTION_STR;
		break;
	case COFF_SYM_CLASS_EXTERNAL:
		if (s->n_scnum == COFF_SYM_SCNUM_UNDEF) {
			ptr->paddr = UT64_MAX;
			ptr->bind = "NONE";
		} else {
			ptr->bind = RZ_BIN_BIND_GLOBAL_STR;
		}
		/* DTYPE_IS_FUNCTION checks the n_type ISFCN bit, which C and
		 * C++ compilers set on function symbols. Assembler-emitted
		 * globals (TI asm55/cl55, GAS COFF output) don't always set
		 * that bit, but they're nonetheless functions when their
		 * containing section has CNT_CODE. Promote them so analysis
		 * (aa) sees real functions instead of unknown globals.
		 *
		 * The TI linker defines untyped symbols at the bounds of the
		 * sections: they are section symbols, else they name the
		 * function at the same address (also a data one, on the
		 * separate program and data spaces of the C54x).
		 *
		 * The 'main' name override predates this and stays as the
		 * last-resort fallback for files where neither the type bit
		 * nor section flags are reliable. */
		if (is_ti && sc_hdr && coff_is_ti_linker_symbol(bin, s, coffname)) {
			ptr->type = RZ_BIN_TYPE_SECTION_STR;
			break;
		}
		ptr->type = (DTYPE_IS_FUNCTION(s->n_type) ||
				    (sc_hdr && (sc_hdr->s_flags & COFF_SCN_CNT_CODE)) ||
				    !strcmp(coffname, "main"))
			? RZ_BIN_TYPE_FUNC_STR
			: RZ_BIN_TYPE_UNKNOWN_STR;
		break;
	case COFF_SYM_CLASS_STATIC:
		if (s->n_scnum == COFF_SYM_SCNUM_ABS) {
			ptr->type = "ABS";
			ptr->paddr = UT64_MAX;
			char *newname = rz_str_newf("%s-0x%08x", coffname, s->n_value);
			if (newname) {
				free(ptr->name);
				ptr->name = newname;
			}
		} else if (sc_hdr && !memcmp(sc_hdr->s_name, s->n_name, 8)) {
			ptr->type = RZ_BIN_TYPE_SECTION_STR;
		} else {
			ptr->type = DTYPE_IS_FUNCTION(s->n_type)
				? RZ_BIN_TYPE_FUNC_STR
				: RZ_BIN_TYPE_UNKNOWN_STR;
		}
		break;
	case COFF_SYM_CLASS_LABEL:
		ptr->type = "LABEL";
		ptr->size = 0;
		break;
	default:
		ptr->type = rz_str_constpool_get(&rbin->constpool, rz_strf(tmpbuf, "%i", s->n_sclass));
		break;
	}
	return true;
}

static RzBinImport *coff_fill_bin_import(struct rz_bin_coff_obj *bin, size_t idx) {
	RzBinImport *ptr = RZ_NEW0(RzBinImport);
	if (!ptr || idx < 0 || idx > bin->hdr.f_nsyms) {
		free(ptr);
		return NULL;
	}
	struct coff_symbol *s = rz_vector_index_ptr(bin->symbols, idx);
	if (!is_imported_symbol(s)) {
		free(ptr);
		return NULL;
	}
	char *coffname = rz_coff_symbol_name(bin, (const ut8 *)s->n_name);
	if (!coffname) {
		free(ptr);
		return NULL;
	}
	ptr->name = coffname;
	ptr->bind = "NONE";
	ptr->type = DTYPE_IS_FUNCTION(s->n_type)
		? RZ_BIN_TYPE_FUNC_STR
		: RZ_BIN_TYPE_UNKNOWN_STR;
	return ptr;
}

static RzPVector /*<RzBinAddr *>*/ *coff_entries(RzBinFile *bf) {
	struct rz_bin_coff_obj *obj = (struct rz_bin_coff_obj *)bf->o->bin_obj;
	RzPVector *ret;
	if (!(ret = rz_pvector_new(free))) {
		return NULL;
	}
	RzBinAddr *ptr = rz_coff_get_entry(obj);
	if (ptr) {
		rz_pvector_push(ret, ptr);
	}
	return ret;
}

/**
 * \brief Finds the address of a special symbol: main is the defined function
 * symbol "main", or "_main" for the compilers that prefix the C names with
 * an underscore (TI, x86)
 * \param bf The COFF file
 * \param type The special symbol
 * \return The address, or NULL when the file has no such symbol
 */
static RZ_OWN RzBinAddr *coff_binsym(RZ_NONNULL RzBinFile *bf, RzBinSpecialSymbol type) {
	rz_return_val_if_fail(bf && bf->o, NULL);
	struct rz_bin_coff_obj *obj = bf->o->bin_obj;
	if (type != RZ_BIN_SPECIAL_SYMBOL_MAIN || !obj || !obj->symbols) {
		return NULL;
	}
	coff_populate_symbols(bf);
	const RzBinSymbol *found = NULL;
	for (size_t i = 0; i < obj->hdr.f_nsyms; i++) {
		const RzBinSymbol *sym = ht_up_find(obj->sym_ht, i, NULL);
		const struct coff_symbol *csym = rz_vector_index_ptr(obj->symbols, i);
		i += csym->n_numaux;
		if (!sym || sym->is_imported || sym->vaddr == UT64_MAX || !sym->name ||
			!sym->type || strcmp(sym->type, RZ_BIN_TYPE_FUNC_STR)) {
			continue;
		}
		if (!strcmp(sym->name, "main")) {
			found = sym;
			break;
		}
		if (!found && !strcmp(sym->name, "_main")) {
			found = sym;
		}
	}
	if (!found) {
		return NULL;
	}
	RzBinAddr *ret = RZ_NEW0(RzBinAddr);
	if (!ret) {
		return NULL;
	}
	ret->vaddr = found->vaddr;
	ret->paddr = found->paddr;
	ret->type = RZ_BIN_SPECIAL_SYMBOL_MAIN;
	return ret;
}

static RzPVector /*<RzBinVirtualFile *>*/ *coff_virtual_files(RzBinFile *bf) {
	RzPVector *r = rz_pvector_new((RzPVectorFree)rz_bin_virtual_file_free);
	if (!r) {
		return NULL;
	}
	RzBinObject *o = bf->o;
	struct rz_bin_coff_obj *obj = o ? o->bin_obj : NULL;
	if (!obj) {
		return r;
	}
	coff_populate_symbols(bf); // the patching depends on symbols to be available
	// virtual file for reloc targets (where the relocs will point into)
	ut64 rtmsz = rz_coff_get_reloc_targets_vfile_size(obj);
	if (rtmsz) {
		RzBuffer *buf = rz_buf_new_empty(rtmsz);
		if (!buf) {
			return r;
		}
		RzBinVirtualFile *vf = RZ_NEW0(RzBinVirtualFile);
		if (!vf) {
			return r;
		}
		vf->buf = buf;
		vf->buf_owned = true;
		vf->name = rz_str_dup(VFILE_NAME_RELOC_TARGETS);
		rz_pvector_push(r, vf);
	}
	// virtual file mirroring the raw file, but with relocs patched
	RzBuffer *buf_patched = rz_coff_get_patched_buf(obj);
	if (buf_patched) {
		RzBinVirtualFile *vf = RZ_NEW0(RzBinVirtualFile);
		if (!vf) {
			return r;
		}
		vf->buf = buf_patched;
		vf->name = rz_str_dup(VFILE_NAME_PATCHED);
		rz_pvector_push(r, vf);
	}
	return r;
}

static ut32 coff_guess_perms_from_section_name(const char *section_name, ut32 flags) {
	// this function should be called only if rz_coff_perms_from_section_flags
	// returns an 0 permission flag, which is unusual.
	if (flags & COFF_SCN_CNT_UNIN_DATA) {
		// no bytes in the file, so RAM: TI's .ebss, .stack and the peripheral frames
		return RZ_PERM_RW;
	}
	if (RZ_STR_ISEMPTY(section_name)) {
		RZ_LOG_WARN("coff: found a no-named section with no permissions\n");
		return RZ_PERM_R;
	} else if (RZ_STR_EQ(section_name, ".text")) {
		return RZ_PERM_RX;
	} else if (RZ_STR_EQ(section_name, ".data")) {
		return RZ_PERM_RW;
	} else if (RZ_STR_EQ(section_name, ".bss")) {
		return RZ_PERM_RW;
	}
	RZ_LOG_INFO("coff: unhandled section '%s' with no permissions\n", section_name);
	return RZ_PERM_R;
}

/**
 * \brief Creates the map of a section
 * \param obj The COFF object
 * \param hdr The section header
 * \param idx The index of the section
 * \return The map, or NULL on allocation failure
 */
static RZ_OWN RzBinMap *coff_map_from_section(RZ_NONNULL struct rz_bin_coff_obj *obj, RZ_NONNULL const struct coff_scn_hdr *hdr, size_t idx) {
	RzBinMap *ptr = RZ_NEW0(RzBinMap);
	if (!ptr) {
		return NULL;
	}
	const ut32 loadable = COFF_SCN_CNT_CODE | COFF_SCN_CNT_INIT_DATA | COFF_SCN_CNT_UNIN_DATA;
	ptr->name = rz_coff_symbol_name(obj, (const ut8 *)hdr->s_name);
	// Only loadable sections are counted in target address units; debug
	// sections are byte streams even on a word-addressed target.
	const ut32 scale = (hdr->s_flags & loadable) ? rz_coff_addr_scale(obj) : 1;
	ptr->vsize = (ut64)hdr->s_size * scale;
	// uninitialized data (.bss, .stack, ...) has no bytes in the file
	ptr->psize = (hdr->s_flags & COFF_SCN_CNT_UNIN_DATA) && !hdr->s_scnptr ? 0 : ptr->vsize;
	ptr->paddr = hdr->s_scnptr;
	if (obj->scn_va) {
		ptr->vaddr = obj->scn_va[idx];
	}
	ptr->perm = rz_coff_perms_from_section_flags(hdr->s_flags);
	if (!ptr->perm) {
		ptr->perm = coff_guess_perms_from_section_name(ptr->name, hdr->s_flags);
	}
	if (hdr->s_nreloc) {
		ptr->vfile_name = rz_str_dup(VFILE_NAME_PATCHED);
	}
	return ptr;
}

/**
 * \brief Creates the maps of the loaded sections; on the TI targets the code
 * ones come last, to be above the data ones of the separate data space
 * \param bf The COFF file
 * \return The maps, or NULL on allocation failure
 */
static RZ_OWN RzPVector /*<RzBinMap *>*/ *coff_maps(RZ_NONNULL RzBinFile *bf) {
	RzPVector *ret = rz_pvector_new((RzPVectorFree)rz_bin_map_free);
	if (!ret) {
		return NULL;
	}
	RzBinObject *o = bf->o;
	struct rz_bin_coff_obj *obj = o ? o->bin_obj : NULL;
	if (!obj || !obj->scn_hdrs) {
		return ret;
	}
	coff_populate_symbols(bf);

	// In a linked executable, non-loadable sections (DWARF/debug, build
	// attributes, .pinit) carry s_vaddr == 0. Mapping them would place them at
	// VA 0 and, given their size, shadow the real low-addressed loadable
	// sections (e.g. .text at 0x100), so reads there return debug bytes. Only
	// map sections that are actually loaded into the target address space:
	// those carrying code or initialized/uninitialized data.
	const bool is_exec = (obj->hdr.f_flags & COFF_FLAGS_TI_F_EXEC) != 0;
	const ut32 loadable = COFF_SCN_CNT_CODE | COFF_SCN_CNT_INIT_DATA | COFF_SCN_CNT_UNIN_DATA;
	// The TI DSPs have separate program and data spaces, which the linker can
	// fill at the same addresses (e.g. the .stack of the C28x at 0 over its
	// .text at 0x80): the code maps come last, to be above the data ones.
	const bool is_ti = coff_is_ti_magic(obj);
	for (size_t pass = 0; pass < (is_ti ? 2 : 1); pass++) {
		size_t i = 0;
		CoffScnHdr *hdr;
		rz_vector_enumerate (obj->scn_hdrs, hdr, i) {
			if (is_exec && !(hdr->s_flags & loadable)) {
				continue;
			}
			const bool is_code = hdr->s_flags & COFF_SCN_CNT_CODE;
			if (is_ti && is_code != (pass == 1)) {
				continue;
			}
			RzBinMap *ptr = coff_map_from_section(obj, hdr, i);
			if (!ptr) {
				return ret;
			}
			rz_pvector_push(ret, ptr);
		}
	}
	ut64 rtmsz = rz_coff_get_reloc_targets_vfile_size(obj);
	if (rtmsz) {
		// virtual file for reloc targets (where the relocs will point into)
		RzBinMap *map = RZ_NEW0(RzBinMap);
		if (!map) {
			return ret;
		}
		map->name = rz_str_dup("reloc-targets");
		map->paddr = 0;
		map->psize = rtmsz;
		map->vaddr = rz_coff_get_reloc_targets_map_base(obj);
		map->vsize = rtmsz;
		map->perm = RZ_PERM_R;
		map->vfile_name = rz_str_dup(VFILE_NAME_RELOC_TARGETS);
		rz_pvector_push_front(ret, map);
	}
	return ret;
}

static RzPVector /*<RzBinSection *>*/ *coff_sections(RzBinFile *bf) {
	struct rz_bin_coff_obj *obj = (struct rz_bin_coff_obj *)bf->o->bin_obj;
	RzPVector *ret = rz_pvector_new((RzPVectorFree)rz_bin_section_free);
	if (!ret) {
		return NULL;
	}
	if (!obj || !obj->scn_hdrs) {
		return ret;
	}

	size_t i = 0;
	CoffScnHdr *scn_hdr;
	rz_vector_enumerate (obj->scn_hdrs, scn_hdr, i) {
		RzBinSection *ptr = RZ_NEW0(RzBinSection);
		if (!ptr) {
			return ret;
		}
		ptr->name = rz_coff_symbol_name(obj, (const ut8 *)scn_hdr->s_name);
		if (strstr(ptr->name, "data") || !strcmp(ptr->name, ".const") || !strcmp(ptr->name, ".econst")) {
			// .const (and .econst, its far version of the C28x) has the read-only data
			// of the TI compilers (i.e. the strings)
			ptr->is_data = true;
		}
		const ut32 loadable = COFF_SCN_CNT_CODE | COFF_SCN_CNT_INIT_DATA | COFF_SCN_CNT_UNIN_DATA;
		const ut32 scale = (scn_hdr->s_flags & loadable) ? rz_coff_addr_scale(obj) : 1;
		ptr->size = (ut64)scn_hdr->s_size * scale;
		ptr->vsize = (ut64)scn_hdr->s_size * scale;
		ptr->paddr = scn_hdr->s_scnptr;
		ptr->flags = scn_hdr->s_flags;
		if (obj->scn_va) {
			ptr->vaddr = obj->scn_va[i];
		}
		ptr->perm = rz_coff_perms_from_section_flags(ptr->flags);
		if (!ptr->perm) {
			ptr->perm = coff_guess_perms_from_section_name(ptr->name, ptr->flags);
		}
		rz_pvector_push(ret, ptr);
	}
	return ret;
}

static void coff_populate_imports(struct rz_bin_coff_obj *obj) {
	if (ht_uu_size(obj->imp_index) || !obj->symbols) {
		return;
	}
	int ord = 0;
	ut64 imp_idx = 0;
	for (size_t i = 0; i < obj->hdr.f_nsyms; i++) {
		RzBinImport *ptr = coff_fill_bin_import(obj, i);
		if (ptr) {
			ptr->ordinal = ord++;
			ht_up_insert(obj->imp_ht, (ut64)i, ptr);
			ht_uu_insert(obj->imp_index, (ut64)i, imp_idx++);
		}
		struct coff_symbol *sym = rz_vector_index_ptr(obj->symbols, i);
		i += sym->n_numaux;
	}
}

static void coff_populate_symbols(RzBinFile *bf) {
	struct rz_bin_coff_obj *obj = (struct rz_bin_coff_obj *)bf->o->bin_obj;
	if (ht_up_size(obj->sym_ht) || !obj->symbols) {
		return;
	}
	coff_populate_imports(obj);
	for (size_t i = 0; i < obj->hdr.f_nsyms; i++) {
		RzBinSymbol *ptr = RZ_NEW0(RzBinSymbol);
		if (!ptr) {
			break;
		}
		if (coff_fill_bin_symbol(bf->rbin, obj, i, &ptr)) {
			ht_up_insert(obj->sym_ht, (ut64)i, ptr);
		} else {
			free(ptr);
		}

		struct coff_symbol *sym = rz_vector_index_ptr(obj->symbols, i);
		i += sym->n_numaux;
	}
}

static RzPVector /*<RzBinSymbol *>*/ *coff_symbols(RzBinFile *bf) {
	struct rz_bin_coff_obj *obj = (struct rz_bin_coff_obj *)bf->o->bin_obj;
	RzPVector *ret = rz_pvector_new((RzPVectorFree)rz_bin_symbol_free);
	if (!ret) {
		return NULL;
	}
	if (obj->symbols) {
		coff_populate_symbols(bf);
		for (size_t i = 0; i < obj->hdr.f_nsyms; i++) {
			RzBinSymbol *ptr = ht_up_find(obj->sym_ht, i, NULL);
			if (ptr) {
				rz_pvector_push(ret, ptr);
			}
			struct coff_symbol *sym = rz_vector_index_ptr(obj->symbols, i);
			i += sym->n_numaux;
		}
	}
	return ret;
}

static RzPVector /*<RzBinImport *>*/ *coff_imports(RzBinFile *bf) {
	int i;
	struct rz_bin_coff_obj *obj = (struct rz_bin_coff_obj *)bf->o->bin_obj;
	RzPVector *ret = rz_pvector_new((RzListFree)rz_bin_import_free);
	if (!ret) {
		return NULL;
	}
	if (obj->symbols) {
		coff_populate_imports(obj);
		for (i = 0; i < obj->hdr.f_nsyms; i++) {
			RzBinImport *ptr = ht_up_find(obj->imp_ht, i, NULL);
			if (ptr) {
				rz_pvector_push(ret, ptr);
			}

			struct coff_symbol *sym = rz_vector_index_ptr(obj->symbols, i);
			i += sym->n_numaux;
		}
	}
	return ret;
}

static RzPVector /*<RzBinReloc *>*/ *coff_relocs(RzBinFile *bf) {
	coff_populate_symbols(bf);
	return rz_coff_get_relocs(bf->o->bin_obj);
}

/**
 * \brief Searches the strings in the encoding of the target, when it decides it.
 * \param bf The file
 * \return The strings, or NULL to search them with the default options
 */
static RzPVector /*<RzBinString *>*/ *coff_strings(RzBinFile *bf) {
	struct rz_bin_coff_obj *obj = bf && bf->o ? bf->o->bin_obj : NULL;
	if (!obj) {
		return NULL;
	}
	RzStrEnc encoding = rz_coff_string_encoding(obj);
	return encoding == RZ_STRING_ENC_GUESS ? NULL : rz_bin_file_strings_encoded(bf, encoding);
}

static RzBinInfo *coff_info(RzBinFile *bf) {
	RzBinInfo *ret = RZ_NEW0(RzBinInfo);
	struct rz_bin_coff_obj *obj = (struct rz_bin_coff_obj *)bf->o->bin_obj;

	ret->file = rz_str_dup(bf->file);
	ret->rclass = rz_str_dup("coff");
	ret->bclass = rz_str_dup("coff");
	ret->type = rz_str_dup("COFF (Executable file)");
	ret->os = rz_str_dup("any");
	ret->subsystem = rz_str_dup("any");
	ret->big_endian = obj->big_endian;
	ret->addr_unit = rz_coff_addr_scale(obj);
	ret->has_va = true;
	ret->dbg_info = 0;

	if (coff_is_stripped(obj)) {
		ret->dbg_info |= RZ_BIN_DBG_STRIPPED;
	} else {
		if (!(obj->hdr.f_flags & COFF_FLAGS_TI_F_RELFLG)) {
			ret->dbg_info |= RZ_BIN_DBG_RELOCS;
		}
		if (!(obj->hdr.f_flags & COFF_FLAGS_TI_F_LNNO)) {
			ret->dbg_info |= RZ_BIN_DBG_LINENUMS;
		}
		if (!(obj->hdr.f_flags & COFF_FLAGS_TI_F_EXEC)) {
			ret->dbg_info |= RZ_BIN_DBG_SYMS;
		}
	}

	switch (obj->hdr.f_magic) {
	case COFF_FILE_MACHINE_ALPHA:
		ret->machine = rz_str_dup("alpha");
		ret->cpu = rz_str_dup("alpha");
		ret->bits = 32;
		break;
	case COFF_FILE_MACHINE_ALPHA64:
		ret->machine = rz_str_dup("alpha");
		ret->cpu = rz_str_dup("alpha");
		ret->bits = 64;
		break;
	case COFF_FILE_MACHINE_AM33:
		ret->machine = rz_str_dup("am33");
		ret->cpu = rz_str_dup("am33");
		ret->bits = 32;
		break;
	case COFF_FILE_MACHINE_AMD64:
		ret->machine = rz_str_dup("amd64");
		ret->arch = rz_str_dup("x86");
		ret->bits = 64;
		break;
	case COFF_FILE_MACHINE_ARM:
		ret->machine = rz_str_dup("arm");
		ret->arch = rz_str_dup("arm");
		ret->bits = 32;
		break;
	case COFF_FILE_MACHINE_THUMB:
		ret->machine = rz_str_dup("arm");
		ret->arch = rz_str_dup("arm");
		ret->bits = 16;
		break;
	case COFF_FILE_MACHINE_ARMNT:
		ret->machine = rz_str_dup("arm");
		ret->arch = rz_str_dup("arm");
		ret->bits = 32;
		break;
	case COFF_FILE_MACHINE_ARM64:
		ret->machine = rz_str_dup("arm");
		ret->arch = rz_str_dup("arm");
		ret->bits = 64;
		break;
	case COFF_FILE_MACHINE_EBC:
		ret->machine = rz_str_dup("ebc");
		ret->arch = rz_str_dup("ebc");
		ret->bits = 32;
		break;
	case COFF_FILE_MACHINE_I386:
		/* fall-thru */
	case COFF_FILE_MACHINE_I386_PTX:
		/* fall-thru */
	case COFF_FILE_MACHINE_I386_AIX:
		ret->machine = rz_str_dup("i386");
		ret->arch = rz_str_dup("x86");
		ret->bits = 32;
		break;
	case COFF_FILE_MACHINE_IA64:
		ret->machine = rz_str_dup("ia64");
		ret->arch = rz_str_dup("x86");
		ret->bits = 64;
		break;
	case COFF_FILE_MACHINE_M32R:
		ret->machine = rz_str_dup("m32r");
		ret->arch = rz_str_dup("m32r");
		ret->bits = 32;
		break;
	case COFF_FILE_MACHINE_MIPS16:
		/* fall-thru */
	case COFF_FILE_MACHINE_MIPSFPU16:
		ret->machine = rz_str_dup("mips");
		ret->arch = rz_str_dup("mips");
		ret->cpu = rz_str_dup("mips16");
		ret->bits = 32;
		break;
	case COFF_FILE_MACHINE_MIPSFPU:
		/* fall-thru */
	case COFF_FILE_MACHINE_WCEMIPSV2:
		ret->machine = rz_str_dup("mips");
		ret->arch = rz_str_dup("mips");
		ret->cpu = rz_str_dup("mips32");
		ret->bits = 32;
		break;
	case COFF_FILE_MACHINE_AMD29KBE:
		/* fall-thru */
	case COFF_FILE_MACHINE_AMD29KLE:
		ret->cpu = rz_str_dup("29000");
		ret->machine = rz_str_dup("amd29k");
		ret->arch = rz_str_dup("amd29k");
		ret->bits = 32;
		break;
	case COFF_FILE_MACHINE_POWERPC:
		/* fall-thru */
	case COFF_FILE_MACHINE_POWERPCFP:
		ret->machine = rz_str_dup("ppc");
		ret->arch = rz_str_dup("ppc");
		ret->bits = 32;
		break;
	case COFF_FILE_MACHINE_SH3:
		/* fall-thru */
	case COFF_FILE_MACHINE_SH3DSP:
		/* fall-thru */
	case COFF_FILE_MACHINE_SH4:
		/* fall-thru */
	case COFF_FILE_MACHINE_SH5:
		ret->machine = rz_str_dup("sh");
		ret->arch = rz_str_dup("sh");
		ret->bits = 32;
		break;
	case COFF_FILE_MACHINE_H8300:
		ret->machine = rz_str_dup("H8300");
		ret->arch = rz_str_dup("h8300");
		ret->bits = 16;
		break;
	case COFF_FILE_MACHINE_H8500:
		ret->machine = rz_str_dup("H8500");
		ret->arch = rz_str_dup("h8500");
		ret->bits = 16;
		break;
	case COFF_FILE_MACHINE_M68K:
		/* fall-thru */
	case COFF_FILE_MACHINE_68KAUX:
		ret->machine = rz_str_dup("m68k");
		ret->arch = rz_str_dup("m68k");
		ret->bits = 32;
		break;
	case COFF_FILE_MACHINE_PIC30:
		ret->machine = rz_str_dup("pic30");
		ret->arch = rz_str_dup("pic");
		ret->bits = 32;
		break;
	case COFF_FILE_MACHINE_I960RO:
		/* fall-thru */
	case COFF_FILE_MACHINE_I960RW:
		ret->machine = rz_str_dup("i960");
		ret->arch = rz_str_dup("x86");
		ret->bits = 32;
		break;
	case COFF_FILE_MACHINE_R3000:
		ret->machine = rz_str_dup("MIPS R3000");
		ret->arch = rz_str_dup("mips");
		ret->cpu = rz_str_dup("r3000");
		ret->bits = 32;
		break;
	case COFF_FILE_MACHINE_R4000:
		ret->machine = rz_str_dup("MIPS R4000");
		ret->arch = rz_str_dup("mips");
		ret->cpu = rz_str_dup("r4000");
		ret->bits = 32;
		break;
	case COFF_FILE_MACHINE_R10000:
		ret->machine = rz_str_dup("MIPS R10000");
		ret->arch = rz_str_dup("mips");
		ret->cpu = rz_str_dup("r10000");
		ret->bits = 32;
		break;
	case COFF_FILE_TARGET_TI_TMS320C1x2x5x:
		// Original TI COFF (version 0) carried the target id directly in the
		// file header's f_magic, so a target-id constant is matched here on the
		// same field that holds COFF_FILE_MACHINE_TI_1/_2 for newer files.
		// COFF1/COFF2 moved the id into the separate target_id field, handled
		// by the COFF_FILE_MACHINE_TI_1/_2 case below.
		// The id is shared by the C1x/C2x/C5x assemblers, so default to the C2x
		// disassembler (override with -c c5x for a C5x image).
		ret->machine = rz_str_dup("TMS320C1x/C2x/C5x");
		ret->cpu = rz_str_dup("c2x");
		ret->arch = rz_str_dup("tms320");
		ret->bits = 16;
		break;
	case COFF_FILE_MACHINE_TI_1:
		/* fall-thru */
	case COFF_FILE_MACHINE_TI_2:
		// the headers have the byte order of the host which made the file, the
		// flags give the one of the data of the target
		if (obj->hdr.f_flags & (COFF_FLAGS_TI_F_BIG | COFF_FLAGS_TI_F_LITTLE)) {
			ret->big_endian = (obj->hdr.f_flags & COFF_FLAGS_TI_F_BIG) != 0;
		}
		switch (obj->target_id) {
		case COFF_FILE_TARGET_TI_TMS320C1x2x5x:
			// First-generation TI fixed-point COFF id, shared by the TMS320C1x/
			// C2x/C5x assemblers. Map it to the legacy single-accumulator C2x
			// disassembler by default; override with -c for a C5x image. (The
			// id is rarely present on raw firmware dumps; verify on real object
			// files before relying on autodetection.)
			ret->machine = rz_str_dup("TMS320C1x/C2x/C5x");
			ret->cpu = rz_str_dup("c2x");
			ret->arch = rz_str_dup("tms320");
			ret->bits = 16;
			break;
		case COFF_FILE_TARGET_TI_TMS320C3x4x:
			ret->machine = rz_str_dup("TMS320C3x/4x");
			/* TMS320C3x/C4x is a floating-point DSP family that
			 * rizin does not currently disassemble; pick the
			 * closest-in-spirit 32-bit TI VLIW family. */
			ret->cpu = rz_str_dup("c64x");
			ret->arch = rz_str_dup("tms320");
			ret->bits = 32;
			break;
		case COFF_FILE_TARGET_TI_TMS470:
			/* TMS470 is an ARM7TDMI core, not a TMS320 DSP. */
			ret->machine = rz_str_dup("TMS470");
			ret->cpu = rz_str_dup("arm");
			ret->arch = rz_str_dup("arm");
			ret->bits = 32;
			break;
		case COFF_FILE_TARGET_TI_TMS320C5400:
			ret->machine = rz_str_dup("TMS320C5400");
			ret->cpu = rz_str_dup("c54x");
			ret->arch = rz_str_dup("tms320");
			ret->bits = 32;
			break;
		case COFF_FILE_TARGET_TI_TMS320C6000:
			ret->machine = rz_str_dup("TMS320C6000");
			ret->cpu = rz_str_dup("c64x");
			ret->arch = rz_str_dup("tms320");
			ret->bits = 32;
			break;
		case COFF_FILE_TARGET_TI_TMS320C5500:
			ret->machine = rz_str_dup("TMS320C5500");
			ret->cpu = rz_str_dup("c55x");
			ret->arch = rz_str_dup("tms320");
			ret->bits = 32;
			break;
		case COFF_FILE_TARGET_TI_TMS320C2800:
			ret->machine = rz_str_dup("TMS320C2800");
			ret->cpu = rz_str_dup("c28x");
			ret->arch = rz_str_dup("tms320");
			ret->bits = 32;
			break;
		case COFF_FILE_TARGET_TI_MSP430:
			ret->machine = rz_str_dup("MSP430");
			ret->cpu = rz_str_dup("msp430");
			ret->arch = rz_str_dup("msp430");
			ret->bits = 16;
			break;
		case COFF_FILE_TARGET_TI_TMS320C5500_PLUS:
			ret->machine = rz_str_dup("TMS320C5500+");
			ret->cpu = rz_str_dup("c55x+");
			ret->arch = rz_str_dup("tms320");
			ret->bits = 32;
			break;
		default:
			ret->machine = rz_str_newf("unknown TI 0x%08x", obj->target_id);
			break;
		}
		break;
	case COFF_FILE_MACHINE_MIL1750:
		ret->machine = rz_str_dup("MIL-STD-1750A");
		ret->arch = rz_str_dup("milstd1750");
		ret->bits = 8;
		break;
	default:
		ret->machine = rz_str_newf("unknown 0x%08x", obj->hdr.f_magic);
		break;
	}

	return ret;
}

#define ADD_FLAG_MASK(x, m) \
	if ((flag & m) == COFF_SCN_##x) { \
		rz_list_append(flag_list, RZ_STR(x)); \
	}

#define ADD_FLAG(x) \
	if (flag & COFF_SCN_##x) { \
		rz_list_append(flag_list, RZ_STR(x)); \
	}

RzList /*<char *>*/ *coff_section_flag_to_rzlist(ut64 flag) {
	RzList *flag_list = rz_list_new();
	ADD_FLAG(TYPE_NO_PAD);
	ADD_FLAG(CNT_CODE);
	ADD_FLAG(CNT_INIT_DATA);
	ADD_FLAG(CNT_UNIN_DATA);
	ADD_FLAG(LNK_OTHER);
	ADD_FLAG(LNK_INFO);
	ADD_FLAG(LNK_REMOVE);
	ADD_FLAG(LNK_COMDAT);
	ADD_FLAG(GPREL);
	ADD_FLAG(MEM_PURGEABLE);
	ADD_FLAG(MEM_16BIT);
	ADD_FLAG(MEM_LOCKED);
	ADD_FLAG(MEM_PRELOAD);
	ADD_FLAG_MASK(ALIGN_1BYTES, COFF_SCN_ALIGN_MASK);
	ADD_FLAG_MASK(ALIGN_2BYTES, COFF_SCN_ALIGN_MASK);
	ADD_FLAG_MASK(ALIGN_4BYTES, COFF_SCN_ALIGN_MASK);
	ADD_FLAG_MASK(ALIGN_8BYTES, COFF_SCN_ALIGN_MASK);
	ADD_FLAG_MASK(ALIGN_16BYTES, COFF_SCN_ALIGN_MASK);
	ADD_FLAG_MASK(ALIGN_32BYTES, COFF_SCN_ALIGN_MASK);
	ADD_FLAG_MASK(ALIGN_64BYTES, COFF_SCN_ALIGN_MASK);
	ADD_FLAG_MASK(ALIGN_128BYTES, COFF_SCN_ALIGN_MASK);
	ADD_FLAG_MASK(ALIGN_256BYTES, COFF_SCN_ALIGN_MASK);
	ADD_FLAG_MASK(ALIGN_512BYTES, COFF_SCN_ALIGN_MASK);
	ADD_FLAG_MASK(ALIGN_1024BYTES, COFF_SCN_ALIGN_MASK);
	ADD_FLAG_MASK(ALIGN_2048BYTES, COFF_SCN_ALIGN_MASK);
	ADD_FLAG_MASK(ALIGN_4096BYTES, COFF_SCN_ALIGN_MASK);
	ADD_FLAG_MASK(ALIGN_8192BYTES, COFF_SCN_ALIGN_MASK);
	ADD_FLAG(LNK_NRELOC_OVFL);
	ADD_FLAG(MEM_DISCARDABLE);
	ADD_FLAG(MEM_NOT_CACHED);
	ADD_FLAG(MEM_NOT_PAGED);

	// special check for no read
	if (!(flag & COFF_SCN_MEM_READ)) {
		rz_list_append(flag_list, "MEM_NO_READ");
	}
	return flag_list;
}

#undef ADD_FLAG_MASK
#undef ADD_FLAG

RzBinPlugin rz_bin_plugin_coff = {
	.name = "coff",
	.desc = "COFF (Common Object File Format)",
	.license = "LGPL3",
	.author = "Fedor Sakharov",
	.get_sdb = &coff_get_sdb,
	.load_buffer = &coff_load_buffer,
	.destroy = &coff_destroy,
	.check_buffer = &coff_check_buffer,
	.entries = &coff_entries,
	.binsym = &coff_binsym,
	.virtual_files = &coff_virtual_files,
	.maps = &coff_maps,
	.sections = &coff_sections,
	.symbols = &coff_symbols,
	.imports = &coff_imports,
	.info = &coff_info,
	.strings = &coff_strings,
	.relocs = &coff_relocs,
	.section_flag_to_rzlist = coff_section_flag_to_rzlist,
};

#ifndef RZ_PLUGIN_INCORE
RZ_API RzLibStruct rizin_plugin = {
	.type = RZ_LIB_TYPE_BIN,
	.data = &rz_bin_plugin_coff,
	.version = RZ_VERSION
};
#endif
