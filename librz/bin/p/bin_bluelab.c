// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include "../format/bluelab/bluelab.h"

#define BLUELAB_VFILE_NAME "bluelab.words" ///< virtual file of the words of the text form

/// names of the header words, in the order of BluelabHeader.words
static const char *bluelab_header_field_names[BLUELAB_HEADER_WORDS] = {
	"magic0", "magic1", "magic2", "magic3", "header_size", "code_size_high", "code_size_low", "const_size",
	"data_size", "stack_size", "main", "large_model", "trap_version", "unknown13", "unknown14", "unknown15",
	"unknown16", "total_size_high", "total_size_low", "unknown19", "unknown20", "unknown21", "unknown22", "unknown23"
};

/**
 * \brief Returns true when \p buf is a BlueLab VM application.
 */
static bool bluelab_plugin_check_buffer(RzBuffer *buf) {
	return bluelab_check_buffer(buf);
}

/**
 * \brief Decodes the application in \p buf into \p obj->bin_obj.
 */
static bool bluelab_load_buffer(RzBinFile *bf, RzBinObject *obj, RzBuffer *buf, Sdb *sdb) {
	obj->bin_obj = bluelab_new_buf(buf);
	return obj->bin_obj != NULL;
}

/**
 * \brief Frees the decoded application.
 */
static void bluelab_destroy(RzBinFile *bf) {
	bluelab_free(bf->o->bin_obj);
}

/**
 * \brief Returns the base address: the code starts at 0.
 */
static ut64 bluelab_baddr(RzBinFile *bf) {
	return 0;
}

/**
 * \brief Returns the virtual file holding the words of a text application.
 */
static RzPVector /*<RzBinVirtualFile *>*/ *bluelab_virtual_files(RzBinFile *bf) {
	const BluelabObj *obj = bf->o->bin_obj;
	RzPVector *ret = rz_pvector_new((RzPVectorFree)rz_bin_virtual_file_free);
	if (!ret || !obj->is_text) {
		return ret;
	}
	RzBinVirtualFile *vfile = RZ_NEW0(RzBinVirtualFile);
	if (!vfile) {
		return ret;
	}
	vfile->name = rz_str_dup(BLUELAB_VFILE_NAME);
	vfile->buf = obj->image;
	vfile->buf_owned = false;
	if (!vfile->name || !rz_pvector_push(ret, vfile)) {
		rz_bin_virtual_file_free(vfile);
	}
	return ret;
}

/**
 * \brief Appends a map to \p maps, read from the words of the application.
 */
static void bluelab_push_map(RZ_NONNULL RzPVector /*<RzBinMap *>*/ *maps, RZ_NONNULL const BluelabObj *obj, RZ_NONNULL const char *name, ut64 paddr, ut64 psize, ut64 vaddr, ut64 vsize, ut32 perm) {
	RzBinMap *map = RZ_NEW0(RzBinMap);
	if (!map) {
		return;
	}
	map->name = rz_str_dup(name);
	map->paddr = paddr;
	map->psize = psize;
	map->vaddr = vaddr;
	map->vsize = vsize;
	map->perm = perm;
	map->vfile_name = obj->is_text && psize ? rz_str_dup(BLUELAB_VFILE_NAME) : NULL;
	if (!rz_pvector_push(maps, map)) {
		rz_bin_map_free(map);
	}
}

/**
 * \brief Returns the maps: the code at 0, then the data space at BLUELAB_DATA_VADDR,
 * with the RAM before the CONST segment.
 *
 * Code and data word addresses are mapped at twice their value, like the xap2
 * arch counts them.
 */
static RzPVector /*<RzBinMap *>*/ *bluelab_maps(RzBinFile *bf) {
	const BluelabObj *obj = bf->o->bin_obj;
	RzPVector *ret = rz_pvector_new((RzPVectorFree)rz_bin_map_free);
	if (!ret) {
		return NULL;
	}
	ut64 code_size = (ut64)obj->header.code_size * BLUELAB_WORD_SIZE;
	ut64 const_size = (ut64)obj->header.const_size * BLUELAB_WORD_SIZE;
	ut64 const_vaddr = BLUELAB_DATA_VADDR + (ut64)BLUELAB_CONST_BASE * BLUELAB_WORD_SIZE;
	bluelab_push_map(ret, obj, "code", bluelab_code_offset(obj), code_size, 0, code_size, RZ_PERM_RX);
	bluelab_push_map(ret, obj, "ram", 0, 0, BLUELAB_DATA_VADDR, (ut64)BLUELAB_CONST_BASE * BLUELAB_WORD_SIZE, RZ_PERM_RW);
	bluelab_push_map(ret, obj, "const", bluelab_const_offset(obj), const_size, const_vaddr, const_size, RZ_PERM_R);
	return ret;
}

/**
 * \brief Returns one section per map.
 */
static RzPVector /*<RzBinSection *>*/ *bluelab_sections(RzBinFile *bf) {
	RzPVector *maps = bluelab_maps(bf);
	if (!maps) {
		return NULL;
	}
	RzPVector *ret = rz_bin_sections_of_maps(maps);
	rz_pvector_free(maps);
	return ret;
}

/**
 * \brief Returns the entry point: the startup code at code word 0, which calls main().
 */
static RzPVector /*<RzBinAddr *>*/ *bluelab_entries(RzBinFile *bf) {
	const BluelabObj *obj = bf->o->bin_obj;
	RzPVector *ret = rz_pvector_new(free);
	if (!ret) {
		return NULL;
	}
	RzBinAddr *entry = RZ_NEW0(RzBinAddr);
	if (!entry) {
		return ret;
	}
	entry->paddr = bluelab_code_offset(obj);
	entry->vaddr = 0;
	if (!rz_pvector_push(ret, entry)) {
		free(entry);
	}
	return ret;
}

/**
 * \brief Returns the main() symbol, whose address is in the header.
 */
static RzPVector /*<RzBinSymbol *>*/ *bluelab_symbols(RzBinFile *bf) {
	const BluelabObj *obj = bf->o->bin_obj;
	RzPVector *ret = rz_pvector_new((RzPVectorFree)rz_bin_symbol_free);
	if (!ret || obj->header.main >= obj->header.code_size) {
		return ret;
	}
	ut64 offset = (ut64)obj->header.main * BLUELAB_WORD_SIZE;
	RzBinSymbol *sym = rz_bin_symbol_new("main", bluelab_code_offset(obj) + offset, offset);
	if (!sym) {
		return ret;
	}
	sym->bind = RZ_BIN_BIND_GLOBAL_STR;
	sym->type = RZ_BIN_TYPE_FUNC_STR;
	if (!rz_pvector_push(ret, sym)) {
		rz_bin_symbol_free(sym);
	}
	return ret;
}

/**
 * \brief Returns the firmware traps named by the text form.
 */
static RzPVector /*<RzBinImport *>*/ *bluelab_imports(RzBinFile *bf) {
	const BluelabObj *obj = bf->o->bin_obj;
	RzPVector *ret = rz_pvector_new((RzPVectorFree)rz_bin_import_free);
	if (!ret) {
		return NULL;
	}
	void **it;
	rz_pvector_foreach (obj->traps, it) {
		const BluelabTrap *trap = *it;
		RzBinImport *imp = RZ_NEW0(RzBinImport);
		if (!imp) {
			break;
		}
		imp->name = rz_str_dup(trap->name);
		imp->libname = rz_str_newf("trapset_%" PFMT32u, trap->trapset);
		imp->bind = RZ_BIN_BIND_GLOBAL_STR;
		imp->type = RZ_BIN_TYPE_FUNC_STR;
		imp->ordinal = (ut32)rz_pvector_len(ret);
		if (!imp->name || !imp->libname || !rz_pvector_push(ret, imp)) {
			rz_bin_import_free(imp);
			break;
		}
	}
	return ret;
}

/**
 * \brief Returns the information of the application; asm.cpu is its memory model.
 */
static RzBinInfo *bluelab_info(RzBinFile *bf) {
	const BluelabObj *obj = bf->o->bin_obj;
	RzBinInfo *info = RZ_NEW0(RzBinInfo);
	if (!info) {
		return NULL;
	}
	info->file = rz_str_dup(bf->file);
	info->type = rz_str_dup(obj->is_text ? "VM application (text)" : "VM application");
	info->bclass = rz_str_dup("bluelab");
	info->rclass = rz_str_dup("bluelab");
	info->os = rz_str_dup("bluecore");
	info->arch = rz_str_dup("xap2");
	info->cpu = bluelab_cpu(obj);
	info->machine = rz_str_dup("CSR BlueCore");
	info->bits = 16;
	info->has_va = true;
	info->big_endian = false;
	return info;
}

/**
 * \brief Returns the header words; with the text form they are in the virtual file.
 */
static RzPVector /*<RzBinField *>*/ *bluelab_fields(RzBinFile *bf) {
	const BluelabObj *obj = bf->o->bin_obj;
	RzPVector *ret = rz_pvector_new((RzPVectorFree)rz_bin_field_free);
	if (!ret) {
		return NULL;
	}
	for (size_t i = 0; i < BLUELAB_HEADER_WORDS; i++) {
		ut64 offset = i * BLUELAB_WORD_SIZE;
		char value[8];
		rz_strf(value, "0x%04x", obj->header.words[i]);
		RzBinField *field = rz_bin_field_new(offset, offset, BLUELAB_WORD_SIZE, bluelab_header_field_names[i], value, "w", false);
		if (!field || !rz_pvector_push(ret, field)) {
			rz_bin_field_free(field);
			break;
		}
	}
	return ret;
}

/**
 * \brief Adds the decoded header of \p obj to \p root, unknown words included.
 */
static void bluelab_structure_header(RZ_NONNULL RzStructuredData *root, RZ_NONNULL const BluelabObj *obj) {
	RzStructuredData *header = rz_structured_data_map_add_map(root, "header");
	if (!header) {
		return;
	}
	const BluelabHeader *h = &obj->header;
	rz_structured_data_map_add_string(header, "magic", "BIGvmApp");
	rz_structured_data_map_add_unsigned(header, "header_size", h->header_size, true);
	rz_structured_data_map_add_unsigned(header, "code_size", h->code_size, true);
	rz_structured_data_map_add_unsigned(header, "const_size", h->const_size, true);
	rz_structured_data_map_add_unsigned(header, "data_size", h->data_size, true);
	rz_structured_data_map_add_unsigned(header, "stack_size", h->stack_size, true);
	rz_structured_data_map_add_unsigned(header, "main", h->main, true);
	rz_structured_data_map_add_unsigned(header, "large_model", h->large_model, false);
	rz_structured_data_map_add_unsigned(header, "trap_version", h->trap_version, true);
	rz_structured_data_map_add_unsigned(header, "total_size", h->total_size, true);
	RzStructuredData *unknown = rz_structured_data_map_add_map(header, "unknown");
	if (!unknown) {
		return;
	}
	for (size_t i = 0; i < BLUELAB_HEADER_WORDS; i++) {
		const char *name = bluelab_header_field_names[i];
		if (rz_str_startswith(name, "unknown")) {
			rz_structured_data_map_add_unsigned(unknown, name, h->words[i], true);
		}
	}
}

/**
 * \brief Returns the structure of the application: the form of the file, the
 * header (sizes in words, main as a code word address) and the traps.
 */
static RzStructuredData *bluelab_structure(RzBinFile *bf) {
	const BluelabObj *obj = bf->o->bin_obj;
	RzStructuredData *root = rz_structured_data_new_map();
	if (!root) {
		return NULL;
	}
	rz_structured_data_map_add_string(root, "form", obj->is_text ? "text" : "binary");
	bluelab_structure_header(root, obj);
	RzStructuredData *traps = rz_structured_data_map_add_array(root, "traps");
	if (!traps) {
		return root;
	}
	void **it;
	rz_pvector_foreach (obj->traps, it) {
		const BluelabTrap *trap = *it;
		RzStructuredData *entry = rz_structured_data_array_add_map(traps);
		if (!entry) {
			break;
		}
		rz_structured_data_map_add_unsigned(entry, "trapset", trap->trapset, false);
		rz_structured_data_map_add_string(entry, "name", trap->name);
	}
	return root;
}

RzBinPlugin rz_bin_plugin_bluelab = {
	.name = "bluelab",
	.desc = "CSR BlueLab VM application",
	.license = "LGPL3",
	.check_buffer = &bluelab_plugin_check_buffer,
	.load_buffer = &bluelab_load_buffer,
	.destroy = &bluelab_destroy,
	.baddr = &bluelab_baddr,
	.virtual_files = &bluelab_virtual_files,
	.maps = &bluelab_maps,
	.sections = &bluelab_sections,
	.entries = &bluelab_entries,
	.symbols = &bluelab_symbols,
	.imports = &bluelab_imports,
	.info = &bluelab_info,
	.fields = &bluelab_fields,
	.bin_structure = &bluelab_structure,
};

#ifndef RZ_PLUGIN_INCORE
RZ_API RzLibStruct rizin_plugin = {
	.type = RZ_LIB_TYPE_BIN,
	.data = &rz_bin_plugin_bluelab,
	.version = RZ_VERSION
};
#endif
