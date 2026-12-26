// SPDX-FileCopyrightText: 2016-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_types.h>
#include <rz_util.h>
#include <rz_lib.h>
#include <rz_bin.h>
#include "../format/menuet/menuet.h"

static bool check_buffer(RzBuffer *b) {
	return menuet_check_buffer(b);
}

static bool load_buffer(RzBinFile *bf, RzBinObject *obj, RzBuffer *b, Sdb *sdb) {
	MenuetObj *menuet = menuet_new_buf(b);
	if (!menuet) {
		return false;
	}
	obj->bin_obj = menuet;
	return true;
}

static void destroy(RzBinFile *bf) {
	menuet_free(bf->o->bin_obj);
}

/**
 * \brief Gets the decoded executable of the file
 * \param bf The file
 * \return The executable, or NULL when the file was not loaded
 */
static const MenuetObj *menuet_obj(RZ_NULLABLE RzBinFile *bf) {
	return bf && bf->o ? bf->o->bin_obj : NULL;
}

/**
 * \brief Computes the size of the image that the file has
 * \param menuet The executable
 * \return The end of the image, bounded by the size of the file
 */
static ut64 menuet_image_size(RZ_NONNULL const MenuetObj *menuet) {
	return RZ_MIN((ut64)menuet->header.image_end, menuet->file_size);
}

/**
 * \brief Computes the size of the program in memory
 * \param menuet The executable
 * \return The memory size, at least the end of the image
 */
static ut64 menuet_memory_size(RZ_NONNULL const MenuetObj *menuet) {
	return RZ_MAX(menuet->header.memory_size, menuet->header.image_end);
}

static ut64 baddr(RzBinFile *bf) {
	return 0;
}

static ut64 size(RzBinFile *bf) {
	const MenuetObj *menuet = menuet_obj(bf);
	return menuet ? menuet->header.image_end : 0;
}

static RzPVector /*<RzBinAddr *>*/ *entries(RzBinFile *bf) {
	const MenuetObj *menuet = menuet_obj(bf);
	if (!menuet) {
		return NULL;
	}
	RzPVector *ret = rz_pvector_new(free);
	if (!ret) {
		return NULL;
	}
	RzBinAddr *addr = RZ_NEW0(RzBinAddr);
	if (!addr || !rz_pvector_push(ret, addr)) {
		free(addr);
		rz_pvector_free(ret);
		return NULL;
	}
	// the program is linked at 0, so the addresses are the offsets in the image
	ut64 entry = menuet->header.program_start;
	addr->vaddr = entry;
	addr->paddr = entry < menuet_image_size(menuet) ? entry : UT64_MAX;
	addr->type = RZ_BIN_ENTRY_TYPE_PROGRAM;
	return ret;
}

static RzPVector /*<RzBinMap *>*/ *maps(RzBinFile *bf) {
	const MenuetObj *menuet = menuet_obj(bf);
	if (!menuet) {
		return NULL;
	}
	RzPVector *ret = rz_pvector_new((RzPVectorFree)rz_bin_map_free);
	if (!ret) {
		return NULL;
	}
	RzBinMap *map = RZ_NEW0(RzBinMap);
	if (!map) {
		rz_pvector_free(ret);
		return NULL;
	}
	// the image is loaded at 0 and the rest of the memory is zero filled
	map->name = rz_str_dup("image");
	map->paddr = 0;
	map->psize = menuet_image_size(menuet);
	map->vaddr = 0;
	map->vsize = menuet_memory_size(menuet);
	map->perm = RZ_PERM_RWX;
	if (!map->name || !rz_pvector_push(ret, map)) {
		rz_bin_map_free(map);
		rz_pvector_free(ret);
		return NULL;
	}
	return ret;
}

/**
 * \brief Appends a section
 * \param ret The sections
 * \param name The name of the section
 * \param paddr The offset in the file
 * \param size The size in the file
 * \param vaddr The virtual address
 * \param vsize The size in memory
 * \param perm The permissions, RZ_PERM_*
 * \param is_segment true for the loaded image, false for a section
 * \return false when the allocation fails
 */
static bool add_section(RZ_NONNULL RzPVector /*<RzBinSection *>*/ *ret, RZ_NONNULL const char *name, ut64 paddr, ut64 size, ut64 vaddr, ut64 vsize, ut32 perm, bool is_segment) {
	RzBinSection *section = RZ_NEW0(RzBinSection);
	if (!section) {
		return false;
	}
	section->name = rz_str_dup(name);
	section->paddr = paddr;
	section->size = size;
	section->vaddr = vaddr;
	section->vsize = vsize;
	section->perm = perm;
	section->is_segment = is_segment;
	if (!section->name || !rz_pvector_push(ret, section)) {
		rz_bin_section_free(section);
		return false;
	}
	return true;
}

static RzPVector /*<RzBinSection *>*/ *sections(RzBinFile *bf) {
	const MenuetObj *menuet = menuet_obj(bf);
	if (!menuet) {
		return NULL;
	}
	RzPVector *ret = rz_pvector_new((RzPVectorFree)rz_bin_section_free);
	if (!ret) {
		return NULL;
	}
	const MenuetHeader *hdr = &menuet->header;
	ut64 image_size = menuet_image_size(menuet);
	ut64 memory_size = menuet_memory_size(menuet);
	ut64 header_size = RZ_MIN(menuet->header_size, image_size);
	ut64 text_size = image_size - header_size;
	ut64 bss_size = memory_size - hdr->image_end;
	// MENUET02: the import table, when it is inside the image
	bool has_idata = menuet->version == 2 && hdr->import_start < hdr->import_end && hdr->import_end <= image_size;
	if (!add_section(ret, "image", 0, image_size, 0, memory_size, RZ_PERM_RWX, true) ||
		!add_section(ret, "header", 0, header_size, 0, header_size, RZ_PERM_R, false) ||
		(text_size && !add_section(ret, "text", header_size, text_size, header_size, text_size, RZ_PERM_RWX, false)) ||
		(bss_size && !add_section(ret, "bss", 0, 0, hdr->image_end, bss_size, RZ_PERM_RW, false)) ||
		(has_idata && !add_section(ret, "idata", hdr->import_start, hdr->import_end - hdr->import_start, hdr->import_start, hdr->import_end - hdr->import_start, RZ_PERM_R, false))) {
		rz_pvector_free(ret);
		return NULL;
	}
	return ret;
}

static RzBinInfo *info(RzBinFile *bf) {
	if (!menuet_obj(bf)) {
		return NULL;
	}
	RzBinInfo *ret = RZ_NEW0(RzBinInfo);
	if (!ret) {
		return NULL;
	}
	ret->file = rz_str_dup(bf->file);
	ret->bclass = rz_str_dup("program");
	ret->rclass = rz_str_dup("menuet");
	ret->os = rz_str_dup("MenuetOS");
	ret->arch = rz_str_dup("x86");
	ret->machine = rz_str_dup(ret->arch);
	ret->subsystem = rz_str_dup("kolibri");
	ret->type = rz_str_dup("EXEC");
	ret->bits = 32;
	ret->has_va = true;
	ret->big_endian = false;
	ret->dbg_info = RZ_BIN_DBG_STRIPPED;
	return ret;
}

/**
 * \brief Builds the header of the file for iH
 * \param bf The file
 * \return The header fields, or NULL on failure
 */
static RzStructuredData *menuet_structure(RzBinFile *bf) {
	const MenuetObj *menuet = menuet_obj(bf);
	if (!menuet) {
		return NULL;
	}
	RzStructuredData *info = rz_structured_data_new_map();
	if (!info) {
		return NULL;
	}
	RzStructuredData *map = rz_structured_data_map_add_map(info, "menuet");
	if (!map) {
		rz_structured_data_free(info);
		return NULL;
	}
	const MenuetHeader *hdr = &menuet->header;
	rz_structured_data_map_add_bytes(map, "magic", hdr->magic, sizeof(hdr->magic), RZ_STRUCTURED_DATA_FORMAT_HEXDUMP);
	rz_structured_data_map_add_unsigned(map, "version", menuet->version, false);
	rz_structured_data_map_add_unsigned(map, "program_start", hdr->program_start, true);
	rz_structured_data_map_add_unsigned(map, "image_size", hdr->image_end, true);
	rz_structured_data_map_add_unsigned(map, "memory_size", hdr->memory_size, true);
	switch (menuet->version) {
	case 0:
		rz_structured_data_map_add_unsigned(map, "required_os", hdr->header_version, false);
		rz_structured_data_map_add_unsigned(map, "reserved", hdr->stack_pointer, true);
		break;
	case 1:
		rz_structured_data_map_add_unsigned(map, "header_version", hdr->header_version, false);
		rz_structured_data_map_add_unsigned(map, "stack_pointer", hdr->stack_pointer, true);
		rz_structured_data_map_add_unsigned(map, "parameters", hdr->cmdline, true);
		rz_structured_data_map_add_unsigned(map, "path", hdr->path, true);
		break;
	default:
		rz_structured_data_map_add_unsigned(map, "header_version", hdr->header_version, false);
		rz_structured_data_map_add_unsigned(map, "stack_pointer", hdr->stack_pointer, true);
		rz_structured_data_map_add_unsigned(map, "cmdline", hdr->cmdline, true);
		rz_structured_data_map_add_unsigned(map, "path", hdr->path, true);
		if (menuet->truncated) {
			rz_structured_data_map_add_boolean(map, "truncated", true);
			break;
		}
		rz_structured_data_map_add_unsigned(map, "tls_map", hdr->tls_map, true);
		rz_structured_data_map_add_unsigned(map, "import_start", hdr->import_start, true);
		rz_structured_data_map_add_unsigned(map, "import_end", hdr->import_end, true);
		rz_structured_data_map_add_unsigned(map, "entry_point", hdr->entry_point, true);
		break;
	}
	return info;
}

RzBinPlugin rz_bin_plugin_menuet = {
	.name = "menuet",
	.desc = "Menuet/KolibriOS binary",
	.license = "LGPL3",
	.author = "pancake",
	.load_buffer = &load_buffer,
	.size = &size,
	.destroy = &destroy,
	.check_buffer = &check_buffer,
	.baddr = &baddr,
	.entries = &entries,
	.maps = &maps,
	.sections = &sections,
	.info = &info,
	.bin_structure = &menuet_structure,
	.create = &menuet_create,
};

#ifndef RZ_PLUGIN_INCORE
RZ_API RzLibStruct rizin_plugin = {
	.type = RZ_LIB_TYPE_BIN,
	.data = &rz_bin_plugin_menuet,
	.version = RZ_VERSION
};
#endif
