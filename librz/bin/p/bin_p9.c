// SPDX-FileCopyrightText: 2009-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_types.h>
#include <rz_util.h>
#include <rz_lib.h>
#include <rz_bin.h>
#include "../format/p9/p9bin.h"

static bool check_buffer(RzBuffer *b) {
	return p9_check_buffer(b);
}

static bool load_buffer(RzBinFile *bf, RzBinObject *obj, RzBuffer *b, Sdb *sdb) {
	P9Obj *p9 = p9_new_buf(b);
	if (!p9) {
		return false;
	}
	obj->bin_obj = p9;
	return true;
}

static void destroy(RzBinFile *bf) {
	p9_free(bf->o->bin_obj);
}

/**
 * \brief Gets the decoded executable of the file
 * \param bf The file
 * \return The executable, or NULL when the file was not loaded
 */
static const P9Obj *p9_obj(RZ_NULLABLE RzBinFile *bf) {
	return bf && bf->o ? bf->o->bin_obj : NULL;
}

static ut64 baddr(RzBinFile *bf) {
	const P9Obj *p9 = p9_obj(bf);
	return p9 ? p9->text_vaddr : 0;
}

static ut64 size(RzBinFile *bf) {
	const P9Obj *p9 = p9_obj(bf);
	return p9 ? p9->size : 0;
}

static RzPVector /*<RzBinAddr *>*/ *entries(RzBinFile *bf) {
	const P9Obj *p9 = p9_obj(bf);
	if (!p9) {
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
	ut64 text_end = p9->text_vaddr + p9->text_segment_size;
	addr->vaddr = p9->entry;
	addr->paddr = p9->entry >= p9->text_vaddr && p9->entry < text_end ? p9->entry - p9->text_vaddr + p9->text_segment_offset : UT64_MAX;
	addr->type = RZ_BIN_ENTRY_TYPE_PROGRAM;
	return ret;
}

/**
 * \brief Computes how much of a part of the executable is in the file
 * \param p9 The executable
 * \param offset The offset of the part
 * \param size The size of the part, as the header says
 * \return The size of the part that the file has
 */
static ut64 p9_size_in_file(RZ_NONNULL const P9Obj *p9, ut64 offset, ut64 size) {
	if (offset >= p9->file_size) {
		return 0;
	}
	return RZ_MIN(size, p9->file_size - offset);
}

/**
 * \brief Appends a map
 * \param ret The maps
 * \param name The name of the map
 * \param paddr The offset in the file
 * \param psize The size in the file
 * \param vaddr The virtual address
 * \param vsize The size in memory, zero filled past psize
 * \param perm The permissions, RZ_PERM_*
 * \return false when the allocation fails
 */
static bool add_map(RZ_NONNULL RzPVector /*<RzBinMap *>*/ *ret, RZ_NONNULL const char *name, ut64 paddr, ut64 psize, ut64 vaddr, ut64 vsize, ut32 perm) {
	RzBinMap *map = RZ_NEW0(RzBinMap);
	if (!map) {
		return false;
	}
	map->name = rz_str_dup(name);
	map->paddr = paddr;
	map->psize = psize;
	map->vaddr = vaddr;
	map->vsize = vsize;
	map->perm = perm;
	if (!map->name || !rz_pvector_push(ret, map)) {
		rz_bin_map_free(map);
		return false;
	}
	return true;
}

static RzPVector /*<RzBinMap *>*/ *maps(RzBinFile *bf) {
	const P9Obj *p9 = p9_obj(bf);
	if (!p9) {
		return NULL;
	}
	RzPVector *ret = rz_pvector_new((RzPVectorFree)rz_bin_map_free);
	if (!ret) {
		return NULL;
	}
	const P9Header *hdr = &p9->header;
	ut64 text_size = p9->text_segment_size;
	ut64 text_offset = p9->text_segment_offset;
	ut64 data_size = (ut64)hdr->data + hdr->bss;
	if (!add_map(ret, "Text", text_offset, p9_size_in_file(p9, text_offset, text_size), p9->text_vaddr, text_size, RZ_PERM_RX) ||
		(data_size && !add_map(ret, "Data", p9->data_offset, p9_size_in_file(p9, p9->data_offset, hdr->data), p9->data_vaddr, data_size, RZ_PERM_RW))) {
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
 * \param vaddr The virtual address, UT64_MAX when the section is not loaded
 * \param vsize The size in memory
 * \param perm The permissions, RZ_PERM_*
 * \param align The alignment, 0 for sections
 * \param is_segment true for a segment of the executable, false for a section
 * \return false when the allocation fails
 */
static bool add_section(RZ_NONNULL RzPVector /*<RzBinSection *>*/ *ret, RZ_NONNULL const char *name, ut64 paddr, ut64 size, ut64 vaddr, ut64 vsize, ut32 perm, ut64 align, bool is_segment) {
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
	section->align = align;
	section->is_segment = is_segment;
	if (!section->name || !rz_pvector_push(ret, section)) {
		rz_bin_section_free(section);
		return false;
	}
	return true;
}

static RzPVector /*<RzBinSection *>*/ *sections(RzBinFile *bf) {
	const P9Obj *p9 = p9_obj(bf);
	if (!p9) {
		return NULL;
	}
	RzPVector *ret = rz_pvector_new((RzPVectorFree)rz_bin_section_free);
	if (!ret) {
		return NULL;
	}
	const P9Header *hdr = &p9->header;
	ut64 text_size = p9->text_segment_size;
	ut64 text_offset = p9->text_segment_offset;
	ut64 data_size = (ut64)hdr->data + hdr->bss;
	// the header is not loaded with boot images
	ut64 header_vaddr = p9->boot_image ? UT64_MAX : p9->text_vaddr;
	ut64 header_vsize = p9->boot_image ? 0 : p9->header_size;
	ut64 text_vaddr = p9->text_vaddr + (p9->text_offset - text_offset);
	// the segments of maps(), named as Plan 9 names them, then the sections; the tables after the data are not loaded
	if (!add_section(ret, "Text", text_offset, p9_size_in_file(p9, text_offset, text_size), p9->text_vaddr, text_size, RZ_PERM_RX, p9->segment_align, true) ||
		(data_size && !add_section(ret, "Data", p9->data_offset, p9_size_in_file(p9, p9->data_offset, hdr->data), p9->data_vaddr, data_size, RZ_PERM_RW, p9->segment_align, true)) ||
		!add_section(ret, "header", 0, p9->header_size, header_vaddr, header_vsize, header_vaddr == UT64_MAX ? 0 : RZ_PERM_R, 0, false) ||
		!add_section(ret, "text", p9->text_offset, hdr->text, text_vaddr, hdr->text, RZ_PERM_RX, 0, false) ||
		(hdr->data && !add_section(ret, "data", p9->data_offset, hdr->data, p9->data_vaddr, hdr->data, RZ_PERM_RW, 0, false)) ||
		(hdr->bss && !add_section(ret, "bss", 0, 0, p9->data_vaddr + hdr->data, hdr->bss, RZ_PERM_RW, 0, false)) ||
		(hdr->syms && !add_section(ret, "syms", p9->syms_offset, hdr->syms, UT64_MAX, 0, 0, 0, false)) ||
		(hdr->spsz && !add_section(ret, "spsz", p9->spsz_offset, hdr->spsz, UT64_MAX, 0, 0, 0, false)) ||
		(hdr->pcsz && !add_section(ret, "pcsz", p9->pcsz_offset, hdr->pcsz, UT64_MAX, 0, 0, 0, false))) {
		rz_pvector_free(ret);
		return NULL;
	}
	return ret;
}

static RzBinInfo *info(RzBinFile *bf) {
	const P9Obj *p9 = p9_obj(bf);
	if (!p9) {
		return NULL;
	}
	RzBinInfo *ret = RZ_NEW0(RzBinInfo);
	if (!ret) {
		return NULL;
	}
	ret->file = rz_str_dup(bf->file);
	ret->bclass = rz_str_dup("program");
	ret->rclass = rz_str_dup("p9");
	ret->os = rz_str_dup("Plan9");
	ret->arch = rz_str_dup(p9->arch);
	ret->machine = rz_str_dup(p9->arch);
	ret->subsystem = rz_str_dup("plan9");
	ret->type = rz_str_dup(p9->boot_image ? "BOOT (boot image)" : "EXEC (executable file)");
	ret->bits = p9->bits;
	ret->has_va = true;
	ret->big_endian = p9->big_endian;
	return ret;
}

/**
 * \brief Builds the header of the file for iH
 * \param bf The file
 * \return The header fields, or NULL on failure
 */
static RzStructuredData *p9_structure(RzBinFile *bf) {
	const P9Obj *p9 = p9_obj(bf);
	if (!p9) {
		return NULL;
	}
	RzStructuredData *info = rz_structured_data_new_map();
	if (!info) {
		return NULL;
	}
	RzStructuredData *map = rz_structured_data_map_add_map(info, "p9");
	if (!map) {
		rz_structured_data_free(info);
		return NULL;
	}
	const P9Header *hdr = &p9->header;
	rz_structured_data_map_add_unsigned(map, "magic", hdr->magic, true);
	rz_structured_data_map_add_unsigned(map, "text", hdr->text, true);
	rz_structured_data_map_add_unsigned(map, "data", hdr->data, true);
	rz_structured_data_map_add_unsigned(map, "bss", hdr->bss, true);
	rz_structured_data_map_add_unsigned(map, "syms", hdr->syms, true);
	rz_structured_data_map_add_unsigned(map, "entry", hdr->entry, true);
	rz_structured_data_map_add_unsigned(map, "spsz", hdr->spsz, true);
	rz_structured_data_map_add_unsigned(map, "pcsz", hdr->pcsz, true);
	if (hdr->magic & HDR_MAGIC) {
		rz_structured_data_map_add_unsigned(map, "entry64", hdr->entry64, true);
	}
	return info;
}

RzBinPlugin rz_bin_plugin_p9 = {
	.name = "p9",
	.desc = "Plan9 binary",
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
	.bin_structure = &p9_structure,
	.create = &p9_create,
};

#ifndef RZ_PLUGIN_INCORE
RZ_API RzLibStruct rizin_plugin = {
	.type = RZ_LIB_TYPE_BIN,
	.data = &rz_bin_plugin_p9,
	.version = RZ_VERSION
};
#endif
