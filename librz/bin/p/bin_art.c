// SPDX-FileCopyrightText: 2021 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2015-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_types.h>
#include <rz_util.h>
#include <rz_lib.h>
#include <rz_bin.h>

#define ART_MAGIC        "art\n"
#define ART_MAGIC_SIZE   4
#define ART_VERSION      "012" // Android 5.1, the other versions have a different header
#define ART_VERSION_SIZE 4

/**
 * \brief ART image header, without the magic and the version.
 */
typedef struct {
	ut32 image_begin;
	ut32 image_size; // without the bitmap
	ut32 bitmap_offset;
	ut32 bitmap_size;
	ut32 oat_checksum; /* adler32 */
	ut32 oat_file_begin; // the oat addresses are for the separate oat file
	ut32 oat_data_begin;
	ut32 oat_data_end;
	ut32 oat_file_end;
	/* patch_delta is the amount of the base address the image is relocated, it's signed */
	st32 patch_delta;
	/* image_roots: address of an array of objects needed to initialize */
	ut32 image_roots;
	ut32 compile_pic;
} ArtHeader;

typedef struct {
	Sdb *kv;
	char version[ART_VERSION_SIZE];
	ArtHeader header;
	ut64 file_size;
} ArtObj;

static bool art_check_buffer(RzBuffer *buf) {
	ut8 magic[ART_MAGIC_SIZE];
	return rz_buf_read_at(buf, 0, magic, sizeof(magic)) == sizeof(magic) &&
		!memcmp(magic, ART_MAGIC, sizeof(magic));
}

static bool art_parse_header(ArtObj *ao, RzBuffer *buf) {
	// the plugin can also be forced with -F
	if (!art_check_buffer(buf)) {
		RZ_LOG_ERROR("art: wrong magic\n");
		return false;
	}
	ut64 offset = ART_MAGIC_SIZE;
	if (!rz_buf_read_offset(buf, &offset, (ut8 *)ao->version, sizeof(ao->version))) {
		RZ_LOG_ERROR("art: truncated header\n");
		return false;
	}
	if (memcmp(ao->version, ART_VERSION, sizeof(ao->version))) {
		RZ_LOG_ERROR("art: unsupported image version\n");
		return false;
	}
	ArtHeader *art = &ao->header;
	ut32 patch_delta = 0;
	if (!rz_buf_read_le32_offset(buf, &offset, &art->image_begin) ||
		!rz_buf_read_le32_offset(buf, &offset, &art->image_size) ||
		!rz_buf_read_le32_offset(buf, &offset, &art->bitmap_offset) ||
		!rz_buf_read_le32_offset(buf, &offset, &art->bitmap_size) ||
		!rz_buf_read_le32_offset(buf, &offset, &art->oat_checksum) ||
		!rz_buf_read_le32_offset(buf, &offset, &art->oat_file_begin) ||
		!rz_buf_read_le32_offset(buf, &offset, &art->oat_data_begin) ||
		!rz_buf_read_le32_offset(buf, &offset, &art->oat_data_end) ||
		!rz_buf_read_le32_offset(buf, &offset, &art->oat_file_end) ||
		!rz_buf_read_le32_offset(buf, &offset, &patch_delta) ||
		!rz_buf_read_le32_offset(buf, &offset, &art->image_roots) ||
		!rz_buf_read_le32_offset(buf, &offset, &art->compile_pic)) {
		RZ_LOG_ERROR("art: truncated header\n");
		return false;
	}
	art->patch_delta = (st32)patch_delta;
	return true;
}

static bool art_is_in_file(const ArtObj *ao, ut32 offset, ut32 size) {
	return (ut64)offset + size <= ao->file_size;
}

static void art_warn_out_of_bounds(const ArtObj *ao) {
	const ArtHeader *art = &ao->header;
	if (!art_is_in_file(ao, 0, art->image_size)) {
		RZ_LOG_WARN("art: the image is bigger than the file\n");
	}
	if (art->bitmap_size && !art_is_in_file(ao, art->bitmap_offset, art->bitmap_size)) {
		RZ_LOG_WARN("art: section bitmap is out of bounds\n");
	}
}

static void art_fill_sdb(Sdb *db, const ArtObj *ao) {
	const ArtHeader *art = &ao->header;
	char tmpbuf[32];
	sdb_set(db, "img.base", rz_strf(tmpbuf, "0x%x", art->image_begin));
	sdb_set(db, "img.size", rz_strf(tmpbuf, "0x%x", art->image_size));
	sdb_set(db, "art.checksum", rz_strf(tmpbuf, "0x%x", art->oat_checksum));
	sdb_set(db, "art.version", ao->version);
	sdb_set(db, "oat.begin", rz_strf(tmpbuf, "0x%x", art->oat_file_begin));
	sdb_set(db, "oat.end", rz_strf(tmpbuf, "0x%x", art->oat_file_end));
	sdb_set(db, "oat_data.begin", rz_strf(tmpbuf, "0x%x", art->oat_data_begin));
	sdb_set(db, "oat_data.end", rz_strf(tmpbuf, "0x%x", art->oat_data_end));
	sdb_set(db, "patch_delta", rz_strf(tmpbuf, "0x%x", art->patch_delta));
	sdb_set(db, "image_roots", rz_strf(tmpbuf, "0x%x", art->image_roots));
	sdb_set(db, "compile_pic", rz_strf(tmpbuf, "0x%x", art->compile_pic));
}

static Sdb *art_get_sdb(RzBinFile *bf) {
	RzBinObject *o = bf->o;
	if (!o) {
		return NULL;
	}
	ArtObj *ao = o->bin_obj;
	return ao ? ao->kv : NULL;
}

static bool art_load_buffer(RzBinFile *bf, RzBinObject *obj, RzBuffer *buf, Sdb *sdb) {
	ArtObj *ao = RZ_NEW0(ArtObj);
	if (!ao) {
		return false;
	}
	ao->file_size = rz_buf_size(buf);
	if (ao->file_size == UT64_MAX || !art_parse_header(ao, buf) || !(ao->kv = sdb_new0())) {
		free(ao);
		return false;
	}
	art_warn_out_of_bounds(ao);
	art_fill_sdb(ao->kv, ao);
	sdb_ns_set(sdb, "info", ao->kv);
	obj->bin_obj = ao;
	return true;
}

static void art_destroy(RzBinFile *bf) {
	if (!bf || !bf->o || !bf->o->bin_obj) {
		return;
	}
	ArtObj *ao = bf->o->bin_obj;
	sdb_free(ao->kv);
	RZ_FREE(bf->o->bin_obj);
}

static ut64 art_baddr(RzBinFile *bf) {
	ArtObj *ao = bf->o->bin_obj;
	return ao ? ao->header.image_begin : 0;
}

static RzPVector /*<RzBinString *>*/ *art_strings(RzBinFile *bf) {
	return NULL;
}

static RzBinInfo *art_info(RzBinFile *bf) {
	rz_return_val_if_fail(bf && bf->o && bf->o->bin_obj, NULL);
	RzBinInfo *ret = RZ_NEW0(RzBinInfo);
	if (!ret) {
		return NULL;
	}
	ArtObj *ao = bf->o->bin_obj;
	ret->lang = NULL;
	ret->file = rz_str_dup(bf->file);
	ret->type = rz_str_dup("ART");

	ret->bclass = rz_str_dup(ao->version);
	ret->rclass = rz_str_dup("program");
	ret->os = rz_str_dup("android");
	ret->subsystem = rz_str_dup("unknown");
	ret->machine = rz_str_dup("arm");
	ret->arch = rz_str_dup("arm");
	ret->has_va = true;
	ret->has_pie = ao->header.compile_pic;
	ret->bits = 16; // 32? 64?
	ret->big_endian = false;
	ret->dbg_info = RZ_BIN_DBG_STRIPPED;
	return ret;
}

static RzPVector /*<RzBinAddr *>*/ *art_entries(RzBinFile *bf) {
	RzPVector *ret = rz_pvector_new(free);
	if (ret) {
		RzBinAddr *ptr = RZ_NEW0(RzBinAddr);
		if (ptr) {
			ptr->paddr = ptr->vaddr = 0;
			rz_pvector_push(ret, ptr);
		}
	}
	return ret;
}

static void art_add_section(const ArtObj *ao, RzPVector /*<RzBinSection *>*/ *sections, const char *name, ut32 offset, ut32 size) {
	if (!size || !art_is_in_file(ao, offset, size)) {
		return;
	}
	RzBinSection *section = RZ_NEW0(RzBinSection);
	if (!section) {
		return;
	}
	section->name = rz_str_dup(name);
	section->paddr = offset;
	section->size = size;
	section->vaddr = (ut64)ao->header.image_begin + offset;
	section->vsize = size;
	section->perm = RZ_PERM_R;
	if (!section->name || !rz_pvector_push(sections, section)) {
		rz_bin_section_free(section);
	}
}

static RzPVector /*<RzBinSection *>*/ *art_sections(RzBinFile *bf) {
	if (!bf || !bf->o || !bf->o->bin_obj) {
		return NULL;
	}
	const ArtObj *ao = bf->o->bin_obj;
	RzPVector *ret = rz_pvector_new((RzPVectorFree)rz_bin_section_free);
	if (!ret) {
		return NULL;
	}
	art_add_section(ao, ret, "load", 0, RZ_MIN(ao->header.image_size, ao->file_size));
	art_add_section(ao, ret, "bitmap", ao->header.bitmap_offset, ao->header.bitmap_size);
	return ret;
}

static RzStructuredData *art_structure(RzBinFile *bf) {
	rz_return_val_if_fail(bf && bf->o && bf->o->bin_obj, NULL);
	const ArtObj *ao = bf->o->bin_obj;
	const ArtHeader *header = &ao->header;

	RzStructuredData *info = rz_structured_data_new_map();
	if (!info) {
		return NULL;
	}
	RzStructuredData *art = rz_structured_data_map_add_map(info, "art");
	if (!art) {
		rz_structured_data_free(info);
		return NULL;
	}
	rz_structured_data_map_add_string(art, "version", ao->version);
	rz_structured_data_map_add_unsigned(art, "image_begin", header->image_begin, true);
	rz_structured_data_map_add_unsigned(art, "image_size", header->image_size, true);
	rz_structured_data_map_add_unsigned(art, "bitmap_offset", header->bitmap_offset, true);
	rz_structured_data_map_add_unsigned(art, "bitmap_size", header->bitmap_size, true);
	rz_structured_data_map_add_unsigned(art, "oat_checksum", header->oat_checksum, true);
	rz_structured_data_map_add_unsigned(art, "oat_file_begin", header->oat_file_begin, true);
	rz_structured_data_map_add_unsigned(art, "oat_data_begin", header->oat_data_begin, true);
	rz_structured_data_map_add_unsigned(art, "oat_data_end", header->oat_data_end, true);
	rz_structured_data_map_add_unsigned(art, "oat_file_end", header->oat_file_end, true);
	rz_structured_data_map_add_signed(art, "patch_delta", header->patch_delta);
	rz_structured_data_map_add_unsigned(art, "image_roots", header->image_roots, true);
	rz_structured_data_map_add_boolean(art, "compile_pic", header->compile_pic);
	return info;
}

RzBinPlugin rz_bin_plugin_art = {
	.name = "art",
	.desc = "Android Runtime",
	.license = "LGPL3",
	.author = "pancake",
	.get_sdb = &art_get_sdb,
	.load_buffer = &art_load_buffer,
	.destroy = &art_destroy,
	.check_buffer = &art_check_buffer,
	.baddr = &art_baddr,
	.maps = &rz_bin_maps_of_file_sections,
	.sections = &art_sections,
	.entries = &art_entries,
	.strings = &art_strings,
	.info = &art_info,
	.bin_structure = &art_structure,
};

#ifndef RZ_PLUGIN_INCORE
RZ_API RzLibStruct rizin_plugin = {
	.type = RZ_LIB_TYPE_BIN,
	.data = &rz_bin_plugin_art,
	.version = RZ_VERSION
};
#endif
