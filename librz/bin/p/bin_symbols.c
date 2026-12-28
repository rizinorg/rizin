// SPDX-FileCopyrightText: 2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_types.h>
#include <rz_util.h>
#include <rz_lib.h>
#include <rz_bin.h>
#include <rz_util/ht_uu.h>
#include "../i/private.h"
#include "mach0/coresymbolication.h"
#include "mach0/mach0_defines.h"

/*
 * Apple .symbols file layout (all values are little endian):
 * - 0x00 file header; only the magic SYMBOLS_MAGIC (bytes 02 ff 01 ff) is used
 * - 0x40 metadata (see SymbolsMetadata):
 *   - cpu type, cpu subtype, number of segments, length of the binary name (ut32 each)
 *   - the binary name
 *   - one SYMBOLS_SEGMENT_SIZE entry per segment: name (16 bytes), virtual address (ut64), virtual size (ut64);
 *     these are the real addresses of the binary, used to map the addresses of the cache element
 * - the element block (see SymbolsElementBlock):
 *   - SYMBOLS_ELEMENT_MARKER, an unknown ut32, SYMBOLS_ELEMENT_MARKER again, the size of the block
 *   - the CoreSymbolication cache element, parsed by coresym_cache_element_new()
 */

#define RZ_UUID_LENGTH 33

#define SYMBOLS_MAGIC             0xff01ff02
#define SYMBOLS_METADATA_OFFSET   0x40
#define SYMBOLS_SEGMENT_SIZE      0x20
#define SYMBOLS_ELEMENT_MARKER    0xa1b22b1a
#define SYMBOLS_ELEMENT_BLOCK_HDR 0x10

/**
 * \brief Metadata of a .symbols file, at SYMBOLS_METADATA_OFFSET
 */
typedef struct symbols_metadata_t {
	ut32 cputype; ///< cpu type of the binary
	ut32 subtype; ///< cpu subtype of the binary
	ut32 n_segments; ///< number of segment entries after the binary name
	ut32 namelen; ///< length of the binary name
	ut64 name_offset; ///< file offset of the binary name
	ut64 end; ///< file offset right after the segment entries
	int bits; ///< word size of the binary
	const char *arch; ///< architecture of the binary
} SymbolsMetadata;

/**
 * \brief Header of the block that holds the CoreSymbolication cache element
 */
typedef struct symbols_element_block_t {
	ut32 marker0; ///< SYMBOLS_ELEMENT_MARKER
	ut32 unknown; ///< unknown (3, 5 or 7 in the known files)
	ut32 marker1; ///< SYMBOLS_ELEMENT_MARKER
	ut32 size; ///< size of the block, header included, aligned to 16 bytes
} SymbolsElementBlock;

/**
 * \brief Checks the magic of a .symbols file
 * \param b The buffer to check
 * \return true when \p b starts with SYMBOLS_MAGIC
 */
static bool symbols_check_magic(RZ_NONNULL RZ_BORROW RzBuffer *b) {
	ut32 magic = 0;
	return rz_buf_read_le32_at(b, 0, &magic) && magic == SYMBOLS_MAGIC;
}

/**
 * \brief Sets the architecture and the word size from the cpu type of the metadata
 * \param sm The metadata
 *
 * The word size follows the Mach-O parser: 64 bits for the 64 bit ABI and for arm64_32,
 * 32 bits otherwise. It is also the word size of the cache element tables.
 */
static void set_arch_and_bits(RZ_NONNULL RZ_INOUT SymbolsMetadata *sm) {
	sm->arch = rz_mach0_cputype_to_string(sm->cputype);
	sm->bits = (sm->cputype & CPU_ARCH_ABI64) || sm->cputype == CPU_TYPE_ARM64_32 ? 64 : 32;
}

/**
 * \brief Reads the fixed fields of the metadata and advances \p offset
 * \param b The buffer to read from
 * \param offset The cursor where the metadata starts
 * \param sm The metadata to fill
 * \return true on success, false when the buffer is too short
 */
static bool symbols_init_metadata(RZ_NONNULL RZ_BORROW RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT SymbolsMetadata *sm) {
	return rz_buf_read_le32_offset(b, offset, &sm->cputype) &&
		rz_buf_read_le32_offset(b, offset, &sm->subtype) &&
		rz_buf_read_le32_offset(b, offset, &sm->n_segments) &&
		rz_buf_read_le32_offset(b, offset, &sm->namelen);
}

/**
 * \brief Parses the metadata of a .symbols file
 * \param b The buffer to read from
 * \param sm The metadata to fill
 * \return true on success, false when the metadata is truncated or its sizes are out of bounds
 */
static bool symbols_parse_metadata(RZ_NONNULL RZ_BORROW RzBuffer *b, RZ_NONNULL RZ_OUT SymbolsMetadata *sm) {
	ut64 offset = SYMBOLS_METADATA_OFFSET;
	if (!symbols_init_metadata(b, &offset, sm)) {
		RZ_LOG_ERROR("symbols: cannot read metadata\n");
		return false;
	}
	// the reads succeeded, so offset is within the buffer
	const ut64 available = rz_buf_size(b) - offset;
	const ut64 segments_size = (ut64)sm->n_segments * SYMBOLS_SEGMENT_SIZE;
	if (sm->namelen > available || segments_size > available - sm->namelen) {
		RZ_LOG_ERROR("symbols: metadata out of bounds (name length 0x%x, %u segments)\n", sm->namelen, sm->n_segments);
		return false;
	}
	sm->name_offset = offset;
	sm->end = offset + sm->namelen + segments_size;
	set_arch_and_bits(sm);
	return true;
}

/**
 * \brief Reads a segment entry of the metadata and advances \p offset
 * \param b The buffer to read from
 * \param offset The cursor where the entry starts
 * \param seg The segment to fill
 * \return true on success, false when the buffer is too short
 */
static bool symbols_init_image_segment(RZ_NONNULL RZ_BORROW RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT CoreSymImageSegment *seg) {
	memset(seg->name, 0, sizeof(seg->name));
	return rz_buf_read_offset(b, offset, (ut8 *)seg->name, sizeof(seg->name) - 1) &&
		rz_buf_read_le64_offset(b, offset, &seg->vmaddr) &&
		rz_buf_read_le64_offset(b, offset, &seg->vmsize);
}

/**
 * \brief Reads the segment entries of the metadata
 * \param b The buffer to read from
 * \param sm The metadata, already parsed by symbols_parse_metadata()
 * \param limit The file offset where the element block starts: entries that do not end at or before it are ignored
 * \param n_segments Set to the number of segments returned
 * \return The segments, or NULL when there are none, on read failure or on allocation failure
 *
 * When the element block starts before the end of the metadata (see symbols_find_cache_element()),
 * its header overlaps the last entries, which are then not real segments.
 */
static RZ_OWN CoreSymImageSegment *symbols_read_image_segments(RZ_NONNULL RZ_BORROW RzBuffer *b, RZ_NONNULL const SymbolsMetadata *sm, ut64 limit, RZ_NONNULL RZ_OUT ut32 *n_segments) {
	*n_segments = 0;
	const ut64 start = sm->name_offset + sm->namelen;
	if (limit <= start) {
		return NULL;
	}
	const ut32 count = (ut32)RZ_MIN((ut64)sm->n_segments, (limit - start) / SYMBOLS_SEGMENT_SIZE);
	if (!count) {
		return NULL;
	}
	CoreSymImageSegment *segments = RZ_NEWS0(CoreSymImageSegment, count);
	if (!segments) {
		return NULL;
	}
	ut64 offset = start;
	for (ut32 i = 0; i < count; i++) {
		if (!symbols_init_image_segment(b, &offset, &segments[i])) {
			RZ_LOG_ERROR("symbols: cannot read metadata segment %u\n", i);
			free(segments);
			return NULL;
		}
	}
	*n_segments = count;
	return segments;
}

/**
 * \brief Reads the header of the element block and advances \p offset
 * \param b The buffer to read from
 * \param offset The cursor where the block starts
 * \param block The block header to fill
 * \return true on success, false when the buffer is too short
 */
static bool symbols_init_element_block(RZ_NONNULL RZ_BORROW RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT SymbolsElementBlock *block) {
	return rz_buf_read_le32_offset(b, offset, &block->marker0) &&
		rz_buf_read_le32_offset(b, offset, &block->unknown) &&
		rz_buf_read_le32_offset(b, offset, &block->marker1) &&
		rz_buf_read_le32_offset(b, offset, &block->size);
}

/**
 * \brief Finds the CoreSymbolication cache element of a .symbols file
 * \param b The buffer to search
 * \param expected The offset where the element block is expected: the end of the metadata
 * \param element The file offset of the cache element
 * \return true when the element block was found, false otherwise
 *
 * The element block normally starts right after the metadata, but in some files
 * it starts 8 or 16 bytes earlier: these positions are tried in order and the first
 * one that starts with the two SYMBOLS_ELEMENT_MARKER markers is used.
 */
static bool symbols_find_cache_element(RZ_NONNULL RZ_BORROW RzBuffer *b, ut64 expected, RZ_NONNULL RZ_OUT ut64 *element) {
	static const ut64 shifts[] = { 0, 8, 16 };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(shifts) && shifts[i] <= expected; i++) {
		ut64 offset = expected - shifts[i];
		SymbolsElementBlock block = { 0 };
		if (symbols_init_element_block(b, &offset, &block) &&
			block.marker0 == SYMBOLS_ELEMENT_MARKER &&
			block.marker1 == SYMBOLS_ELEMENT_MARKER) {
			*element = offset;
			return true;
		}
	}
	RZ_LOG_ERROR("symbols: cannot find the cache element near 0x%" PFMT64x "\n", expected);
	return false;
}

static RzBinSection *bin_section_from_section(CoreSymCacheElementSection *sect) {
	if (!sect->name) {
		return NULL;
	}
	RzBinSection *s = RZ_NEW0(RzBinSection);
	if (!s) {
		return NULL;
	}
	s->name = rz_str_ndup(sect->name, 256);
	s->size = sect->size;
	s->vsize = s->size;
	s->paddr = sect->paddr;
	s->vaddr = sect->vaddr;
	s->perm = strstr(s->name, "TEXT") ? 5 : 4;
	s->is_segment = false;
	return s;
}

static RzBinSection *bin_section_from_segment(CoreSymCacheElementSegment *seg) {
	if (!seg->name) {
		return NULL;
	}
	RzBinSection *s = RZ_NEW0(RzBinSection);
	if (!s) {
		return NULL;
	}
	s->name = rz_str_ndup(seg->name, 16);
	s->size = seg->size;
	s->vsize = seg->vsize;
	s->paddr = seg->paddr;
	s->vaddr = seg->vaddr;
	s->perm = strstr(s->name, "TEXT") ? 5 : 4;
	s->is_segment = true;
	return s;
}

/**
 * \brief Converts a symbol of the cache element to a RzBinSymbol
 * \param element The cache element, used to map the address of the symbol
 * \param s The symbol
 * \return The symbol, or NULL when it has no name or on allocation failure
 *
 * The type and the binding follow the flags printed by Apple's `symbols` tool:
 * - FUNC (CORESYM_SYMBOL_FLAG_FUNCTION) gives the FUNC type, otherwise there is no type;
 * - EXT (CORESYM_SYMBOL_FLAG_EXTERNAL) gives the GLOBAL binding;
 * - PEXT (CORESYM_SYMBOL_FLAG_PRIVATE_EXTERNAL) and no flag give the LOCAL binding: a
 *   private external symbol is local to the image after linking, like the Mach-O
 *   plugin binds N_PEXT symbols without N_EXT.
 *
 * - OBJC (CORESYM_SYMBOL_FLAG_OBJC) keeps the type; an Objective-C class method,
 *   named +[Class selector], also gets RZ_BIN_METH_CLASS in its method flags, like the
 *   Objective-C class parser sets it (instance methods are named -[Class selector]).
 *
 * See CORESYM_SYMBOL_FLAG_EXTERNAL and CORESYM_SYMBOL_FLAG_PRIVATE_EXTERNAL for what
 * external and private external symbols are.
 */
static RZ_OWN RzBinSymbol *bin_symbol_from_symbol(RZ_NONNULL RZ_BORROW CoreSymCacheElement *element, RZ_NONNULL RZ_BORROW const CoreSymCacheElementSymbol *s) {
	if (!s->name && !s->mangled_name) {
		return NULL;
	}
	RzBinSymbol *sym = RZ_NEW0(RzBinSymbol);
	if (!sym) {
		return NULL;
	}
	if (s->name && s->mangled_name) {
		sym->dname = rz_str_dup(s->name);
		sym->name = rz_str_dup(s->mangled_name);
	} else {
		sym->name = rz_str_dup(s->name ? s->name : s->mangled_name);
	}
	if (!sym->name || (s->name && s->mangled_name && !sym->dname)) {
		rz_bin_symbol_free(sym);
		return NULL;
	}
	sym->paddr = s->paddr;
	sym->vaddr = coresym_cache_element_pa2va(element, s->paddr);
	sym->size = s->size;
	sym->type = (s->flags & CORESYM_SYMBOL_FLAG_FUNCTION) ? RZ_BIN_TYPE_FUNC_STR : RZ_BIN_TYPE_NOTYPE_STR;
	sym->bind = (s->flags & CORESYM_SYMBOL_FLAG_EXTERNAL) ? RZ_BIN_BIND_GLOBAL_STR : RZ_BIN_BIND_LOCAL_STR;
	const char *name = RZ_STR_ISNOTEMPTY(sym->dname) ? sym->dname : sym->name;
	if ((s->flags & CORESYM_SYMBOL_FLAG_OBJC) && rz_str_startswith(name, "+[")) {
		sym->method_flags |= RZ_BIN_METH_CLASS;
	}
	return sym;
}

static bool coresyms_load_buffer(RzBinFile *bf, RzBinObject *obj, RzBuffer *buf, Sdb *sdb) {
	if (!symbols_check_magic(buf)) {
		RZ_LOG_ERROR("symbols: invalid magic\n");
		return false;
	}
	SymbolsMetadata sm = { 0 };
	if (!symbols_parse_metadata(buf, &sm)) {
		return false;
	}
	ut64 element = 0;
	if (!symbols_find_cache_element(buf, sm.end, &element)) {
		return false;
	}
	char *file_name = NULL;
	if (sm.namelen) {
		// the metadata bounds guarantee that the whole name is in the buffer
		file_name = rz_buf_get_nstring(buf, sm.name_offset, sm.namelen, false);
		if (!file_name) {
			return false;
		}
	}
	// without these the element addresses are mapped with the __PAGEZERO heuristic only
	// the element block may start before sm.end: its header overlaps the last segment entries
	const ut64 block_start = element - SYMBOLS_ELEMENT_BLOCK_HDR;
	ut32 n_segments = 0;
	CoreSymImageSegment *segments = symbols_read_image_segments(buf, &sm, block_start, &n_segments);
	obj->bin_obj = coresym_cache_element_new(buf, element, sm.bits, file_name, segments, n_segments);
	free(segments);
	free(file_name);
	return obj->bin_obj != NULL;
}

static RzPVector /*<RzBinSection *>*/ *coresyms_sections(RzBinFile *bf) {
	RzPVector *res = rz_pvector_new((RzPVectorFree)rz_bin_section_free);
	rz_return_val_if_fail(res && bf->o && bf->o->bin_obj, res);
	CoreSymCacheElement *element = bf->o->bin_obj;
	size_t i;
	for (i = 0; i < element->hdr->n_segments; i++) {
		CoreSymCacheElementSegment *seg = &element->segments[i];
		RzBinSection *s = bin_section_from_segment(seg);
		if (s) {
			rz_pvector_push(res, s);
		}
	}
	for (i = 0; i < element->hdr->n_sections; i++) {
		CoreSymCacheElementSection *sect = &element->sections[i];
		RzBinSection *s = bin_section_from_section(sect);
		if (s) {
			rz_pvector_push(res, s);
		}
	}
	return res;
}

static ut64 coresyms_baddr(RzBinFile *bf) {
	return 0LL;
}

static RzBinInfo *coresyms_info(RzBinFile *bf) {
	SymbolsMetadata sm = { 0 };
	if (!symbols_parse_metadata(bf->buf, &sm)) {
		return NULL;
	}
	RzBinInfo *ret = RZ_NEW0(RzBinInfo);
	if (!ret) {
		return NULL;
	}
	ret->file = rz_str_dup(bf->file);
	ret->bclass = rz_str_dup("symbols");
	ret->os = rz_str_dup("unknown");
	ret->arch = rz_str_dup(sm.arch);
	ret->bits = sm.bits;
	ret->type = rz_str_dup("Symbols file");
	ret->subsystem = rz_str_dup("llvm");
	ret->has_va = true;

	return ret;
}

static bool coresyms_check_buffer(RzBuffer *b) {
	return symbols_check_magic(b);
}

static RzPVector /*<RzBinSymbol *>*/ *coresyms_symbols(RzBinFile *bf) {
	RzPVector *res = rz_pvector_new((RzPVectorFree)rz_bin_symbol_free);
	rz_return_val_if_fail(res && bf->o && bf->o->bin_obj, res);
	CoreSymCacheElement *element = bf->o->bin_obj;
	size_t i;
	HtUU *hash = ht_uu_new();
	if (!hash) {
		return res;
	}
	bool found = false;
	for (i = 0; i < element->hdr->n_lined_symbols; i++) {
		CoreSymCacheElementSymbol *sym = (CoreSymCacheElementSymbol *)&element->lined_symbols[i];
		ht_uu_find(hash, sym->paddr, &found);
		if (found) {
			continue;
		}
		RzBinSymbol *s = bin_symbol_from_symbol(element, sym);
		if (s) {
			rz_pvector_push(res, s);
			ht_uu_insert(hash, sym->paddr, 1);
		}
	}
	for (i = 0; i < element->hdr->n_symbols; i++) {
		CoreSymCacheElementSymbol *sym = &element->symbols[i];
		ht_uu_find(hash, sym->paddr, &found);
		if (found) {
			continue;
		}
		RzBinSymbol *s = bin_symbol_from_symbol(element, sym);
		if (s) {
			rz_pvector_push(res, s);
		}
	}
	ht_uu_free(hash);
	return res;
}

static ut64 coresyms_size(RzBinFile *bf) {
	return UT64_MAX;
}

static void coresyms_destroy(RzBinFile *bf) {
	coresym_cache_element_free(bf->o->bin_obj);
}

static RzStructuredData *coresyms_structure(RzBinFile *bf) {
	rz_return_val_if_fail(bf && bf->o && bf->o->bin_obj, NULL);

	char uuidstr[RZ_UUID_LENGTH] = { 0 };
	CoreSymCacheElement *element = bf->o->bin_obj;
	if (!element) {
		return NULL;
	}

	RzStructuredData *info = rz_structured_data_new_map();
	if (!info) {
		return NULL;
	}

	RzStructuredData *csyms = rz_structured_data_map_add_map(info, "symbols");
	if (!csyms) {
		rz_structured_data_free(info);
		return NULL;
	}

	rz_structured_data_map_add_unsigned(csyms, "cs_version", element->hdr->version, false);
	rz_structured_data_map_add_unsigned(csyms, "size", element->hdr->size, false);
	RzStructuredData *binary = rz_structured_data_map_add_map(csyms, "binary");
	if (!binary) {
		rz_structured_data_free(info);
		return NULL;
	}
	rz_structured_data_map_add_string(binary, "name", rz_str_get(element->file_name));
	rz_structured_data_map_add_string(binary, "version", rz_str_get(element->binary_version));

	rz_hex_bin2str(element->hdr->uuid, sizeof(element->hdr->uuid), uuidstr);
	rz_structured_data_map_add_string(csyms, "uuid", uuidstr);

	rz_structured_data_map_add_unsigned(csyms, "n_segments", element->hdr->n_segments, false);
	rz_structured_data_map_add_unsigned(csyms, "n_sections", element->hdr->n_sections, false);
	rz_structured_data_map_add_unsigned(csyms, "n_symbols", element->hdr->n_symbols, false);
	rz_structured_data_map_add_unsigned(csyms, "n_lined_symbols", element->hdr->n_lined_symbols, false);
	rz_structured_data_map_add_unsigned(csyms, "n_line_info", element->hdr->n_line_info, false);

	return info;
}

static RzBinSourceLineInfo *coresyms_lines(RzBinFile *bf) {
	rz_return_val_if_fail(bf && bf->o, NULL);
	CoreSymCacheElement *element = bf->o->bin_obj;
	if (!element || !element->hdr) {
		return NULL;
	}
	RzBinSourceLineInfoBuilder alice;
	rz_bin_source_line_info_builder_init(&alice);
	if (element->lined_symbols) {
		for (size_t i = 0; i < element->hdr->n_lined_symbols; i++) {
			CoreSymCacheElementLinedSymbol *lsym = &element->lined_symbols[i];
			ut64 addr = coresym_cache_element_pa2va(element, lsym->sym.paddr);
			ut32 sz = lsym->sym.size;
			rz_bin_source_line_info_builder_push_sample(&alice, addr, lsym->flc.line, lsym->flc.col, lsym->flc.file);
			rz_bin_source_line_info_builder_push_sample(&alice, addr + (sz ? sz : 1), 0, 0, NULL);
		}
	}
	if (element->line_info) {
		for (size_t i = 0; i < element->hdr->n_line_info; i++) {
			CoreSymCacheElementLineInfo *info = &element->line_info[i];
			ut64 addr = coresym_cache_element_pa2va(element, info->paddr);
			ut32 sz = info->size;
			rz_bin_source_line_info_builder_push_sample(&alice, addr, info->flc.line, info->flc.col, info->flc.file);
			rz_bin_source_line_info_builder_push_sample(&alice, addr + (sz ? sz : 1), 0, 0, NULL);
		}
	}
	return rz_bin_source_line_info_builder_build_and_fini(&alice);
}

RzBinPlugin rz_bin_plugin_symbols = {
	.name = "symbols",
	.desc = "Apple Symbols file",
	.license = "MIT",
	.author = "pancake",
	.load_buffer = &coresyms_load_buffer,
	.check_buffer = &coresyms_check_buffer,
	.symbols = &coresyms_symbols,
	.maps = &rz_bin_maps_of_file_sections,
	.sections = &coresyms_sections,
	.size = &coresyms_size,
	.baddr = &coresyms_baddr,
	.info = &coresyms_info,
	.bin_structure = &coresyms_structure,
	.destroy = &coresyms_destroy,
	.lines = coresyms_lines
};

#ifndef RZ_PLUGIN_INCORE
RZ_API RzLibStruct rizin_plugin = {
	.type = RZ_LIB_TYPE_BIN,
	.data = &rz_bin_plugin_symbols,
	.version = RZ_VERSION
};
#endif
