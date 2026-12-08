// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2021-2023 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2020 Francesco Tamagni <mrmacete@protonmail.ch>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file
 * \brief Handling of modern "chained fixups" in Mach-O binaries
 *
 * This is used in Mach-O binaries that either contain a LC_DYLD_CHANGED_FIXUPS
 * load commands or BIND_OPCODE_THREADED in their dyld info. This is especially present in, but not
 * limited to binaries with the "arm64e" architecture, as Apple calls it, which is essentially
 * arm64 with pointer authentication.
 * In particular, we strip away additional info stored inside of pointers in the binary so we get
 * the raw pointers out for convenient analysis.
 *
 * see also mach0_relocs.c for additional modification of the data that might happen.
 */

#include "mach0.h"

#include "mach0_utils.inc"

// page size used to rebuild the chained starts from the threaded binds/rebases
#define DYLD_CHAINED_THREADED_PAGE_SIZE 0x1000
// lib ordinals above these values are negative special ordinals (BIND_SPECIAL_DYLIB_*)
#define DYLD_CHAINED_IMPORT_SPECIAL_ORDINAL_MIN   0xf0
#define DYLD_CHAINED_IMPORT64_SPECIAL_ORDINAL_MIN 0xfff0
// shift of the high8 bits of the target of the rebase pointers
#define DYLD_CHAINED_PTR_HIGH8_SHIFT 56
// bias of the non-pointer integers "stolen" to make a chain, see OutputFile::chain32bitPointers in ld64
#define DYLD_CHAINED_PTR_32_NON_POINTER_BIAS 0x04000000

static bool mach0_init_chained_fixups_header(RzBuffer *buf, ut64 *offset, struct dyld_chained_fixups_header *header) {
	return rz_buf_read_le32_offset(buf, offset, &header->fixups_version) &&
		rz_buf_read_le32_offset(buf, offset, &header->starts_offset) &&
		rz_buf_read_le32_offset(buf, offset, &header->imports_offset) &&
		rz_buf_read_le32_offset(buf, offset, &header->symbols_offset) &&
		rz_buf_read_le32_offset(buf, offset, &header->imports_count) &&
		rz_buf_read_le32_offset(buf, offset, &header->imports_format) &&
		rz_buf_read_le32_offset(buf, offset, &header->symbols_format);
}

static bool mach0_init_chained_starts_in_segment(RzBuffer *buf, ut64 *offset, struct rz_dyld_chained_starts_in_segment *segment) {
	return rz_buf_read_le32_offset(buf, offset, &segment->size) &&
		rz_buf_read_le16_offset(buf, offset, &segment->page_size) &&
		rz_buf_read_le16_offset(buf, offset, &segment->pointer_format) &&
		rz_buf_read_le64_offset(buf, offset, &segment->segment_offset) &&
		rz_buf_read_le32_offset(buf, offset, &segment->max_valid_pointer) &&
		rz_buf_read_le16_offset(buf, offset, &segment->page_count);
}

#define CHAINED_IMPORT_BITS(dst, count) \
	do { \
		dst = raw_val & rz_num_bitmask(count); \
		raw_val >>= count; \
	} while (0)

static bool mach0_init_chained_import(RzBuffer *buf, ut64 *offset, struct dyld_chained_import *import) {
	ut32 raw_val = 0;
	if (!rz_buf_read_le32_offset(buf, offset, &raw_val)) {
		return false;
	}
	CHAINED_IMPORT_BITS(import->lib_ordinal, 8);
	CHAINED_IMPORT_BITS(import->weak_import, 1);
	CHAINED_IMPORT_BITS(import->name_offset, 23);
	return true;
}

static bool mach0_init_chained_import_addend(RzBuffer *buf, ut64 *offset, struct dyld_chained_import_addend *import) {
	ut32 raw_val = 0;
	ut32 addend = 0;
	if (!rz_buf_read_le32_offset(buf, offset, &raw_val) ||
		!rz_buf_read_le32_offset(buf, offset, &addend)) {
		return false;
	}
	CHAINED_IMPORT_BITS(import->lib_ordinal, 8);
	CHAINED_IMPORT_BITS(import->weak_import, 1);
	CHAINED_IMPORT_BITS(import->name_offset, 23);
	import->addend = (st32)addend;
	return true;
}

static bool mach0_init_chained_import_addend64(RzBuffer *buf, ut64 *offset, struct dyld_chained_import_addend64 *import) {
	ut64 raw_val = 0;
	ut64 addend = 0;
	if (!rz_buf_read_le64_offset(buf, offset, &raw_val) ||
		!rz_buf_read_le64_offset(buf, offset, &addend)) {
		return false;
	}
	import->addend = (st64)addend;
	CHAINED_IMPORT_BITS(import->lib_ordinal, 16);
	CHAINED_IMPORT_BITS(import->weak_import, 1);
	CHAINED_IMPORT_BITS(import->reserved, 15);
	CHAINED_IMPORT_BITS(import->name_offset, 32);
	return true;
}

#undef CHAINED_IMPORT_BITS

static bool mach0_init_chained_import_by_format(RzBuffer *buf, ut64 *offset, enum dyld_chained_import_format format, void *import) {
	switch (format) {
	case DYLD_CHAINED_IMPORT:
		return mach0_init_chained_import(buf, offset, import);
	case DYLD_CHAINED_IMPORT_ADDEND:
		return mach0_init_chained_import_addend(buf, offset, import);
	case DYLD_CHAINED_IMPORT_ADDEND64:
		return mach0_init_chained_import_addend64(buf, offset, import);
	default:
		rz_warn_if_reached();
		return false;
	}
}

static void parse_chained_imports(RzBuffer *buf, ut32 offset, struct dyld_chained_fixups_header *header, struct mach0_chained_fixups_t *cf) {
	// MachOAnalyzer::forEachChainedFixupTarget
	if (header->imports_format != DYLD_CHAINED_IMPORT &&
		header->imports_format != DYLD_CHAINED_IMPORT_ADDEND &&
		header->imports_format != DYLD_CHAINED_IMPORT_ADDEND64) {
		RZ_LOG_WARN("mach0: unsupported Mach-O chained import format: %d\n", (int)header->imports_format);
		return;
	}
	if (!header->imports_count) {
		return;
	}
	cf->imports_format = header->imports_format;
	size_t import_sz = dyld_chained_import_format_size(cf->imports_format);
	rz_return_if_fail(import_sz);
	rz_vector_init(&cf->imports, import_sz, NULL, NULL);
	if (SZT_MUL_OVFCHK(header->imports_count, import_sz)) {
		return;
	}
	// the imports table is used only when it is fully contained in the buffer
	ut64 imports_at = (ut64)offset + header->imports_offset;
	ut64 imports_size = (ut64)header->imports_count * import_sz;
	if (imports_at + imports_size > rz_buf_size(buf)) {
		return;
	}
	rz_vector_reserve(&cf->imports, header->imports_count);
	ut64 cursor = imports_at;
	for (size_t i = 0; i < header->imports_count; i++) {
		void *dst = rz_vector_push(&cf->imports, NULL);
		if (!dst) {
			break;
		}
		if (!mach0_init_chained_import_by_format(buf, &cursor, cf->imports_format, dst)) {
			rz_vector_pop(&cf->imports, NULL);
			break;
		}
	}
}

/**
 * \brief Maximum chained import ordinal + 1
 * \param obj Mach-O object
 * \return The number of chained imports
 */
RZ_IPI size_t MACH0_(chained_imports_count)(RZ_NONNULL struct MACH0_(obj_t) * obj) {
	rz_return_val_if_fail(obj, 0);
	return rz_vector_len(&obj->chained_fixups.imports);
}

/**
 * \brief Copy contents of a dyld_chained_import* of the binary into \p dst
 * \param obj Mach-O object to read the import from
 * \param ordinal Index of the import, given by chained pointers
 * \param dst Where the import is copied to; its name, if any, is owned by \p obj
 * \return true if an import with the given ordinal was found and read successfully
 */
RZ_IPI bool MACH0_(get_chained_import)(RZ_NONNULL struct MACH0_(obj_t) * obj, ut32 ordinal, RZ_NONNULL RZ_OUT struct MACH0_(chained_import_t) * dst) {
	rz_return_val_if_fail(obj && dst, false);
	// MachOAnalyzer::forEachChainedFixupTarget
	if (ordinal >= rz_vector_len(&obj->chained_fixups.imports)) {
		return false;
	}
	void *raw = rz_vector_index_ptr(&obj->chained_fixups.imports, ordinal);
	switch (obj->chained_fixups.imports_format) {
	case DYLD_CHAINED_IMPORT_THREADED: {
		RzDyldChainedImportThreaded *s = raw;
		dst->lib_ordinal = s->lib_ord;
		dst->weak_import = false;
		dst->name_offset = 0;
		dst->name = s->sym_name;
		dst->addend = s->addend;
		break;
	}
	case DYLD_CHAINED_IMPORT: {
		struct dyld_chained_import *s = raw;
		dst->lib_ordinal = s->lib_ordinal > DYLD_CHAINED_IMPORT_SPECIAL_ORDINAL_MIN ? (st8)s->lib_ordinal : s->lib_ordinal;
		dst->weak_import = s->weak_import != 0;
		dst->name_offset = s->name_offset;
		dst->name = NULL;
		dst->addend = 0;
		break;
	}
	case DYLD_CHAINED_IMPORT_ADDEND: {
		struct dyld_chained_import_addend *s = raw;
		dst->lib_ordinal = s->lib_ordinal > DYLD_CHAINED_IMPORT_SPECIAL_ORDINAL_MIN ? (st8)s->lib_ordinal : s->lib_ordinal;
		dst->weak_import = s->weak_import != 0;
		dst->name_offset = s->name_offset;
		dst->name = NULL;
		dst->addend = s->addend;
		break;
	}
	case DYLD_CHAINED_IMPORT_ADDEND64: {
		struct dyld_chained_import_addend64 *s = raw;
		dst->lib_ordinal = s->lib_ordinal > DYLD_CHAINED_IMPORT64_SPECIAL_ORDINAL_MIN ? (st8)s->lib_ordinal : s->lib_ordinal;
		dst->weak_import = s->weak_import != 0;
		dst->name_offset = s->name_offset;
		dst->name = NULL;
		dst->addend = s->addend;
		break;
	}
	default:
		rz_warn_if_reached();
		return false;
	}
	return true;
}

/**
 * \brief Returns the symbol name of a chained import
 * \param obj Mach-O object containing the chained symbols
 * \param imp Chained import, as returned by MACH0_(get_chained_import)()
 * \return The name of the symbol, or NULL if it cannot be read
 */
RZ_IPI RZ_OWN char *MACH0_(chained_import_read_symbol_name)(RZ_BORROW RZ_NONNULL struct MACH0_(obj_t) * obj, RZ_BORROW RZ_NONNULL struct MACH0_(chained_import_t) * imp) {
	rz_return_val_if_fail(obj && imp, NULL);
	if (imp->name) {
		return rz_str_dup(imp->name);
	}
	return MACH0_(read_chained_symbol)(obj, imp->name_offset);
}

/**
 * \brief Reads a symbol name from the chained fixups symbol pool
 * \param obj Mach-O object containing the chained symbols
 * \param name_offset Offset of the name within the symbol pool
 * \return The name, an empty string if \p name_offset is out of bounds, or NULL if there is no symbol pool
 */
RZ_IPI RZ_OWN char *MACH0_(read_chained_symbol)(RZ_BORROW RZ_NONNULL struct MACH0_(obj_t) * obj, ut32 name_offset) {
	rz_return_val_if_fail(obj, NULL);
	const struct mach0_chained_fixups_t *cf = &obj->chained_fixups;
	if (cf->symbols_base_paddr == UT64_MAX) {
		return NULL;
	}
	if (!cf->symbols || name_offset >= cf->symbols_size) {
		return rz_str_dup("");
	}
	size_t max_len = RZ_MIN(cf->symbols_size - name_offset, RZ_BIN_MACH0_STRING_LENGTH);
	return rz_str_ndup(cf->symbols + name_offset, max_len);
}

/**
 * \brief Frees the chained starts of every segment and resets their count
 */
static void chained_starts_fini(RZ_NULLABLE struct mach0_chained_fixups_t *cf) {
	if (!cf || !cf->starts) {
		return;
	}
	for (size_t i = 0; i < cf->starts_count; i++) {
		if (cf->starts[i]) {
			free(cf->starts[i]->page_start);
			free(cf->starts[i]->chain_starts);
			free(cf->starts[i]);
		}
	}
	RZ_FREE(cf->starts);
	cf->starts_count = 0;
}

/**
 * \brief Copies the strings referenced by the chained imports
 */
static void parse_chained_symbols(RzBuffer *buf, ut64 base, ut64 end, struct mach0_chained_fixups_t *cf) {
	if (base >= end) {
		return;
	}
	ut64 size = end - base;
	char *symbols = calloc(size + 1, 1);
	if (!symbols) {
		return;
	}
	ut64 offset = base;
	if (!rz_buf_read_offset(buf, &offset, (ut8 *)symbols, size)) {
		free(symbols);
		return;
	}
	cf->symbols = symbols;
	cf->symbols_size = size;
}

/**
 * \brief Parses the chained fixups (LC_DYLD_CHAINED_FIXUPS) header, starts, imports and symbols
 * \param bin Mach-O object where the chained fixups are stored
 * \param buf Buffer containing the Mach-O binary
 * \param offset File offset of the chained fixups data (dataoff of LC_DYLD_CHAINED_FIXUPS), used as physical address
 * \param size Size of the chained fixups data
 * \return true if the chained fixups were parsed (or already were), false otherwise
 */
RZ_IPI bool MACH0_(parse_chained_fixups)(RZ_NONNULL struct MACH0_(obj_t) * bin, RZ_NONNULL RzBuffer *buf, ut32 offset, ut32 size) {
	rz_return_val_if_fail(bin && buf, false);
	if (bin->chained_fixups.starts) {
		// only the first LC_DYLD_CHAINED_FIXUPS command is used
		RZ_LOG_WARN("mach0: multiple LC_DYLD_CHAINED_FIXUPS commands, ignoring the one at 0x%" PFMT32x "\n", offset);
		return true;
	}
	struct dyld_chained_fixups_header header;
	if (size < sizeof(header)) {
		return false;
	}
	ut64 header_offset = offset;
	if (!mach0_init_chained_fixups_header(buf, &header_offset, &header)) {
		return false;
	}
	if (header.fixups_version > 0) {
		RZ_LOG_ERROR("mach0: unsupported fixups version: %u\n", header.fixups_version);
		return false;
	}
	const ut64 starts_at = (ut64)offset + header.starts_offset;
	if (header.starts_offset > size) {
		return false;
	}
	ut64 cursor = starts_at;
	ut32 starts_count = 0;
	if (!rz_buf_read_le32_offset(buf, &cursor, &starts_count)) {
		return false;
	}
	// the segment offsets follow the count: it cannot be bigger than what fits in the fixups data
	const ut64 max_starts = (size - header.starts_offset) / sizeof(ut32);
	if (starts_count > max_starts) {
		RZ_LOG_ERROR("mach0: invalid chained fixups starts count %" PFMT32u "\n", starts_count);
		return false;
	}
	struct mach0_chained_fixups_t *cf = &bin->chained_fixups;
	cf->starts_count = starts_count;

	// chained starts
	cf->starts = RZ_NEWS0(struct rz_dyld_chained_starts_in_segment *, cf->starts_count);
	if (!cf->starts) {
		cf->starts_count = 0;
		return false;
	}
	size_t max_count = bin->nsegs;
	if (max_count > cf->starts_count) {
		max_count = cf->starts_count;
	}
	for (size_t i = 0; i < max_count; i++) {
		ut32 seg_off = 0;
		const ut64 seg_off_at = cursor;
		if (!rz_buf_read_le32_offset(buf, &cursor, &seg_off)) {
			RZ_LOG_ERROR("mach0: failed to read segment offset at: %" PFMT64x "\n", seg_off_at);
			goto error;
		} else if (!seg_off) {
			continue;
		}
		struct rz_dyld_chained_starts_in_segment *cur_seg = RZ_NEW0(struct rz_dyld_chained_starts_in_segment);
		if (!cur_seg) {
			goto error;
		}
		cf->starts[i] = cur_seg;
		ut64 offset_page = starts_at + seg_off;
		if (!mach0_init_chained_starts_in_segment(buf, &offset_page, cur_seg)) {
			goto error;
		}
		if (cur_seg->page_count > 0) {
			ut16 *page_start = RZ_NEWS0(ut16, cur_seg->page_count);
			if (!page_start) {
				cur_seg->page_count = 0;
				goto error;
			}
			for (size_t j = 0; j < cur_seg->page_count; ++j) {
				if (!rz_buf_read_le16_offset(buf, &offset_page, &page_start[j])) {
					free(page_start);
					cur_seg->page_count = 0;
					goto error;
				}
			}
			cur_seg->page_start = page_start;
		}
		// the remaining bytes of the segment starts are the chain starts of the pages with multiple starts
		const ut64 parsed_size = offset_page - (starts_at + seg_off);
		if (cur_seg->size > parsed_size) {
			const ut64 count = RZ_MIN((cur_seg->size - parsed_size) / sizeof(ut16), UT16_MAX);
			ut16 *chain_starts = count ? RZ_NEWS0(ut16, count) : NULL;
			if (chain_starts && rz_buf_read_le16_array_offset(buf, &offset_page, chain_starts, count)) {
				cur_seg->chain_starts = chain_starts;
				cur_seg->chain_starts_count = count;
			} else {
				free(chain_starts);
			}
		}
	}

	parse_chained_imports(buf, offset, &header, cf);

	if (header.symbols_format == 0) {
		// Only 0 is implemented in ld64 at the time of writing
		cf->symbols_base_paddr = (ut64)offset + header.symbols_offset;
		parse_chained_symbols(buf, cf->symbols_base_paddr, RZ_MIN((ut64)offset + size, bin->size), cf);
	} else {
		RZ_LOG_WARN("mach0: unsupported Mach-O chained symbols format: %d\n", (int)header.symbols_format);
		cf->symbols_base_paddr = UT64_MAX;
	}
	return true;

error:
	// leave no partial starts behind, otherwise the binary would look like it has chained fixups
	chained_starts_fini(cf);
	return false;
}

typedef struct {
	struct MACH0_(obj_t) * bin;
	struct rz_dyld_chained_starts_in_segment *cur_seg;
	size_t cur_seg_idx;
	bool found_threaded;
} ReconstructThreadedCtx;

static void chained_import_threaded_fini(void *e, void *user) {
	RzDyldChainedImportThreaded *imp = e;
	free(imp->sym_name);
}

static void reconstruct_threaded_table_size(ut64 table_size, void *user) {
	ReconstructThreadedCtx *ctx = user;
	ctx->found_threaded = true;
	struct mach0_chained_fixups_t *cf = &ctx->bin->chained_fixups;
	rz_vector_fini(&cf->imports);
	cf->imports_format = DYLD_CHAINED_IMPORT_THREADED;
	rz_vector_init(&cf->imports, sizeof(RzDyldChainedImportThreaded), chained_import_threaded_fini, NULL);
	void *v = rz_vector_insert_range(&cf->imports, 0, NULL, table_size);
	if (!v) {
		return;
	}
	memset(v, 0, table_size * sizeof(RzDyldChainedImportThreaded));
}

static void reconstruct_threaded_bind(ut64 paddr, ut64 vaddr, st64 addend, ut8 rel_type, int lib_ord, int sym_ord, const char *sym_name, void *user) {
	if (sym_ord < 0 || !sym_name) {
		return;
	}
	ReconstructThreadedCtx *ctx = user;
	struct mach0_chained_fixups_t *cf = &ctx->bin->chained_fixups;
	if (cf->imports_format != DYLD_CHAINED_IMPORT_THREADED) {
		RZ_LOG_ERROR("mach0: missing BIND_SUBOPCODE_THREADED_SET_BIND_ORDINAL_TABLE_SIZE_ULEB before bind\n");
		return;
	}
	if (sym_ord >= rz_vector_len(&cf->imports)) {
		RZ_LOG_ERROR("mach0: imports overflow BIND_SUBOPCODE_THREADED_SET_BIND_ORDINAL_TABLE_SIZE_ULEB value\n");
		return;
	}
	RzDyldChainedImportThreaded *imp = rz_vector_index_ptr(&cf->imports, sym_ord);
	free(imp->sym_name);
	imp->sym_name = rz_str_dup(sym_name);
	imp->lib_ord = lib_ord;
	imp->addend = addend;
}

static void reconstruct_threaded_apply(int seg_idx, ut64 seg_off, void *user) {
	ReconstructThreadedCtx *ctx = user;
	struct mach0_chained_fixups_t *cf = &ctx->bin->chained_fixups;
	const size_t ps = DYLD_CHAINED_THREADED_PAGE_SIZE;
	if (!cf->starts || seg_idx < 0 || (size_t)seg_idx >= cf->starts_count || seg_idx >= ctx->bin->nsegs) {
		return;
	}
	if (!ctx->cur_seg || ctx->cur_seg_idx != (size_t)seg_idx) {
		ctx->cur_seg_idx = seg_idx;
		ctx->cur_seg = cf->starts[seg_idx];
		if (!ctx->cur_seg) {
			ctx->cur_seg = RZ_NEW0(struct rz_dyld_chained_starts_in_segment);
			if (!ctx->cur_seg) {
				return;
			}
			cf->starts[seg_idx] = ctx->cur_seg;
			ctx->cur_seg->pointer_format = DYLD_CHAINED_PTR_ARM64E;
			ctx->cur_seg->page_size = ps;
			// round up without overflowing, page_count is a ut16
			const ut64 vmsize = ctx->bin->segs[seg_idx].vmsize;
			ctx->cur_seg->page_count = RZ_MIN(vmsize / ps + (vmsize % ps ? 1 : 0), UT16_MAX);
			if (ctx->cur_seg->page_count > 0) {
				ctx->cur_seg->page_start = RZ_NEWS0(ut16, ctx->cur_seg->page_count);
				if (!ctx->cur_seg->page_start) {
					ctx->cur_seg->page_count = 0;
					return;
				}
				for (size_t i = 0; i < ctx->cur_seg->page_count; i++) {
					ctx->cur_seg->page_start[i] = DYLD_CHAINED_PTR_START_NONE;
				}
			}
		}
	}
	if (ctx->cur_seg && ctx->cur_seg->page_start) {
		ut64 page_index = seg_off / ps;
		if (page_index < ctx->cur_seg->page_count) {
			ctx->cur_seg->page_start[page_index] = seg_off % ps;
		}
	}
}

/**
 * \brief Reconstructs the chained fixups starts from the BIND_OPCODE_THREADED bind opcodes (older arm64e binaries)
 * \param bin Mach-O object where the chained fixups are stored
 * \param buf Buffer containing the Mach-O binary
 */
RZ_IPI void MACH0_(reconstruct_chained_fixups_from_threaded)(RZ_NONNULL struct MACH0_(obj_t) * bin, RZ_NONNULL RzBuffer *buf) {
	rz_return_if_fail(bin && buf);
	struct mach0_chained_fixups_t *cf = &bin->chained_fixups;
	// drop what a failed LC_DYLD_CHAINED_FIXUPS parsing may have left behind
	chained_starts_fini(cf);
	if (bin->nsegs <= 0 || !bin->segs) {
		return;
	}
	cf->starts_count = bin->nsegs;
	cf->starts = RZ_NEWS0(struct rz_dyld_chained_starts_in_segment *, cf->starts_count);
	if (!cf->starts) {
		return;
	}
	cf->symbols_base_paddr = UT64_MAX;
	ReconstructThreadedCtx ctx = {
		.bin = bin
	};
	// clang-format off
	MACH0_(bind_opcodes_foreach)(bin, buf, reconstruct_threaded_table_size, reconstruct_threaded_bind, reconstruct_threaded_apply, &ctx);
	// clang-format on
	if (!ctx.found_threaded) {
		// found no BIND_OPCODE_THREADED to reconstruct chained relocs from,
		// so allow MACH0_(has_chained_fixups)() to still be false
		chained_starts_fini(cf);
	}
}

#define IS_PTR_AUTH(x) ((x & (1ULL << 63)) != 0)
#define IS_PTR_BIND(x) ((x & (1ULL << 62)) != 0)
#define IS_FMT_32(fmt) (fmt == DYLD_CHAINED_PTR_32 || fmt == DYLD_CHAINED_PTR_32_CACHE || fmt == DYLD_CHAINED_PTR_32_FIRMWARE)

// the addend of the arm64e binds is a signed 19 bits value (+/-256K)
#define ARM64E_BIND_ADDEND_BITS 19

static bool mach0_init_chained_raw_ptr(RzBuffer *buf, ut64 *offset, ut16 fmt, ut64 *out) {
	if (IS_FMT_32(fmt)) {
		ut32 val = 0;
		if (!rz_buf_read_le32_offset(buf, offset, &val)) {
			return false;
		}
		*out = val;
		return true;
	}
	return rz_buf_read_le64_offset(buf, offset, out);
}

static ut64 sign_extend(ut64 value, ut32 bits) {
	const ut64 sign = 1ULL << (bits - 1);
	return (value ^ sign) - sign;
}

/**
 * \brief Decodes the arm64e chained pointer formats (DYLD_CHAINED_PTR_ARM64E*)
 *
 * The unauthenticated rebase target is a virtual address for DYLD_CHAINED_PTR_ARM64E and DYLD_CHAINED_PTR_ARM64E_FIRMWARE,
 * otherwise it is an offset from the base virtual address; the authenticated rebase target is always such an offset.
 */
static ut64 decode_arm64e_pointer(const struct MACH0_(obj_t) * obj, ut16 fmt, ut64 raw_ptr, struct mach0_chained_fixup_t *fixup) {
	const bool is_auth = IS_PTR_AUTH(raw_ptr);
	if (IS_PTR_BIND(raw_ptr)) {
		fixup->is_bind = true;
		if (fmt == DYLD_CHAINED_PTR_ARM64E_USERLAND24) {
			if (is_auth) {
				struct dyld_chained_ptr_arm64e_auth_bind24 p;
				dyld_chained_ptr_arm64e_auth_bind24_read(&p, raw_ptr);
				fixup->bind_ordinal = p.ordinal;
				return p.next;
			}
			struct dyld_chained_ptr_arm64e_bind24 p;
			dyld_chained_ptr_arm64e_bind24_read(&p, raw_ptr);
			fixup->bind_ordinal = p.ordinal;
			fixup->addend = sign_extend(p.addend, ARM64E_BIND_ADDEND_BITS);
			return p.next;
		}
		if (is_auth) {
			struct dyld_chained_ptr_arm64e_auth_bind p;
			dyld_chained_ptr_arm64e_auth_bind_read(&p, raw_ptr);
			fixup->bind_ordinal = p.ordinal;
			return p.next;
		}
		struct dyld_chained_ptr_arm64e_bind p;
		dyld_chained_ptr_arm64e_bind_read(&p, raw_ptr);
		fixup->bind_ordinal = p.ordinal;
		fixup->addend = sign_extend(p.addend, ARM64E_BIND_ADDEND_BITS);
		return p.next;
	}
	if (is_auth) {
		struct dyld_chained_ptr_arm64e_auth_rebase p;
		dyld_chained_ptr_arm64e_auth_rebase_read(&p, raw_ptr);
		fixup->result = obj->baddr + p.target;
		return p.next;
	}
	struct dyld_chained_ptr_arm64e_rebase p;
	dyld_chained_ptr_arm64e_rebase_read(&p, raw_ptr);
	fixup->result = ((ut64)p.high8 << DYLD_CHAINED_PTR_HIGH8_SHIFT) | p.target;
	if (fmt != DYLD_CHAINED_PTR_ARM64E && fmt != DYLD_CHAINED_PTR_ARM64E_FIRMWARE) {
		fixup->result += obj->baddr;
	}
	return p.next;
}

/**
 * \brief Decodes the chained pointer \p raw_ptr stored with the format \p segment->pointer_format into \p fixup
 * \param stride Set to the stride of the format, in bytes
 * \return The offset of the next pointer of the chain in strides (0 when it is the last one), or UT64_MAX for unsupported formats
 */
static ut64 decode_chained_pointer(const struct MACH0_(obj_t) * obj, const struct rz_dyld_chained_starts_in_segment *segment, ut64 raw_ptr, struct mach0_chained_fixup_t *fixup, ut64 *stride) {
	const ut16 fmt = segment->pointer_format;
	switch (fmt) {
	case DYLD_CHAINED_PTR_ARM64E:
	case DYLD_CHAINED_PTR_ARM64E_USERLAND:
	case DYLD_CHAINED_PTR_ARM64E_USERLAND24:
		*stride = 8;
		return decode_arm64e_pointer(obj, fmt, raw_ptr, fixup);
	case DYLD_CHAINED_PTR_ARM64E_KERNEL:
	case DYLD_CHAINED_PTR_ARM64E_FIRMWARE:
		*stride = 4;
		return decode_arm64e_pointer(obj, fmt, raw_ptr, fixup);
	case DYLD_CHAINED_PTR_64:
	case DYLD_CHAINED_PTR_64_OFFSET: {
		*stride = 4;
		struct dyld_chained_ptr_64_bind bind;
		dyld_chained_ptr_64_bind_read(&bind, raw_ptr);
		if (bind.bind) {
			fixup->addend = bind.addend;
			fixup->is_bind = true;
			fixup->bind_ordinal = bind.ordinal;
			return bind.next;
		}
		struct dyld_chained_ptr_64_rebase p;
		dyld_chained_ptr_64_rebase_read(&p, raw_ptr);
		fixup->result = ((ut64)p.high8 << DYLD_CHAINED_PTR_HIGH8_SHIFT) | p.target;
		if (fmt == DYLD_CHAINED_PTR_64_OFFSET) {
			fixup->result += obj->baddr;
		}
		return p.next;
	}
	case DYLD_CHAINED_PTR_64_KERNEL_CACHE:
	case DYLD_CHAINED_PTR_X86_64_KERNEL_CACHE: {
		*stride = fmt == DYLD_CHAINED_PTR_X86_64_KERNEL_CACHE ? 1 : 4;
		struct dyld_chained_ptr_64_kernel_cache_rebase p;
		dyld_chained_ptr_64_kernel_cache_rebase_read(&p, raw_ptr);
		// the target is relative to the cache level, only the current one (level 0) is known
		fixup->result = obj->baddr + p.target;
		return p.next;
	}
	case DYLD_CHAINED_PTR_ARM64E_SHARED_CACHE: {
		*stride = 8;
		if (IS_PTR_AUTH(raw_ptr)) {
			struct dyld_chained_ptr_arm64e_shared_cache_auth_rebase p;
			dyld_chained_ptr_arm64e_shared_cache_auth_rebase_read(&p, raw_ptr);
			fixup->result = obj->baddr + p.runtimeOffset;
			return p.next;
		}
		struct dyld_chained_ptr_arm64e_shared_cache_rebase p;
		dyld_chained_ptr_arm64e_shared_cache_rebase_read(&p, raw_ptr);
		fixup->result = obj->baddr + (((ut64)p.high8 << DYLD_CHAINED_PTR_HIGH8_SHIFT) | p.runtimeOffset);
		return p.next;
	}
	case DYLD_CHAINED_PTR_32: {
		*stride = 4;
		struct dyld_chained_ptr_32_bind bind;
		dyld_chained_ptr_32_bind_read(&bind, raw_ptr);
		if (bind.bind) {
			fixup->addend = bind.addend;
			fixup->is_bind = true;
			fixup->bind_ordinal = bind.ordinal;
			return bind.next;
		}
		struct dyld_chained_ptr_32_rebase rebase;
		dyld_chained_ptr_32_rebase_read(&rebase, raw_ptr);
		if (rebase.target > segment->max_valid_pointer) {
			// "stolen" non-ptr integers to make a chain, see OutputFile::chain32bitPointers in ld64
			fixup->result = rebase.target - (DYLD_CHAINED_PTR_32_NON_POINTER_BIAS + segment->max_valid_pointer) / 2;
		} else {
			fixup->result = rebase.target;
		}
		return rebase.next;
	}
	case DYLD_CHAINED_PTR_32_CACHE: {
		*stride = 4;
		struct dyld_chained_ptr_32_cache_rebase p;
		dyld_chained_ptr_32_cache_rebase_read(&p, raw_ptr);
		fixup->result = obj->baddr + p.target;
		return p.next;
	}
	case DYLD_CHAINED_PTR_32_FIRMWARE: {
		*stride = 4;
		struct dyld_chained_ptr_32_firmware_rebase p;
		dyld_chained_ptr_32_firmware_rebase_read(&p, raw_ptr);
		fixup->result = p.target;
		return p.next;
	}
	default:
		return UT64_MAX;
	}
}

/**
 * \brief Walks the chain starting at \p cursor and stores the fixups into obj->chained_fixups.fixups
 * \return false when the pointer format is unsupported
 */
static bool walk_chain(struct MACH0_(obj_t) * obj, RzBuffer *buf, const struct rz_dyld_chained_starts_in_segment *segment, ut64 cursor, ut64 end) {
	const ut64 eob = obj->size;
	const ut16 fmt = segment->pointer_format;
	while (cursor < eob && cursor < end) {
		ut64 raw_ptr = 0;
		ut64 raw_ptr_offset = cursor;
		if (!mach0_init_chained_raw_ptr(buf, &raw_ptr_offset, fmt, &raw_ptr)) {
			break;
		}
		struct mach0_chained_fixup_t fixup = {
			.paddr = cursor,
			.size = IS_FMT_32(fmt) ? 4 : 8,
			.result = raw_ptr
		};
		ut64 stride = 0;
		const ut64 delta = decode_chained_pointer(obj, segment, raw_ptr, &fixup, &stride);
		if (delta == UT64_MAX) {
			RZ_LOG_WARN("mach0: unsupported Mach-O pointer format: %u at paddr 0x%" PFMT64x "\n", fmt, cursor);
			return false;
		}
		if (cursor <= eob - fixup.size) {
			rz_vector_push(&obj->chained_fixups.fixups, &fixup);
		}
		if (!delta) {
			break;
		}
		cursor += delta * stride;
	}
	return true;
}

/**
 * \brief Walks all the chained pointers and stores them into obj->chained_fixups.fixups
 * \param obj Mach-O object containing the chained fixups starts
 * \param buf Buffer containing the Mach-O binary
 */
RZ_IPI void MACH0_(parse_chained_fixups_pointers)(RZ_NONNULL struct MACH0_(obj_t) * obj, RZ_NONNULL RzBuffer *buf) {
	rz_return_if_fail(obj && buf);
	if (!obj->chained_fixups.starts) {
		return;
	}
	ut64 eob = obj->size;
	ut64 nsegs_to_rebase = RZ_MIN(obj->chained_fixups.starts_count, obj->nsegs);
	for (int i = 0; i < nsegs_to_rebase; i++) {
		if (!obj->chained_fixups.starts[i]) {
			continue;
		}
		struct rz_dyld_chained_starts_in_segment *segment = obj->chained_fixups.starts[i];
		ut64 page_size = segment->page_size;
		ut64 start = obj->segs[i].fileoff;
		ut64 end = UT64_ADD_OVFCHK(start, obj->segs[i].filesize) ? UT64_MAX : start + obj->segs[i].filesize;
		if (start > eob || page_size < 1) {
			continue;
		}
		ut64 page_end_idx = (RZ_MIN(eob, end) - start) / page_size;
		// an unsupported pointer format stops only the current segment
		bool supported = true;
		for (ut64 page_idx = 0; supported && page_idx <= page_end_idx; page_idx++) {
			if (!segment->page_start || page_idx >= segment->page_count) {
				break;
			}
			ut16 page_start = segment->page_start[page_idx];
			if (page_start == DYLD_CHAINED_PTR_START_NONE) {
				continue;
			}
			const ut64 page_offset = start + page_idx * page_size;
			if (!(page_start & DYLD_CHAINED_PTR_START_MULTI)) {
				supported = walk_chain(obj, buf, segment, page_offset + page_start, end);
				continue;
			}
			// the page has multiple chains (32 bit formats), listed in chain_starts
			for (ut32 k = page_start & ~DYLD_CHAINED_PTR_START_MULTI; k < segment->chain_starts_count; k++) {
				const ut16 chain_start = segment->chain_starts[k];
				if (!walk_chain(obj, buf, segment, page_offset + (chain_start & ~DYLD_CHAINED_PTR_START_LAST), end)) {
					supported = false;
					break;
				}
				if (chain_start & DYLD_CHAINED_PTR_START_LAST) {
					break;
				}
			}
		}
	}
}

/**
 * \brief Iterates over all the chained fixups parsed by MACH0_(new_buf)()
 * \param obj Mach-O object
 * \param cb Callback called for each fixup
 * \param user User data passed to \p cb
 */
RZ_IPI void MACH0_(chained_fixups_foreach)(RZ_NONNULL struct MACH0_(obj_t) * obj, RZ_NONNULL mach0_chained_fixup_foreach_cb cb, RZ_NULLABLE void *user) {
	rz_return_if_fail(obj && cb);
	struct mach0_chained_fixup_t *fixup;
	rz_vector_foreach (&obj->chained_fixups.fixups, fixup) {
		cb(fixup, user);
	}
}

/**
 * \brief Checks if the binary has chained fixups (parsed or reconstructed from threaded binds)
 * \param obj Mach-O object
 * \return true if the binary has chained fixups
 */
RZ_IPI bool MACH0_(has_chained_fixups)(RZ_NONNULL struct MACH0_(obj_t) * obj) {
	rz_return_val_if_fail(obj, false);
	return !!obj->chained_fixups.starts;
}

/**
 * \brief Checks if a segment contains chained fixups
 * \param obj Mach-O object
 * \param seg_index Index of the segment
 * \return true if the segment at \p seg_index has chained fixups
 */
RZ_IPI bool MACH0_(segment_has_chained_fixups)(RZ_NONNULL struct MACH0_(obj_t) * obj, size_t seg_index) {
	rz_return_val_if_fail(obj, false);
	if (seg_index >= obj->nsegs || seg_index >= obj->chained_fixups.starts_count) {
		return false;
	}
	return obj->chained_fixups.starts && obj->chained_fixups.starts[seg_index];
}

static void fixups_patch_cb(struct mach0_chained_fixup_t *fixup, void *user) {
	RzBuffer *out_buf = user;
	if (fixup->is_bind) {
		// bind fixups are patched as relocations (see MACH0_(apply_patches)())
		return;
	}
	switch (fixup->size) {
	case 4:
		rz_buf_write_le32_at(out_buf, fixup->paddr, fixup->result);
		break;
	case 8:
		rz_buf_write_le64_at(out_buf, fixup->paddr, fixup->result);
		break;
	default:
		rz_warn_if_reached();
		break;
	}
}

/**
 * \brief Patches all the non-bind chained fixups parsed by MACH0_(new_buf)() into \p out_buf
 * \param obj Mach-O object containing the parsed chained fixups
 * \param out_buf Output buffer where the fixups are written
 */
RZ_IPI void MACH0_(patch_chained_fixups)(RZ_NONNULL struct MACH0_(obj_t) * obj, RZ_NONNULL RZ_OUT RzBuffer *out_buf) {
	rz_return_if_fail(obj && out_buf);
	// clang-format off
	MACH0_(chained_fixups_foreach)(obj, fixups_patch_cb, out_buf);
	// clang-format on
}
