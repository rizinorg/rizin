// SPDX-FileCopyrightText: 2026 moste00 <ubermenchun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file haskell.c
 *
 * Finds the code entries of binaries compiled by GHC.
 *
 * GHC describes each entry with an info table. The location of those tables in the binary
 * are and how their fields are ordered depends on the target, see next_to_code_format and
 * separate_format. Only 64-bit little-endian targets without profiling are
 * handled (verified on x86-64, aarch64, riscv64 and ppc64le).
 *
 * See rts/include/rts/storage/{InfoTables,ClosureTypes,FunTypes}.h in GHC.
 */

#include <rz_core.h>
#include "core_private.h"

#define HS_ENTRY_ALIGN     4 ///< Return continuations on aarch64 are only aligned to 4
#define HS_CLOSURE_ALIGN   8 ///< Static closures are aligned to a word
#define HS_BITMAP_BITS     6 ///< Low bits of a stack frame's layout, which hold its size
#define HS_BITMAP_MAX_SIZE 58
#define HS_MAX_FIELDS      1024 ///< Sanity limit, not from GHC
#define HS_MAX_ARITY       255 ///< Sanity limit, not from GHC
#define HS_MAX_DESC_SIZE   256
#define HS_CHUNK_SIZE      0x10000 ///< Bytes of a section that are read at once

#define HS_CALLING_CONVENTION "ghc"

typedef enum {
	HS_CONSTR = 1,
	HS_CONSTR_NOCAF = 7,
	HS_FUN = 8,
	HS_FUN_STATIC = 14,
	HS_THUNK = 15,
	HS_THUNK_STATIC = 21,
	HS_RET_SMALL = 30,
	HS_RET_BIG = 31,
} HsClosureType;

typedef enum {
	HS_ARG_GEN = 0,
	HS_ARG_GEN_BIG = 1,
	HS_ARG_BCO = 2, ///< Bytecode, never compiled
	HS_ARG_LAST = 28,
} HsFunType;

typedef enum {
	HS_TABLES_NEXT_TO_CODE, ///< Each table ends where the code of its entry starts
	HS_TABLES_SEPARATE, ///< The tables are in a data section and point to the code
} HsTableLayout;

/**
 * \brief Describes where the fields of an info table are.
 *
 * The offsets are relative to the anchor of the table, which is the code of the
 * entry if \p relative is set, and the start of the table otherwise.
 */
typedef struct {
	const char *section; ///< Name of the section that holds the tables
	bool relative; ///< Stored addresses are relative to the anchor, instead of absolute
	ut32 align; ///< Alignment of the anchor
	st32 layout_off;
	st32 type_off;
	st32 srt_off;
	st32 desc_off; ///< Only constructors
	st32 fun_type_off; ///< Only functions
	st32 arity_off; ///< Only functions
	ut32 std_size; ///< Size of the fields common to all the tables
	ut32 ext_size; ///< Size for constructors, and functions with a known argument pattern
	ut32 srt_size; ///< Size of the address that is appended to the two sizes above if there is an SRT
	ut32 gen_size; ///< Size for functions with an argument bitmap, the largest one
} HsTableFormat;

/**
 * \brief Format of HS_TABLES_NEXT_TO_CODE.
 *
 * Closures, return addresses, etc. point to the code, so the fields are found at
 * negative offsets from it. All the stored offsets are relative to the code.
 *
 *             0     1     2     3     4     5     6     7
 *          +-----+-----+-----+-----+-----+-----+-----+-----+
 *     -40  |            offset of the slow entry           |  only ARG_GEN, ARG_GEN_BIG
 *          +-----+-----+-----+-----+-----+-----+-----+-----+
 *     -32  |                argument bitmap                |  only ARG_GEN, ARG_GEN_BIG
 *          +-----+-----+-----+-----+-----+-----+-----+-----+
 *     -24  |     function type     |         arity         |  only functions
 *          |           offset of the description           |  only constructors
 *          +-----+-----+-----+-----+-----+-----+-----+-----+
 *     -16  |        pointers       |      non-pointers     |  constructors, functions, thunks
 *          |                  stack bitmap                 |  RET_SMALL
 *          |           offset of the stack bitmap          |  RET_BIG
 *          +-----+-----+-----+-----+-----+-----+-----+-----+
 *      -8  |      closure type     |   SRT offset, or tag  |  tag: only constructors
 *          +-----+-----+-----+-----+-----+-----+-----+-----+
 *       0  |               code of the entry               |  <- anchor
 *          +-----+-----+-----+-----+-----+-----+-----+-----+
 */
static const HsTableFormat next_to_code_format = {
	.section = ".text",
	.relative = true,
	.align = HS_ENTRY_ALIGN,
	.layout_off = -16,
	.type_off = -8,
	.srt_off = -4,
	.desc_off = -24,
	.fun_type_off = -24,
	.arity_off = -20,
	.std_size = 16,
	.ext_size = 24,
	.srt_size = 0, // The offset is one of the common fields
	.gen_size = 40,
};

/**
 * \brief Format of HS_TABLES_SEPARATE.
 *
 * All the stored addresses are absolute. The address of the SRT is left out if
 * there is no SRT, except for ARG_GEN and ARG_GEN_BIG, where more fields follow it.
 *
 *             0     1     2     3     4     5     6     7
 *          +-----+-----+-----+-----+-----+-----+-----+-----+
 *       0  |              address of the code              |  <- anchor
 *          +-----+-----+-----+-----+-----+-----+-----+-----+
 *       8  |        pointers       |      non-pointers     |  constructors, functions, thunks
 *          |                  stack bitmap                 |  RET_SMALL
 *          |          address of the stack bitmap          |  RET_BIG
 *          +-----+-----+-----+-----+-----+-----+-----+-----+
 *      16  |      closure type     |    has SRT, or tag    |  tag: only constructors
 *          +-----+-----+-----+-----+-----+-----+-----+-----+
 *      24  |     function type     |         arity         |  only functions
 *          |           address of the description          |  only constructors
 *          |               address of the SRT              |  only thunks, returns with an SRT
 *          +-----+-----+-----+-----+-----+-----+-----+-----+
 *      32  |               address of the SRT              |  only functions with an SRT, ARG_GEN, ARG_GEN_BIG
 *          +-----+-----+-----+-----+-----+-----+-----+-----+
 *      40  |                argument bitmap                |  only ARG_GEN, ARG_GEN_BIG
 *          +-----+-----+-----+-----+-----+-----+-----+-----+
 *      48  |           address of the slow entry           |  only ARG_GEN, ARG_GEN_BIG
 *          +-----+-----+-----+-----+-----+-----+-----+-----+
 */
static const HsTableFormat separate_format = {
	.section = ".data.rel.ro",
	.relative = false,
	.align = 8,
	.layout_off = 8,
	.type_off = 16,
	.srt_off = 20,
	.desc_off = 24,
	.fun_type_off = 24,
	.arity_off = 28,
	.std_size = 24,
	.ext_size = 32,
	.srt_size = 8,
	.gen_size = 56,
};

static const HsTableFormat *const table_formats[] = {
	[HS_TABLES_NEXT_TO_CODE] = &next_to_code_format,
	[HS_TABLES_SEPARATE] = &separate_format,
};

typedef enum {
	HS_KIND_INVALID = -1, ///< Not a supported closure type
	HS_KIND_CONSTR,
	HS_KIND_FUN,
	HS_KIND_THUNK,
	HS_KIND_RET,
	HS_KIND_COUNT,
} HsKind;

typedef struct {
	ut64 table; ///< Address of the first field
	ut64 entry; ///< Address of the code
	HsKind kind;
	ut32 type; ///< HsClosureType
	ut32 table_size;
	ut32 ptrs; ///< Pointer fields. Not set for HS_KIND_RET
	ut32 nptrs; ///< Non-pointer fields. Not set for HS_KIND_RET
	ut32 arity; ///< Only for HS_KIND_FUN
	char desc[HS_MAX_DESC_SIZE]; ///< "unit:Module.Name", only for HS_KIND_CONSTR
} HsInfoTable;

static HsKind closure_kind(ut32 type) {
	if (type >= HS_CONSTR && type <= HS_CONSTR_NOCAF) {
		return HS_KIND_CONSTR;
	}
	if (type >= HS_FUN && type <= HS_FUN_STATIC) {
		return HS_KIND_FUN;
	}
	if (type >= HS_THUNK && type <= HS_THUNK_STATIC) {
		return HS_KIND_THUNK;
	}
	if (type == HS_RET_SMALL || type == HS_RET_BIG) {
		return HS_KIND_RET;
	}
	return HS_KIND_INVALID;
}

/**
 * \brief Check the field counts of a heap closure.
 *
 * The types X_1_0, X_0_1, X_2_0, X_1_1 and X_0_2, which follow the generic type
 * X in this order, are only used for closures with exactly these counts.
 */
static bool are_fields_valid(const HsInfoTable *t) {
	static const ut8 counts[][2] = { { 1, 0 }, { 0, 1 }, { 2, 0 }, { 1, 1 }, { 0, 2 } };
	static const ut32 generic_types[] = {
		[HS_KIND_CONSTR] = HS_CONSTR,
		[HS_KIND_FUN] = HS_FUN,
		[HS_KIND_THUNK] = HS_THUNK,
	};
	ut32 idx = t->type - generic_types[t->kind];
	if (idx >= 1 && idx <= RZ_ARRAY_SIZE(counts)) {
		return t->ptrs == counts[idx - 1][0] && t->nptrs == counts[idx - 1][1];
	}
	return t->ptrs <= HS_MAX_FIELDS && t->nptrs <= HS_MAX_FIELDS;
}

static bool is_small_bitmap_valid(ut64 layout) {
	ut64 size = layout & ((1 << HS_BITMAP_BITS) - 1);
	return size <= HS_BITMAP_MAX_SIZE && !(layout >> HS_BITMAP_BITS >> size);
}

static bool is_mapped(RzCore *core, ut64 addr) {
	return rz_io_map_get(core->io, addr) != NULL;
}

/**
 * \brief Check that \p addr is in an executable section.
 *
 * Sections are used instead of the maps, because an executable segment can also
 * hold read-only data and the ELF header.
 */
static bool is_code(RzCore *core, ut64 addr) {
	RzBinObject *o = rz_bin_cur_object(core->bin);
	RzBinSection *section = o ? rz_bin_get_section_at(o, addr, true) : NULL;
	return section && (section->perm & RZ_PERM_X);
}

static bool read_constr_desc(RzCore *core, ut64 addr, RZ_OUT char *desc) {
	if (!is_mapped(core, addr) ||
		rz_io_nread_at(core->io, addr, (ut8 *)desc, HS_MAX_DESC_SIZE) < 1) {
		return false;
	}
	desc[HS_MAX_DESC_SIZE - 1] = '\0';
	return strchr(desc, ':') && rz_str_is_printable(desc);
}

/**
 * \brief Parse and validate the info table at an anchor, see HsTableFormat.
 * \param f Format of the table
 * \param anchor Bytes at the anchor
 * \param avail Number of readable bytes before \p anchor if the format is relative, from \p anchor otherwise
 * \param addr Address of \p anchor
 * \return false if there is no info table of a supported type
 */
static bool parse_table(RzCore *core, const HsTableFormat *f, const ut8 *anchor, ut64 avail, ut64 addr, RZ_OUT HsInfoTable *t) {
	if (avail < f->std_size) {
		return false;
	}
	memset(t, 0, sizeof(*t));
	t->type = rz_read_le32(anchor + f->type_off);
	t->kind = closure_kind(t->type);
	if (t->kind == HS_KIND_INVALID) {
		return false;
	}
	// Constructors have their tag here. If the format is not relative, this only
	// tells whether there is an SRT.
	const ut32 srt = t->kind == HS_KIND_CONSTR ? 0 : rz_read_le32(anchor + f->srt_off);
	const ut32 srt_size = srt ? f->srt_size : 0;
	t->table_size = f->std_size + srt_size;
	if (avail < t->table_size) {
		return false;
	}

	const ut64 base = f->relative ? addr : 0;
	if (f->relative) {
		t->entry = addr;
		if (srt) {
			ut64 target = base + (st64)(st32)srt;
			if (target % HS_CLOSURE_ALIGN || !is_mapped(core, target)) {
				return false;
			}
		}
	} else {
		t->entry = rz_read_le64(anchor);
		if (t->entry % HS_ENTRY_ALIGN || !is_code(core, t->entry)) {
			return false;
		}
	}

	ut64 layout = rz_read_le64(anchor + f->layout_off);
	if (t->type == HS_RET_SMALL) {
		return is_small_bitmap_valid(layout);
	}
	if (t->type == HS_RET_BIG) {
		return is_mapped(core, base + layout);
	}

	t->ptrs = (ut32)layout;
	t->nptrs = layout >> 32;
	if (!are_fields_valid(t)) {
		return false;
	}
	if (t->kind == HS_KIND_THUNK) {
		return true;
	}

	if (avail < f->ext_size) {
		return false;
	}
	t->table_size = f->ext_size + srt_size;
	if (t->kind == HS_KIND_CONSTR) {
		return read_constr_desc(core, base + rz_read_le64(anchor + f->desc_off), t->desc);
	}

	ut32 fun_type = rz_read_le32(anchor + f->fun_type_off);
	t->arity = rz_read_le32(anchor + f->arity_off);
	if (fun_type == HS_ARG_GEN || fun_type == HS_ARG_GEN_BIG) {
		t->table_size = f->gen_size;
	}
	return avail >= t->table_size && fun_type <= HS_ARG_LAST && fun_type != HS_ARG_BCO &&
		t->arity >= 1 && t->arity <= HS_MAX_ARITY;
}

/**
 * \brief Mark the table as data, and add a flag and a comment to its entry.
 */
static void mark_info_table(RzCore *core, const HsInfoTable *t) {
	char name[HS_MAX_DESC_SIZE + 32];
	char comment[HS_MAX_DESC_SIZE + 64];
	switch (t->kind) {
	case HS_KIND_CONSTR:
		rz_strf(name, "hs.con.%s.%08" PFMT64x, t->desc, t->entry);
		rz_strf(comment, "Haskell constructor %s, ptrs=%u nptrs=%u", t->desc, t->ptrs, t->nptrs);
		break;
	case HS_KIND_FUN:
		rz_strf(name, "hs.fun%u.%08" PFMT64x, t->arity, t->entry);
		rz_strf(comment, "Haskell %s function, arity=%u ptrs=%u nptrs=%u",
			t->type == HS_FUN_STATIC ? "static" : "local", t->arity, t->ptrs, t->nptrs);
		break;
	case HS_KIND_THUNK:
		rz_strf(name, "hs.thunk.%08" PFMT64x, t->entry);
		rz_strf(comment, "Haskell %s thunk, ptrs=%u nptrs=%u",
			t->type == HS_THUNK_STATIC ? "static" : "local", t->ptrs, t->nptrs);
		break;
	case HS_KIND_RET:
		rz_strf(name, "hs.ret.%08" PFMT64x, t->entry);
		rz_strf(comment, "Haskell return continuation");
		break;
	default:
		rz_warn_if_reached();
		return;
	}
	rz_name_filter(name, 0, true);
	rz_flag_set(core->flags, name, t->entry, 1);
	rz_meta_set(core->analysis, RZ_META_TYPE_DATA, t->table, t->table_size, NULL);
	rz_meta_set_string(core->analysis, RZ_META_TYPE_COMMENT, t->entry, comment);
}

static void scan_section(RzCore *core, const RzBinSection *section, const HsTableFormat *f, RZ_INOUT ut32 *counts) {
	// Each chunk of anchors is read together with the bytes before or after it,
	// which hold the fields of its first or last tables.
	const ut64 before = f->relative ? f->gen_size : 0;
	const ut64 after = f->relative ? 0 : f->gen_size;
	ut8 *buf = malloc(before + HS_CHUNK_SIZE + after);
	if (!buf) {
		return;
	}
	HsInfoTable tables[2];
	HsInfoTable *prev = &tables[0], *cur = &tables[1];
	bool has_prev = false;
	ut64 start = section->vaddr;
	ut64 end = UT64_ADD_OVFCHK(start, section->vsize) ? UT64_MAX : start + section->vsize;
	// Anchors are aligned by address, the section itself might not be.
	ut64 addr = start + (f->align - start % f->align) % f->align;
	while (addr < end && !rz_interrupt_is_breaked(core->intr)) {
		ut64 read_start = addr - RZ_MIN(before, addr - start);
		ut64 read_end = RZ_MIN(end, addr + HS_CHUNK_SIZE + after);
		int size = rz_io_nread_at(core->io, read_start, buf, read_end - read_start);
		if (size < 1 || read_start + size <= addr) {
			RZ_LOG_ERROR("haskell: failed to read section %s at 0x%" PFMT64x "\n", section->name, read_start);
			break;
		}
		read_end = read_start + size;
		ut64 chunk_end = RZ_MIN(read_end, addr + HS_CHUNK_SIZE);
		for (; addr < chunk_end && !rz_interrupt_is_breaked(core->intr); addr += f->align) {
			ut64 off = addr - read_start;
			ut64 avail = f->relative ? off : size - off;
			if (!parse_table(core, f, buf + off, avail, addr, cur)) {
				continue;
			}
			cur->table = f->relative ? addr - cur->table_size : addr;
			// The fields of a table next to code can look like the end of another
			// one. Its entry is then inside of the real table, where no code can be.
			if (has_prev && (!f->relative || prev->entry < cur->table)) {
				mark_info_table(core, prev);
				counts[prev->kind]++;
			}
			HsInfoTable *tmp = prev;
			prev = cur;
			cur = tmp;
			has_prev = true;
		}
	}
	if (has_prev) {
		mark_info_table(core, prev);
		counts[prev->kind]++;
	}
	free(buf);
}

typedef struct {
	RzCore *core;
	const char *cc; ///< NULL if the calling convention is not available
	ut32 count;
} HsAnalyseCtx;

static bool analyse_haskell_function(RzFlagItem *fi, void *user) {
	HsAnalyseCtx *ctx = user;
	RzCore *core = ctx->core;
	if (rz_interrupt_is_breaked(core->intr)) {
		return false;
	}
	rz_core_analysis_fcn(core, fi->offset, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	RzAnalysisFunction *fcn = rz_analysis_get_function_at(core->analysis, fi->offset);
	if (fcn) {
		ctx->count++;
		if (ctx->cc) {
			fcn->cc = ctx->cc;
		}
	}
	return true;
}

/**
 * \brief Create a function at each flag of a Haskell function or thunk.
 *
 * Return continuations are a part of another function, and constructors have no
 * code of their own, so they only keep their flags.
 */
static void analyse_haskell_functions(RzCore *core) {
	const RzSpace *symbols = rz_flag_space_get(core->flags, RZ_FLAGS_FS_SYMBOLS);
	if (!symbols) {
		return;
	}
	HsAnalyseCtx ctx = { .core = core };
	if (rz_analysis_cc_exist(core->analysis, HS_CALLING_CONVENTION)) {
		ctx.cc = rz_str_constpool_get(rz_analysis_get_const_pool(core->analysis), HS_CALLING_CONVENTION);
	}

	bool prev_hasnext = rz_config_get_b(core->config, "analysis.hasnext");
	rz_config_set_b(core->config, "analysis.hasnext", false);
	rz_flag_foreach_space_glob(core->flags, "hs.fun*", symbols, analyse_haskell_function, &ctx);
	rz_flag_foreach_space_glob(core->flags, "hs.thunk.*", symbols, analyse_haskell_function, &ctx);
	rz_config_set_b(core->config, "analysis.hasnext", prev_hasnext);
	rz_core_notify_done(core, "Created %u functions from Haskell functions and thunks", ctx.count);
}

/**
 * \brief Check that the binary uses the table layout handled here.
 *
 * The layout depends on the word size and the endianness, so it is assumed to
 * be the same on all the 64-bit little-endian architectures that GHC compiles to
 * natively. Only loongarch was not verified.
 */
static bool is_supported_binary(RZ_NULLABLE const RzBinInfo *info) {
	static const char *const archs[] = { "x86", "arm", "riscv", "ppc", "loongarch" };
	if (!info || info->bits != 64 || info->big_endian || RZ_STR_NE(info->rclass, "elf")) {
		return false;
	}
	for (size_t i = 0; i < RZ_ARRAY_SIZE(archs); i++) {
		if (RZ_STR_EQ(info->arch, archs[i])) {
			return true;
		}
	}
	return false;
}

/**
 * \brief Where GHC places the info tables on the architecture of the binary.
 *
 * GHC 9.6 does not place the tables next to the code on ppc64le.
 */
static HsTableLayout info_table_layout(const RzBinInfo *info) {
	return RZ_STR_EQ(info->arch, "ppc") ? HS_TABLES_SEPARATE : HS_TABLES_NEXT_TO_CODE;
}

/**
 * \brief Find all the GHC info tables of the current binary, see HsTableFormat.
 *
 * Each table is marked as data, and its entry gets a flag `hs.*` and a comment.
 * Functions are created for the entries of Haskell functions and thunks.
 * Only non-profiled 64-bit little-endian ELF binaries are supported, see
 * is_supported_binary().
 *
 * \return false if the binary is not supported or if no table was found
 */
RZ_IPI bool rz_core_analysis_recover_haskell_entries(RZ_NONNULL RzCore *core) {
	rz_return_val_if_fail(core, false);

	RzBinObject *o = rz_bin_cur_object(core->bin);
	const RzBinInfo *info = o ? rz_bin_object_get_info(o) : NULL;
	if (!is_supported_binary(info)) {
		RZ_LOG_ERROR("haskell: only 64-bit little-endian ELF binaries of x86, arm, riscv, "
			     "ppc and loongarch are supported\n");
		return false;
	}

	ut32 counts[HS_KIND_COUNT] = { 0 };
	const HsTableFormat *format = table_formats[info_table_layout(info)];
	void **iter;
	rz_flag_space_push(core->flags, RZ_FLAGS_FS_SYMBOLS);
	rz_pvector_foreach (rz_bin_object_get_sections_all(o), iter) {
		const RzBinSection *section = *iter;
		if (!section->is_segment && RZ_STR_EQ(section->name, format->section)) {
			scan_section(core, section, format, counts);
		}
	}
	rz_flag_space_pop(core->flags);

	ut32 total = 0;
	for (size_t i = 0; i < HS_KIND_COUNT; i++) {
		total += counts[i];
	}
	rz_core_notify_done(core, "Found %u Haskell entries: %u functions, %u thunks, "
				  "%u return continuations, %u constructors",
		total, counts[HS_KIND_FUN], counts[HS_KIND_THUNK], counts[HS_KIND_RET], counts[HS_KIND_CONSTR]);
	if (total) {
		analyse_haskell_functions(core);
	}
	return total > 0;
}
