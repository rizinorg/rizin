// SPDX-FileCopyrightText: 2026 moste00 <ubermenchun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file haskell.c
 *
 * Finds the code entries of binaries compiled by GHC, the Haskell compiler.
 *
 * GHC places an info table directly before the code of each entry. Closures,
 * return addresses, etc. point to the code, so the fields are found at negative
 * offsets from the entry. For x86-64, without profiling:
 *
 *     -40  slow entry offset    only functions of type ARG_GEN and ARG_GEN_BIG
 *     -32  argument bitmap      only functions of type ARG_GEN and ARG_GEN_BIG
 *     -24  function type (4 bytes), arity (4 bytes)   only functions
 *     -24  offset of the constructor's description    only constructors
 *     -16  layout (8 bytes)
 *      -8  closure type (4 bytes)
 *      -4  offset of the static reference table, or the constructor's tag
 *       0  code
 *
 * All offsets stored in a table are relative to the entry.
 * See rts/include/rts/storage/{InfoTables,ClosureTypes,FunTypes}.h in GHC.
 */

#include <rz_core.h>
#include "core_private.h"

#define HS_ENTRY_ALIGN     8
#define HS_STD_TABLE_SIZE  16 ///< Fields common to all the tables
#define HS_EXT_TABLE_SIZE  24 ///< Constructors, and functions with a known argument pattern
#define HS_GEN_TABLE_SIZE  40 ///< Functions with an argument bitmap
#define HS_BITMAP_BITS     6 ///< Low bits of a stack frame's layout, which hold its size
#define HS_BITMAP_MAX_SIZE 58
#define HS_MAX_FIELDS      1024 ///< Sanity limit, not from GHC
#define HS_MAX_ARITY       255 ///< Sanity limit, not from GHC
#define HS_MAX_DESC_SIZE   256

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
	HS_KIND_INVALID = -1, ///< Not a supported closure type
	HS_KIND_CONSTR,
	HS_KIND_FUN,
	HS_KIND_THUNK,
	HS_KIND_RET,
	HS_KIND_COUNT,
} HsKind;

typedef struct {
	ut64 entry;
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

static bool read_constr_desc(RzCore *core, ut64 addr, RZ_OUT char *desc) {
	if (!is_mapped(core, addr) ||
		rz_io_nread_at(core->io, addr, (ut8 *)desc, HS_MAX_DESC_SIZE) < 1) {
		return false;
	}
	desc[HS_MAX_DESC_SIZE - 1] = '\0';
	return strchr(desc, ':') && rz_str_is_printable(desc);
}

/**
 * \brief Parse and validate the info table that ends at \p code.
 * \param code Code of the entry. At least \p avail bytes precede it.
 * \param avail Number of readable bytes before \p code
 * \param entry Address of \p code
 * \return false if there is no info table of a supported type
 */
static bool parse_info_table(RzCore *core, const ut8 *code, ut64 avail, ut64 entry, RZ_OUT HsInfoTable *t) {
	if (avail < HS_STD_TABLE_SIZE) {
		return false;
	}
	memset(t, 0, sizeof(*t));
	t->entry = entry;
	t->type = rz_read_le32(code - 8);
	t->table_size = HS_STD_TABLE_SIZE;
	t->kind = closure_kind(t->type);
	if (t->kind == HS_KIND_INVALID) {
		return false;
	}

	ut64 layout = rz_read_le64(code - 16);
	st32 srt = (st32)rz_read_le32(code - 4);
	if (t->kind != HS_KIND_CONSTR && srt) {
		ut64 target = entry + (st64)srt;
		if (target % HS_ENTRY_ALIGN || !is_mapped(core, target)) {
			return false;
		}
	}
	if (t->type == HS_RET_SMALL) {
		return is_small_bitmap_valid(layout);
	}
	if (t->type == HS_RET_BIG) {
		return is_mapped(core, entry + layout);
	}

	t->ptrs = (ut32)layout;
	t->nptrs = layout >> 32;
	if (!are_fields_valid(t)) {
		return false;
	}
	if (t->kind == HS_KIND_THUNK) {
		return true;
	}

	if (avail < HS_EXT_TABLE_SIZE) {
		return false;
	}
	t->table_size = HS_EXT_TABLE_SIZE;
	if (t->kind == HS_KIND_CONSTR) {
		return read_constr_desc(core, entry + rz_read_le64(code - 24), t->desc);
	}

	ut32 fun_type = rz_read_le32(code - 24);
	t->arity = rz_read_le32(code - 20);
	if (fun_type == HS_ARG_GEN || fun_type == HS_ARG_GEN_BIG) {
		t->table_size = HS_GEN_TABLE_SIZE;
	}
	return avail >= t->table_size && fun_type <= HS_ARG_LAST && fun_type != HS_ARG_BCO &&
		t->arity >= 1 && t->arity <= HS_MAX_ARITY;
}

/**
 * \brief Mark the table as data, and add a flag and a comment to its entry.
 */
static void save_info_table(RzCore *core, const HsInfoTable *t) {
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
	rz_meta_set(core->analysis, RZ_META_TYPE_DATA, t->entry - t->table_size, t->table_size, NULL);
	rz_meta_set_string(core->analysis, RZ_META_TYPE_COMMENT, t->entry, comment);
}

static void scan_section(RzCore *core, const RzBinSection *section, RZ_INOUT ut32 *counts) {
	ut8 *bytes = malloc(section->vsize);
	if (!bytes) {
		return;
	}
	int size = rz_io_nread_at(core->io, section->vaddr, bytes, section->vsize);
	if (size < 1) {
		RZ_LOG_ERROR("haskell: failed to read section %s\n", section->name);
		free(bytes);
		return;
	}
	HsInfoTable tables[2];
	HsInfoTable *prev = &tables[0], *cur = &tables[1];
	bool has_prev = false;
	// Entries are aligned by address, the section itself might not be.
	ut64 off = (HS_ENTRY_ALIGN - section->vaddr % HS_ENTRY_ALIGN) % HS_ENTRY_ALIGN;
	for (; off < size && !rz_interrupt_is_breaked(core->intr); off += HS_ENTRY_ALIGN) {
		if (!parse_info_table(core, bytes + off, off, section->vaddr + off, cur)) {
			continue;
		}
		// The fields of a table can look like the end of another one. Its entry
		// is then inside of the real table, where no code can be.
		if (has_prev && prev->entry < cur->entry - cur->table_size) {
			save_info_table(core, prev);
			counts[prev->kind]++;
		}
		HsInfoTable *tmp = prev;
		prev = cur;
		cur = tmp;
		has_prev = true;
	}
	if (has_prev) {
		save_info_table(core, prev);
		counts[prev->kind]++;
	}
	free(bytes);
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
 * \brief Find all the GHC info tables in the .text section of the current binary.
 *
 * Each table is marked as data, and its entry gets a flag `hs.*` and a comment.
 * Functions are created for the entries of Haskell functions and thunks.
 * Only non-profiled x86-64 ELF binaries are supported.
 *
 * \return false if the binary is not supported or if no table was found
 */
RZ_IPI bool rz_core_analysis_recover_haskell_entries(RZ_NONNULL RzCore *core) {
	rz_return_val_if_fail(core, false);

	RzBinObject *o = rz_bin_cur_object(core->bin);
	const RzBinInfo *info = o ? rz_bin_object_get_info(o) : NULL;
	if (!info || info->bits != 64 || info->big_endian ||
		RZ_STR_NE(info->arch, "x86") || RZ_STR_NE(info->rclass, "elf")) {
		RZ_LOG_ERROR("haskell: only x86-64 ELF binaries are supported\n");
		return false;
	}

	ut32 counts[HS_KIND_COUNT] = { 0 };
	void **iter;
	rz_flag_space_push(core->flags, RZ_FLAGS_FS_SYMBOLS);
	rz_pvector_foreach (rz_bin_object_get_sections_all(o), iter) {
		const RzBinSection *section = *iter;
		if (!section->is_segment && RZ_STR_EQ(section->name, ".text")) {
			scan_section(core, section, counts);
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
