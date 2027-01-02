// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include <rz_endian.h>
#include <rz_util/rz_bits.h>
#include <rz_util/rz_str_util.h>
#include <rz_util/rz_unicode.h>
#include <rz_util/rz_utf8.h>

#include "core_private.h"

#define RUST_MAX_STRING_SIZE         4096
#define RUST_MIN_STRING_SIZE         2
#define RUST_MIN_CODE_STR_LEN        4
#define RUST_MIN_DATA_STR_LEN        4
#define RUST_MIN_UNRELOC_LEN         6
#define RUST_MIN_PRINTABLE_CHARS     2
#define RUST_UNRELOC_ALNUM_RATIO_DIV 2
#define RUST_MAX_PANIC_PATH_LEN      512
#define RUST_MAX_PANIC_LINE          500000
#define RUST_MAX_PANIC_COL           4096
#define RUST_SCAN_CHUNK_SZ           65536
#define RUST_MAX_BB_SIZE             (1U * 1024U * 1024U)
#define RUST_TRACK_STACK_SLOTS       8
#define RUST_BUF_HEADROOM            64
#define RUST_BUF_MIN_CAP             512
#define RUST_FLAG_STR_PREFIX         "str."
#define RUST_FLAG_STR_PREFIX_LEN     (sizeof(RUST_FLAG_STR_PREFIX) - 1)
#define RUST_FLAG_MAX_NAME_LEN       48
#define RUST_SRC_EXT                 ".rs"
#define RUST_SRC_EXT_LEN             (sizeof(RUST_SRC_EXT) - 1)
#define RUST_MIN_PANIC_PATH_LEN      (RUST_SRC_EXT_LEN + 1)
#define RUST_MAX_CRATE_NAME_LEN      128
#define RUST_SLICE_FIELDS            2
#define RUST_PANIC_COL_OFFSET        sizeof(ut32)
#define RUST_PANIC_LINE_COL_SIZE     (sizeof(ut32) * 2)
#define PE_RELOC_TYPE_ABSOLUTE       0

#define RUST_X64_REG_RAX            0
#define RUST_X64_REG_RCX            1
#define RUST_X64_REG_RDX            2
#define RUST_X64_REG_RBX            3
#define RUST_X64_REG_RSP            4
#define RUST_X64_REG_RBP            5
#define RUST_X64_REG_RSI            6
#define RUST_X64_REG_RDI            7
#define RUST_X64_REG_R8             8
#define RUST_X64_REG_R9             9
#define RUST_X64_REG_R10            10
#define RUST_X64_REG_R11            11
#define RUST_X64_REG_R12            12
#define RUST_X64_REG_R13            13
#define RUST_X64_REG_R14            14
#define RUST_X64_REG_R15            15
#define RUST_X64_NUM_REGS           16
#define RUST_X64_MAX_INSN           16
#define RUST_X64_MODRM_MOD_SHIFT    6
#define RUST_X64_MODRM_REG_SHIFT    3
#define RUST_X64_MODRM_MOD_MASK     0x03
#define RUST_X64_MODRM_REG_MASK     0x07
#define RUST_X64_MODRM_MOD_DISP0    0
#define RUST_X64_MODRM_MOD_DISP8    1
#define RUST_X64_MODRM_MOD_DISP32   2
#define RUST_X64_MODRM_MOD_REG      3
#define RUST_X64_MODRM_REG_MODE     0xc0
#define RUST_X64_MODRM_RIP_MASK     0xc7
#define RUST_X64_MODRM_RIP_VAL      0x05
#define RUST_X64_MODRM_IMM_REG_MASK 0xf8
#define RUST_X64_REX_PREFIX_MASK    0xf0
#define RUST_X64_REX_PREFIX_VAL     0x40
#define RUST_X64_REX_B              0x01
#define RUST_X64_REX_R              0x04
#define RUST_X64_REX_W_BIT          0x08
#define RUST_X64_REX_EXT_B          0x41
#define RUST_X64_REX_W              0x48
#define RUST_X64_REX_WB             0x49
#define RUST_X64_REX_WR             0x4c
#define RUST_X64_REX_WRB            0x4d
#define RUST_X64_OP_XOR_RM_R        0x31
#define RUST_X64_OP_XOR_R_RM        0x33
#define RUST_X64_OP_POP_MIN         0x58
#define RUST_X64_OP_POP_MAX         0x5f
#define RUST_X64_OP_PUSH_IMM8       0x6a
#define RUST_X64_OP_ADD_SUB_IMM32   0x81
#define RUST_X64_OP_ADD_SUB_IMM8    0x83
#define RUST_X64_MODRM_ADD_RSP      0xc4
#define RUST_X64_MODRM_SUB_RSP      0xec
#define RUST_X64_OP_MOV_RM_R        0x89
#define RUST_X64_OP_MOV_R_RM        0x8b
#define RUST_X64_OP_LEA             0x8d
#define RUST_X64_OP_MOV_IMM32_MIN   0xb8
#define RUST_X64_OP_MOV_IMM32_MAX   0xbf
#define RUST_X64_OP_RET_IMM16       0xc2
#define RUST_X64_OP_RET             0xc3
#define RUST_X64_OP_MOV_RM_IMM32    0xc7
#define RUST_X64_OP_CALL_REL32      0xe8
#define RUST_X64_OP_JMP_REL32       0xe9
#define RUST_X64_OP_JMP_REL8        0xeb
#define RUST_X64_OP_GRP5            0xff
#define RUST_X64_GRP5_CALL_INDIR    2
#define RUST_X64_GRP5_JMP_INDIR     4
#define RUST_X64_LEA_RIP_LEN        7
#define RUST_X64_MOV_IMM32_LEN      5
#define RUST_X64_MOV_REX_IMM32_LEN  6
#define RUST_X64_MOV_R64_IMM32_LEN  7
#define RUST_X64_MOV_STACK_MIN_LEN  8
#define RUST_X64_PUSH_POP_MIN_LEN   3
#define RUST_X64_PUSH_POP_REX_LEN   4
#define RUST_X64_MOV_REG_MIN_LEN    3
#define RUST_X64_MOV_MEM_MIN_LEN    4
#define RUST_X64_XOR_MIN_LEN        2
#define RUST_X64_XOR_REX_MIN_LEN    3
#define RUST_X64_ADD_SUB_IMM8_LEN   4
#define RUST_X64_ADD_SUB_IMM32_LEN  7
#define RUST_X64_GRP5_MIN_LEN       2
#define RUST_X64_GRP5_REX_MIN_LEN   3
#define RUST_X64_SCAN_PREFIX_BYTES  8
#define RUST_X64_SCAN_TAIL_BYTES    64
#define RUST_X64_FOLLOW_WIN_BYTES   32
#define RUST_X64_FOLLOW_MAX_STEPS   4
#define RUST_WRAPPER_MIN_BYTES      8
#define RUST_WRAPPER_READ_BYTES     128
#define RUST_WRAPPER_MAX_CALLS      2
#define RUST_X64_CALL_REL32_LEN     5
#define RUST_X64_JMP_REL8_LEN       2
#define RUST_X64_CALL_RIP_LEN       6
#define RUST_X64_CALL_RIP_DISP_OFF  2
#define RUST_X64_MODRM_CALL_RIP     0x15
#define RUST_X64_MODRM_JMP_RIP      0x25

#define RUST_ARM64_NUM_REGS       32
#define RUST_ARM64_REG_X0         0
#define RUST_ARM64_REG_X1         1
#define RUST_ARM64_ZR_REG         31
#define RUST_ARM64_ARG_REG_MAX    7
#define RUST_ARM64_INSN_SIZE      4
#define RUST_ARM64_MIN_BLOCK_SIZE (RUST_ARM64_INSN_SIZE * 2)
#define RUST_ARM64_SCAN_OVERLAP   32
#define RUST_ARM64_REG_MASK       0x1fU
#define RUST_ARM64_PAGE_SHIFT     12
#define RUST_ARM64_PAGE_MASK      (~0xfffULL)
#define RUST_ARM64_PC_REL_MASK    0x9f000000U
#define RUST_ARM64_ADRP_OP        0x90000000U
#define RUST_ARM64_ADR_OP         0x10000000U
#define RUST_ARM64_IMM_LO_SHIFT   29
#define RUST_ARM64_IMM_LO_BITS    2
#define RUST_ARM64_IMM_LO_MASK    0x3U
#define RUST_ARM64_IMM_HI_SHIFT   5
#define RUST_ARM64_IMM_HI_MASK    0x7ffffU
#define RUST_ARM64_IMM21_BITS     21
#define RUST_ARM64_ADD_IMM_MASK   0xff800000U
#define RUST_ARM64_ADD_IMM_OP     0x91000000U
#define RUST_ARM64_RN_SHIFT       5
#define RUST_ARM64_IMM12_SHIFT    10
#define RUST_ARM64_IMM12_MASK     0xfffU
#define RUST_ARM64_ADD_SH_BIT     (1U << 22)
#define RUST_ARM64_MOVZ_MASK      0x7fe00000U
#define RUST_ARM64_MOVZ_OP        0x52800000U
#define RUST_ARM64_IMM16_SHIFT    5
#define RUST_ARM64_IMM16_MASK     0xffffU
#define RUST_ARM64_STR_SP_MASK    0xffc003e0U
#define RUST_ARM64_STR_SP_OP      0xf90003e0U
#define RUST_ARM64_STR_SCALE      8
#define RUST_ARM64_MOV_REG_MASK   0xffe0ffe0U
#define RUST_ARM64_MOV_REG_OP     0xaa0003e0U
#define RUST_ARM64_RM_SHIFT       16
#define RUST_ARM64_RT2_SHIFT      10
#define RUST_ARM64_BRANCH_MASK    0x7c000000U
#define RUST_ARM64_BRANCH_OP      0x14000000U
#define RUST_ARM64_B_UNCOND_MASK  0xfc000000U
#define RUST_ARM64_BL_BIT         0x80000000U
#define RUST_ARM64_IMM26_MASK     0x03ffffffU
#define RUST_ARM64_IMM26_BITS     26
#define RUST_ARM64_BRANCH_SHIFT   2
#define RUST_ARM64_DP_IMM_S_BIT   (1U << 29)
#define RUST_ARM64_BCOND_MASK     0xff000010U
#define RUST_ARM64_BCOND_OP       0x54000000U
#define RUST_ARM64_CBZ_MASK       0x7e000000U
#define RUST_ARM64_CBZ_OP         0x34000000U
#define RUST_ARM64_TBZ_MASK       0x7e000000U
#define RUST_ARM64_TBZ_OP         0x36000000U
#define RUST_ARM64_BR_REG_MASK    0xfe000000U
#define RUST_ARM64_BR_REG_OP      0xd6000000U
#define RUST_ARM64_BR_LINK_BIT    0x00200000U
#define RUST_ARM64_ADD_SUB_SP_MSK 0xbf80001fU
#define RUST_ARM64_ADD_SUB_SP_OP  0x9100001fU
#define RUST_ARM64_INTR_CHECK_MSK 0x3ffU
#define RUST_ARM64_RET_INSN       0xd65f03c0U
#define RUST_ARM64_RETAA_INSN     0xd65f0bffU
#define RUST_ARM64_RETAB_INSN     0xd65f0fffU
#define RUST_ARM64_DP_IMM_MASK    0x1c000000U
#define RUST_ARM64_DP_IMM_OP      0x10000000U
#define RUST_ARM64_DP_REG_MASK    0x0e000000U
#define RUST_ARM64_DP_REG_OP      0x0a000000U
#define RUST_ARM64_LDP_GPR_MASK   0x3e400000U
#define RUST_ARM64_LDP_GPR_OP     0x28400000U
#define RUST_ARM64_LDR_GPR_MASK   0x3e000000U
#define RUST_ARM64_LDR_GPR_OP     0x38000000U
#define RUST_ARM64_LDR_OPC_MASK   0x00c00000U
#define RUST_ARM64_PRFM_MASK      0xc0c00000U
#define RUST_ARM64_PRFM_OP        0xc0800000U
#define RUST_ARM64_LDR_LIT_MASK   0x3f000000U
#define RUST_ARM64_LDR_LIT_OP     0x18000000U
#define RUST_ARM64_PRFM_LIT_MASK  0xc0000000U
#define RUST_ARM64_LDXR_GPR_MASK  0x3f400000U
#define RUST_ARM64_LDXR_GPR_OP    0x08400000U

typedef struct {
	const char *marker;
	bool skip_index_dir;
} RustCratePathMarker;

static const char *const rust_excluded_data_sections[] = {
	".rsrc",
	".reloc",
	".pdata",
	".idata",
	".tls",
	".eh_frame",
	".symtab",
	".strtab",
	".shstrtab",
};

static const char *const rust_stdlib_path_substrings[] = {
	"/library/core/",
	"\\library\\core\\",
	"/library/std/",
	"\\library\\std\\",
	"/library/alloc/",
	"\\library\\alloc\\",
	"/library/panic_",
	"\\library\\panic_",
	"/src/libcore/",
	"\\src\\libcore\\",
	"/src/libstd/",
	"\\src\\libstd\\",
	"/src/libstd_unicode/",
	"\\src\\libstd_unicode\\",
	"/src/liballoc/",
	"\\src\\liballoc\\",
	"/src/libpanic_",
	"\\src\\libpanic_",
	"/rustc/",
	"\\rustc\\",
	"/rustc-",
	"\\rustc-",
};

static const char *const rust_stdlib_path_prefixes[] = {
	"library/core/",
	"library\\core\\",
	"library/std/",
	"library\\std\\",
	"library/alloc/",
	"library\\alloc\\",
	"library/panic_",
	"library\\panic_",
	"src/libcore/",
	"src\\libcore\\",
	"src/libstd/",
	"src\\libstd\\",
	"src/libstd_unicode/",
	"src\\libstd_unicode\\",
	"src/liballoc/",
	"src\\liballoc\\",
	"src/libpanic_",
	"src\\libpanic_",
	"core/src/",
	"core\\src\\",
	"std/src/",
	"std\\src\\",
	"alloc/src/",
	"alloc\\src\\",
};

static const RustCratePathMarker rust_crate_path_markers[] = {
	{ "registry/src/", true },
	{ "registry\\src\\", true },
	{ "/cargo/registry/", true },
	{ "\\cargo\\registry\\", true },
	{ "/rust/deps/", false },
	{ "/rust/deps\\", false },
	{ "\\rust\\deps\\", false },
	{ ".cargo/git/checkouts/", false },
	{ ".cargo\\git\\checkouts\\", false },
	{ "/vendor/", false },
	{ "\\vendor\\", false },
};

typedef struct {
	ut64 start;
	ut64 end;
} RustMemRange;

typedef struct {
	bool has_ptr;
	bool has_imm;
	ut64 ptr_val;
	ut64 ptr_pc;
	ut64 imm_val;
} RustRegVal;

typedef struct {
	bool valid;
	bool is_rbp;
	st64 disp;
	bool has_ptr;
	bool has_imm;
	ut64 ptr_val;
	ut64 ptr_pc;
	ut64 imm_val;
} RustStackSlot;

typedef struct {
	RzCore *core;
	RzBinObject *obj;
	RzVector /*<RustMemRange>*/ data_ranges;
	RzVector /*<RustMemRange>*/ exec_ranges;
	RzSetU *seen_strings;
	RzSetU *seen_loc_xrefs;
	RzSetS *seen_crates;
	RzSetS *seen_user_files;
	RzSetS *seen_source_files;
	HtUP /*<RzCoreRustPanicLoc *>*/ *loc_by_addr;
	RzCoreRustInfo *info;
	ut32 word_size;
	ut32 bits;
	bool big_endian;
	bool has_relocs;
	bool is_pe;
	ut64 pe_baddr;
	char *raw_buf;
	char *flag_buf;
	size_t buf_cap;
} RustRecoverCtx;

static void rust_panic_loc_free(RzCoreRustPanicLoc *loc) {
	if (!loc) {
		return;
	}
	free(loc->file);
	free(loc->crate_name);
	free(loc);
}

static int compare_str_ptr(const void *a, const void *b, void *user) {
	return strcmp((const char *)a, (const char *)b);
}

static int reloc_vaddr_cmp(ut64 ref, RzBinReloc *reloc) {
	return RZ_NUM_CMP(ref, reloc->vaddr);
}

static bool range_contains(const RzVector /*<RustMemRange>*/ *ranges, ut64 addr, ut64 len) {
	if (!addr || addr == UT64_MAX || UT64_ADD_OVFCHK(addr, len)) {
		return false;
	}
	ut64 end = addr + len;
	RustMemRange *r;
	rz_vector_foreach (ranges, r) {
		if (addr >= r->start && end <= r->end) {
			return true;
		}
	}
	return false;
}

/**
 * \brief Checks whether any non-padding relocation targets a candidate Rust data range.
 */
static bool detect_data_relocs(const RustRecoverCtx *ctx) {
	if (!ctx->obj || !ctx->obj->relocs || !ctx->obj->relocs->relocs_count) {
		return false;
	}
	RzBinRelocStorage *storage = ctx->obj->relocs;
	for (size_t i = 0; i < storage->relocs_count; i++) {
		RzBinReloc *rel = storage->relocs[i];
		if (!rel || (ctx->is_pe && rel->type == PE_RELOC_TYPE_ABSOLUTE)) {
			continue;
		}
		ut64 va;
		if (ctx->is_pe) {
			if (ctx->pe_baddr == UT64_MAX || UT64_ADD_OVFCHK(ctx->pe_baddr, rel->vaddr)) {
				continue;
			}
			va = ctx->pe_baddr + rel->vaddr;
		} else {
			va = rz_bin_object_addr_with_base(ctx->obj, rel->vaddr);
		}
		if (range_contains(&ctx->data_ranges, va, 1)) {
			return true;
		}
	}
	return false;
}

/**
 * \brief Checks whether \p addr has an active relocation entry in the binary.
 */
static bool rust_addr_has_reloc(const RustRecoverCtx *ctx, ut64 addr) {
	if (!ctx->has_relocs || !ctx->obj || !ctx->obj->relocs || !ctx->obj->relocs->relocs) {
		return false;
	}
	ut64 query;
	if (ctx->is_pe) {
		if (ctx->pe_baddr == UT64_MAX || addr < ctx->pe_baddr) {
			return false;
		}
		query = addr - ctx->pe_baddr;
	} else {
		query = addr - ctx->obj->baddr_shift;
	}
	RzBinRelocStorage *storage = ctx->obj->relocs;
	size_t idx = 0;
	rz_array_lower_bound(storage->relocs, storage->relocs_count, query, idx, reloc_vaddr_cmp);
	for (; idx < storage->relocs_count && storage->relocs[idx]->vaddr == query; idx++) {
		if (ctx->is_pe && storage->relocs[idx]->type == PE_RELOC_TYPE_ABSOLUTE) {
			continue;
		}
		return true;
	}
	return false;
}

static bool section_is_named_rodata(const RzBinSection *sec) {
	if (!sec || sec->is_segment || !sec->name || !sec->vsize) {
		return false;
	}
	return strstr(sec->name, "rodata") ||
		strstr(sec->name, "rdata") ||
		RZ_STR_EQ(sec->name, ".data.rel.ro") ||
		RZ_STR_EQ(sec->name, ".data.rel.ro.local") ||
		rz_str_endswith(sec->name, "__const") ||
		rz_str_endswith(sec->name, "__cstring");
}

static bool section_is_rust_data_candidate(const RzBinSection *sec, bool allow_fallback) {
	if (!sec || sec->is_segment || !sec->size || !sec->vsize ||
		!(sec->perm & RZ_PERM_R) || (sec->perm & RZ_PERM_X)) {
		return false;
	}
	if (section_is_named_rodata(sec) ||
		(sec->name && (RZ_STR_EQ(sec->name, ".data") || rz_str_endswith(sec->name, "__data")))) {
		return true;
	}
	if (!allow_fallback) {
		return false;
	}
	if (!sec->name) {
		return true;
	}
	if (rz_str_startswith(sec->name, ".debug")) {
		return false;
	}
	for (size_t i = 0; i < RZ_ARRAY_SIZE(rust_excluded_data_sections); i++) {
		if (RZ_STR_EQ(sec->name, rust_excluded_data_sections[i])) {
			return false;
		}
	}
	return true;
}

/**
 * \brief Collects backed virtual address ranges of candidate Rust data sections.
 */
static void collect_memory_ranges(RustRecoverCtx *ctx) {
	const RzPVector /*<RzBinSection *>*/ *sections = rz_bin_object_get_sections_all(ctx->obj);
	if (!sections) {
		return;
	}
	bool has_named = false;
	void **it;
	rz_pvector_foreach (sections, it) {
		if (section_is_named_rodata(*it)) {
			has_named = true;
			break;
		}
	}
	rz_pvector_foreach (sections, it) {
		RzBinSection *sec = *it;
		if (!sec || sec->is_segment || !sec->vsize) {
			continue;
		}
		ut64 start = rz_bin_object_addr_with_base(ctx->obj, sec->vaddr);
		ut64 scan_size = sec->size > 0 ? RZ_MIN(sec->size, sec->vsize) : sec->vsize;
		if (UT64_ADD_OVFCHK(start, scan_size)) {
			continue;
		}
		ut64 end = start + scan_size;
		bool is_exec = (sec->perm & RZ_PERM_X) != 0;
		if (is_exec && sec->size > 0) {
			RustMemRange r = { .start = start, .end = end };
			rz_vector_push(&ctx->exec_ranges, &r);
		} else if (section_is_rust_data_candidate(sec, !has_named)) {
			RustMemRange r = { .start = start, .end = end };
			rz_vector_push(&ctx->data_ranges, &r);
		}
	}
}

static bool ensure_str_buf(RustRecoverCtx *ctx, size_t str_len) {
	size_t req = str_len + RUST_BUF_HEADROOM;
	if (req <= ctx->buf_cap) {
		return true;
	}
	size_t new_cap = RZ_MAX(req, (size_t)RUST_BUF_MIN_CAP);
	char *nraw = realloc(ctx->raw_buf, new_cap);
	if (!nraw) {
		return false;
	}
	ctx->raw_buf = nraw;
	char *nflag = realloc(ctx->flag_buf, new_cap);
	if (!nflag) {
		return false;
	}
	ctx->flag_buf = nflag;
	ctx->buf_cap = new_cap;
	return true;
}

/**
 * \brief Validates that \p buf contains a printable Rust UTF-8 string slice.
 */
static bool is_valid_rust_utf8(const ut8 *buf, size_t len, bool strict_unreloc) {
	if (len == 0 || len > RUST_MAX_STRING_SIZE) {
		return false;
	}
	size_t off = 0;
	size_t printable = 0;
	size_t ascii_alnum = 0;
	ut8 first = buf[0];
	bool all_same = true;
	while (off < len) {
		if (buf[off] != first) {
			all_same = false;
		}
		RzCodePoint cp = 0;
		size_t clen = rz_utf8_decode(buf + off, len - off, &cp, true);
		if (clen == 0 || cp == 0) {
			return false;
		}
		if (rz_unicode_code_point_is_control(cp)) {
			if (!IS_WHITECHAR(cp)) {
				return false;
			}
		} else {
			if (cp != ' ') {
				printable++;
			}
			if (IS_ALPHANUM(cp) || cp == '_' || cp == '/' ||
				cp == '\\' || cp == '.' || cp == ':') {
				ascii_alnum++;
			}
		}
		off += clen;
	}
	if (printable < RUST_MIN_PRINTABLE_CHARS) {
		return false;
	}
	if (strict_unreloc && (all_same || ascii_alnum * RUST_UNRELOC_ALNUM_RATIO_DIV < printable)) {
		return false;
	}
	return true;
}

/**
 * \brief Inserts or updates a recovered Rust UTF-8 string in the binary string database.
 */
static bool add_or_update_rust_bin_string(RzCore *core, const char *str, ut64 vaddr, ut32 size) {
	RzBin *bin = rz_core_get_bin(core);
	RzBinFile *bf = bin ? rz_bin_cur(bin) : NULL;
	if (!bf || !bf->o || !bf->o->strings) {
		return false;
	}
	RzBinString *existing = rz_bin_object_get_string_at(bf->o, vaddr, true);
	if (existing && existing->vaddr == vaddr) {
		if (existing->size == size) {
			return true;
		}
		char *dup = rz_str_ndup(str, size);
		if (!dup) {
			return false;
		}
		free(existing->string);
		existing->string = dup;
		existing->length = (ut32)rz_utf8_strnlen((const ut8 *)dup, size);
		existing->size = size;
		existing->type = RZ_STRING_ENC_UTF8;
		return true;
	}

	char *dup = rz_str_ndup(str, size);
	if (!dup) {
		return false;
	}
	RzBinString *bstr = RZ_NEW0(RzBinString);
	if (!bstr) {
		free(dup);
		return false;
	}
	bstr->paddr = rz_io_v2p(core->io, vaddr);
	bstr->vaddr = vaddr;
	bstr->length = (ut32)rz_utf8_strnlen((const ut8 *)dup, size);
	bstr->size = size;
	bstr->string = dup;
	bstr->type = RZ_STRING_ENC_UTF8;
	if (!rz_bin_string_database_add(bf->o->strings, bstr)) {
		rz_bin_string_free(bstr);
		return false;
	}
	return true;
}

/**
 * \brief Validates and registers a recovered Rust `&str` slice, metadata, flag, and xref.
 */
static bool register_rust_string(RustRecoverCtx *ctx, ut64 str_addr, ut64 str_size,
	ut64 xref_from, bool is_code_src, bool strict_unreloc) {
	if (str_size < RUST_MIN_STRING_SIZE || str_size > RUST_MAX_STRING_SIZE ||
		!range_contains(&ctx->data_ranges, str_addr, str_size)) {
		return false;
	}

	RzFlagItem *sym_fi = rz_flag_get_by_spaces(ctx->core->flags, str_addr, RZ_FLAGS_FS_SYMBOLS, NULL);
	if (sym_fi && rz_str_startswith(sym_fi->name, "sym.")) {
		return false;
	}

	if (!ensure_str_buf(ctx, (size_t)str_size)) {
		return false;
	}
	int nread = rz_io_nread_at(ctx->core->io, str_addr, (ut8 *)ctx->raw_buf, (int)str_size);
	if (nread < 0 || (ut64)nread != str_size) {
		return false;
	}
	ctx->raw_buf[str_size] = '\0';
	if (!is_valid_rust_utf8((const ut8 *)ctx->raw_buf, (size_t)str_size, strict_unreloc)) {
		return false;
	}

	if (xref_from != UT64_MAX) {
		rz_analysis_xrefs_set(ctx->core->analysis, xref_from, str_addr, RZ_ANALYSIS_XREF_TYPE_STRING);
	}

	if (rz_set_u_contains(ctx->seen_strings, str_addr)) {
		return true;
	}

	if (!add_or_update_rust_bin_string(ctx->core, ctx->raw_buf, str_addr, (ut32)str_size)) {
		return false;
	}

	rz_meta_set_with_subtype(ctx->core->analysis, RZ_META_TYPE_STRING,
		RZ_STRING_ENC_UTF8, str_addr, str_size, ctx->raw_buf);

	size_t flag_len = RZ_MIN((size_t)str_size, (size_t)RUST_FLAG_MAX_NAME_LEN);
	memcpy(ctx->flag_buf, RUST_FLAG_STR_PREFIX, RUST_FLAG_STR_PREFIX_LEN);
	memcpy(ctx->flag_buf + RUST_FLAG_STR_PREFIX_LEN, ctx->raw_buf, flag_len);
	ctx->flag_buf[RUST_FLAG_STR_PREFIX_LEN + flag_len] = '\0';
	rz_name_filter(ctx->flag_buf + RUST_FLAG_STR_PREFIX_LEN, (int)flag_len, true);
	if (strlen(ctx->flag_buf) <= RUST_FLAG_STR_PREFIX_LEN) {
		snprintf(ctx->flag_buf, ctx->buf_cap, "str.rust.%" PFMT64x, str_addr);
	} else {
		RzFlagItem *clash = rz_flag_get(ctx->core->flags, ctx->flag_buf);
		if (clash && clash->offset != str_addr) {
			size_t cur_len = strlen(ctx->flag_buf);
			snprintf(ctx->flag_buf + cur_len, ctx->buf_cap - cur_len, "_%" PFMT64x, str_addr);
		}
	}

	RzSpace *str_space = rz_flag_space_get(ctx->core->flags, RZ_FLAGS_FS_STRINGS);
	RzFlagItem *old_str = rz_flag_get_by_spaces(ctx->core->flags, str_addr, RZ_FLAGS_FS_STRINGS, NULL);
	if (old_str && str_space && old_str->space == str_space) {
		rz_flag_unset(ctx->core->flags, old_str);
	}
	rz_flag_space_push(ctx->core->flags, RZ_FLAGS_FS_STRINGS);
	rz_flag_set(ctx->core->flags, ctx->flag_buf, str_addr, (ut32)str_size);
	rz_flag_space_pop(ctx->core->flags);

	rz_set_u_add(ctx->seen_strings, str_addr);
	ctx->info->strings_recovered++;
	if (is_code_src) {
		ctx->info->code_strings_recovered++;
	} else {
		ctx->info->data_strings_recovered++;
	}
	return true;
}

static bool is_valid_rust_source_path(const char *path, size_t len) {
	if (len < RUST_MIN_PANIC_PATH_LEN || len > RUST_MAX_PANIC_PATH_LEN ||
		memcmp(path + len - RUST_SRC_EXT_LEN, RUST_SRC_EXT, RUST_SRC_EXT_LEN)) {
		return false;
	}
	bool has_sep = false;
	for (size_t i = 0; i < len; i++) {
		ut8 c = (ut8)path[i];
		if (!IS_PRINTABLE(c)) {
			return false;
		}
		if (c == '"' || c == '*' || c == '?' || c == '<' || c == '>' || c == '|' || c == ';') {
			return false;
		}
		if (c == '/' || c == '\\') {
			has_sep = true;
		}
	}
	if (!has_sep) {
		// Bare filename like "main.rs": require identifier-like characters only.
		for (size_t i = 0; i < len - RUST_SRC_EXT_LEN; i++) {
			ut8 c = (ut8)path[i];
			if (!(IS_ALPHANUM(c) || c == '_' || c == '-' || c == '.')) {
				return false;
			}
		}
	}
	return true;
}

static bool is_rust_stdlib_path(const char *path) {
	for (size_t i = 0; i < RZ_ARRAY_SIZE(rust_stdlib_path_substrings); i++) {
		if (strstr(path, rust_stdlib_path_substrings[i])) {
			return true;
		}
	}
	for (size_t i = 0; i < RZ_ARRAY_SIZE(rust_stdlib_path_prefixes); i++) {
		if (rz_str_startswith(path, rust_stdlib_path_prefixes[i])) {
			return true;
		}
	}
	return false;
}

/**
 * \brief Extracts the Cargo crate name from a panic source path when present.
 */
static RZ_OWN char *extract_cargo_crate_name(const char *path) {
	const char *p = NULL;
	size_t skip_prefix = 0;
	bool skip_index_dir = false;
	for (size_t i = 0; i < RZ_ARRAY_SIZE(rust_crate_path_markers); i++) {
		p = strstr(path, rust_crate_path_markers[i].marker);
		if (p) {
			skip_prefix = strlen(rust_crate_path_markers[i].marker);
			skip_index_dir = rust_crate_path_markers[i].skip_index_dir;
			break;
		}
	}
	if (!p) {
		return NULL;
	}
	p += skip_prefix;
	if (skip_index_dir) {
		const char *sep = strpbrk(p, "/\\");
		if (!sep || !sep[1]) {
			return NULL;
		}
		p = sep + 1;
	}
	const char *end = strpbrk(p, "/\\");
	size_t clen = end ? (size_t)(end - p) : strlen(p);
	if (clen == 0 || clen > RUST_MAX_CRATE_NAME_LEN) {
		return NULL;
	}
	return rz_str_ndup(p, clen);
}

static void add_unique_string(RzPVector /*<char *>*/ *vec, RzSetS *seen, const char *s) {
	if (RZ_STR_ISEMPTY(s) || rz_set_s_contains(seen, s)) {
		return;
	}
	char *dup = rz_str_dup(s);
	if (!dup) {
		return;
	}
	if (!rz_pvector_push(vec, dup)) {
		free(dup);
		return;
	}
	rz_set_s_add(seen, dup);
}

static void annotate_panic_location_ref(RustRecoverCtx *ctx, ut64 pc, const RzCoreRustPanicLoc *loc) {
	if (!loc || rz_set_u_contains(ctx->seen_loc_xrefs, pc)) {
		return;
	}
	rz_set_u_add(ctx->seen_loc_xrefs, pc);
	rz_analysis_xrefs_set(ctx->core->analysis, pc, loc->addr, RZ_ANALYSIS_XREF_TYPE_DATA);
	char *comment = rz_str_newf("rust panic: %s:%u:%u", loc->file, loc->line, loc->col);
	if (comment) {
		rz_core_meta_comment_add(ctx->core, comment, pc);
		free(comment);
	}
}

static bool try_recover_panic_location(RustRecoverCtx *ctx, ut64 entry_va,
	ut64 str_ptr, ut64 str_len, const ut8 *line_col_buf) {
	if (str_len < RUST_MIN_PANIC_PATH_LEN || str_len > RUST_MAX_PANIC_PATH_LEN ||
		!range_contains(&ctx->data_ranges, str_ptr, str_len)) {
		return false;
	}
	ut32 line = rz_read_ble32(line_col_buf, ctx->big_endian);
	ut32 col = rz_read_ble32(line_col_buf + RUST_PANIC_COL_OFFSET, ctx->big_endian);
	if (line < 1 || line > RUST_MAX_PANIC_LINE || col < 1 || col > RUST_MAX_PANIC_COL) {
		return false;
	}
	if (!ensure_str_buf(ctx, (size_t)str_len)) {
		return false;
	}
	int pr = rz_io_nread_at(ctx->core->io, str_ptr, (ut8 *)ctx->raw_buf, (int)str_len);
	if (pr != (int)str_len || !is_valid_rust_source_path(ctx->raw_buf, (size_t)str_len)) {
		return false;
	}
	RzCoreRustPanicLoc *loc = RZ_NEW0(RzCoreRustPanicLoc);
	if (!loc) {
		return false;
	}
	loc->addr = entry_va;
	loc->file_addr = str_ptr;
	loc->file = rz_str_ndup(ctx->raw_buf, (size_t)str_len);
	if (!loc->file) {
		rust_panic_loc_free(loc);
		return false;
	}
	loc->crate_name = extract_cargo_crate_name(loc->file);
	loc->line = line;
	loc->col = col;
	loc->is_user_code = !loc->crate_name && !is_rust_stdlib_path(loc->file);
	if (!rz_pvector_push(ctx->info->panic_locs, loc)) {
		rust_panic_loc_free(loc);
		return false;
	}
	ht_up_insert(ctx->loc_by_addr, entry_va, loc);
	add_unique_string(ctx->info->source_files, ctx->seen_source_files, loc->file);
	if (loc->crate_name) {
		add_unique_string(ctx->info->crates, ctx->seen_crates, loc->crate_name);
	} else if (loc->is_user_code) {
		add_unique_string(ctx->info->user_files, ctx->seen_user_files, loc->file);
	}
	register_rust_string(ctx, str_ptr, str_len, entry_va, false, false);
	// Annotate any existing xrefs pointing to this panic::Location.
	RzList /*<RzAnalysisXRef *>*/ *xrefs = rz_analysis_xrefs_get_to(ctx->core->analysis, entry_va);
	if (xrefs) {
		RzListIter *xit;
		RzAnalysisXRef *xr;
		rz_list_foreach (xrefs, xit, xr) {
			annotate_panic_location_ref(ctx, xr->from, loc);
		}
		rz_list_free(xrefs);
	}
	return true;
}

/**
 * \brief Scans data sections for `core::panic::Location` records and static `&str` pairs.
 */
static void recover_rust_panic_locations_and_data_strings(RustRecoverCtx *ctx) {
	ut8 *buf = malloc(RUST_SCAN_CHUNK_SZ);
	if (!buf) {
		return;
	}
	const ut32 pair_size = ctx->word_size * RUST_SLICE_FIELDS;
	const ut32 loc_size = pair_size + RUST_PANIC_LINE_COL_SIZE;

	RustMemRange *r;
	rz_vector_foreach (&ctx->data_ranges, r) {
		if (rz_interrupt_is_breaked(ctx->core->intr)) {
			break;
		}
		ut64 rem = r->start % ctx->word_size;
		if (rem != 0 && UT64_ADD_OVFCHK(r->start, ctx->word_size - rem)) {
			continue;
		}
		ut64 cur = rem ? r->start + (ctx->word_size - rem) : r->start;
		while (cur < r->end && r->end - cur >= pair_size) {
			if (rz_interrupt_is_breaked(ctx->core->intr)) {
				break;
			}
			size_t chunk_len = (size_t)RZ_MIN(r->end - cur, (ut64)RUST_SCAN_CHUNK_SZ);
			if (chunk_len < pair_size) {
				break;
			}
			int nread = rz_io_nread_at(ctx->core->io, cur, buf, (int)chunk_len);
			if (nread < (int)pair_size) {
				break;
			}
			size_t avail = (size_t)nread;
			size_t i = 0;
			while (i + pair_size <= avail) {
				if (i > 0 && chunk_len < r->end - cur && i + loc_size > avail) {
					break;
				}
				ut64 entry_va = cur + i;
				ut64 str_ptr = rz_read_ble(buf + i, ctx->big_endian, ctx->bits);
				ut64 str_len = rz_read_ble(buf + i + ctx->word_size, ctx->big_endian, ctx->bits);

				bool reloc_ok = !ctx->has_relocs ||
					(rust_addr_has_reloc(ctx, entry_va) &&
						!rust_addr_has_reloc(ctx, entry_va + ctx->word_size));

				// Check core::panic::Location { file: &str (ptr, len), line: u32, col: u32 }
				if (reloc_ok && i + loc_size <= avail &&
					try_recover_panic_location(ctx, entry_va, str_ptr, str_len, buf + i + pair_size)) {
					i += loc_size;
					continue;
				}

				// Static &str slice (ptr, len): e.g., const &str, &[&str], fmt::Arguments pieces
				ut64 min_data_len = ctx->has_relocs ? RUST_MIN_DATA_STR_LEN : RUST_MIN_UNRELOC_LEN;
				if (reloc_ok && str_len >= min_data_len && str_len <= RUST_MAX_STRING_SIZE &&
					range_contains(&ctx->data_ranges, str_ptr, str_len)) {
					if (register_rust_string(ctx, str_ptr, str_len, entry_va, false, !ctx->has_relocs)) {
						i += pair_size;
						continue;
					}
				}

				i += ctx->word_size;
			}
			if (i == 0) {
				break;
			}
			cur += i;
		}
	}
	free(buf);
}

static inline int x64_modrm_reg(ut8 rex, ut8 modrm) {
	return ((rex & RUST_X64_REX_R) << 1) | ((modrm >> RUST_X64_MODRM_REG_SHIFT) & RUST_X64_MODRM_REG_MASK);
}

static inline int x64_modrm_rm(ut8 rex, ut8 modrm) {
	return ((rex & RUST_X64_REX_B) << RUST_X64_MODRM_REG_SHIFT) | (modrm & RUST_X64_MODRM_REG_MASK);
}

static inline st64 arm64_decode_imm21(ut32 insn) {
	ut64 immlo = (insn >> RUST_ARM64_IMM_LO_SHIFT) & RUST_ARM64_IMM_LO_MASK;
	ut64 immhi = (insn >> RUST_ARM64_IMM_HI_SHIFT) & RUST_ARM64_IMM_HI_MASK;
	return rz_bits_sign_ext64((immhi << RUST_ARM64_IMM_LO_BITS) | immlo, RUST_ARM64_IMM21_BITS);
}

static bool x64_is_str_reg_pair(int ptr_reg, int len_reg) {
	// Win64 & SysV Rust/C ABI adjacent argument and return register pairs:
	// (rcx, rdx), (rdx, r8), (r8, r9), (rdi, rsi), (rsi, rdx), (rdx, rcx), (rcx, r8), (rax, rdx)
	return (ptr_reg == RUST_X64_REG_RCX && len_reg == RUST_X64_REG_RDX) ||
		(ptr_reg == RUST_X64_REG_RDX && len_reg == RUST_X64_REG_R8) ||
		(ptr_reg == RUST_X64_REG_R8 && len_reg == RUST_X64_REG_R9) ||
		(ptr_reg == RUST_X64_REG_RDI && len_reg == RUST_X64_REG_RSI) ||
		(ptr_reg == RUST_X64_REG_RSI && len_reg == RUST_X64_REG_RDX) ||
		(ptr_reg == RUST_X64_REG_RDX && len_reg == RUST_X64_REG_RCX) ||
		(ptr_reg == RUST_X64_REG_RCX && len_reg == RUST_X64_REG_R8) ||
		(ptr_reg == RUST_X64_REG_RAX && len_reg == RUST_X64_REG_RDX);
}

static inline bool x64_is_lea_rip(const ut8 *b, size_t len) {
	return len >= RUST_X64_LEA_RIP_LEN &&
		(b[0] == RUST_X64_REX_W || b[0] == RUST_X64_REX_WR) &&
		b[1] == RUST_X64_OP_LEA &&
		(b[2] & RUST_X64_MODRM_RIP_MASK) == RUST_X64_MODRM_RIP_VAL;
}

static RustStackSlot *stack_slot_acquire(RustStackSlot *slots, bool is_rbp, st64 disp) {
	for (size_t i = 0; i < RUST_TRACK_STACK_SLOTS; i++) {
		if (slots[i].valid && slots[i].is_rbp == is_rbp && slots[i].disp == disp) {
			return &slots[i];
		}
	}
	for (size_t i = 0; i < RUST_TRACK_STACK_SLOTS; i++) {
		if (!slots[i].valid) {
			slots[i] = (RustStackSlot){ .valid = true, .is_rbp = is_rbp, .disp = disp };
			return &slots[i];
		}
	}
	memmove(slots, slots + 1, (RUST_TRACK_STACK_SLOTS - 1) * sizeof(RustStackSlot));
	slots[RUST_TRACK_STACK_SLOTS - 1] = (RustStackSlot){ .valid = true, .is_rbp = is_rbp, .disp = disp };
	return &slots[RUST_TRACK_STACK_SLOTS - 1];
}

static void stack_slot_record_ptr(RustStackSlot *slots, bool is_rbp, st64 disp, ut64 ptr_val, ut64 ptr_pc) {
	RustStackSlot *slot = stack_slot_acquire(slots, is_rbp, disp);
	slot->has_ptr = true;
	slot->has_imm = false;
	slot->ptr_val = ptr_val;
	slot->ptr_pc = ptr_pc;
}

static void stack_slot_record_imm(RustStackSlot *slots, bool is_rbp, st64 disp, ut64 imm_val) {
	RustStackSlot *slot = stack_slot_acquire(slots, is_rbp, disp);
	slot->has_imm = true;
	slot->has_ptr = false;
	slot->imm_val = imm_val;
}

static void stack_slot_clear(RustStackSlot *slots, bool is_rbp, st64 disp) {
	for (size_t i = 0; i < RUST_TRACK_STACK_SLOTS; i++) {
		if (slots[i].valid && slots[i].is_rbp == is_rbp && slots[i].disp == disp) {
			slots[i] = (RustStackSlot){ 0 };
			return;
		}
	}
}

static void flush_stack_str_pairs(RustRecoverCtx *ctx, RustStackSlot *slots) {
	for (size_t i = 0; i < RUST_TRACK_STACK_SLOTS; i++) {
		if (!slots[i].valid || !slots[i].has_ptr) {
			continue;
		}
		for (size_t j = 0; j < RUST_TRACK_STACK_SLOTS; j++) {
			if (!slots[j].valid || !slots[j].has_imm || slots[j].is_rbp != slots[i].is_rbp) {
				continue;
			}
			if (slots[j].disp == slots[i].disp + (st64)ctx->word_size &&
				slots[j].imm_val >= RUST_MIN_CODE_STR_LEN &&
				slots[j].imm_val <= RUST_MAX_STRING_SIZE) {
				register_rust_string(ctx, slots[i].ptr_val, slots[j].imm_val,
					slots[i].ptr_pc, true, true);
				slots[i].has_ptr = false;
				slots[j].has_imm = false;
				break;
			}
		}
	}
}

static void try_emit_x64_reg_pairs(RustRecoverCtx *ctx, RustRegVal regs[RUST_X64_NUM_REGS]) {
	for (int p = 0; p < RUST_X64_NUM_REGS; p++) {
		if (!regs[p].has_ptr) {
			continue;
		}
		for (int l = 0; l < RUST_X64_NUM_REGS; l++) {
			if (!regs[l].has_imm || !x64_is_str_reg_pair(p, l)) {
				continue;
			}
			if (regs[l].imm_val >= RUST_MIN_CODE_STR_LEN &&
				regs[l].imm_val <= RUST_MAX_STRING_SIZE &&
				register_rust_string(ctx, regs[p].ptr_val, regs[l].imm_val,
					regs[p].ptr_pc, true, true)) {
				regs[p].has_ptr = false;
				regs[l].has_imm = false;
				break;
			}
		}
	}
}

static bool decode_x64_stack_modrm(const ut8 *b, size_t len, size_t modrm_off,
	bool *is_rbp_out, st64 *disp_out, size_t *after_disp_out) {
	if (modrm_off >= len) {
		return false;
	}
	ut8 modrm = b[modrm_off];
	ut8 mod = (modrm >> RUST_X64_MODRM_MOD_SHIFT) & RUST_X64_MODRM_MOD_MASK;
	ut8 rm = modrm & RUST_X64_MODRM_REG_MASK;
	size_t pos = modrm_off + 1;
	bool is_rbp = false;
	if (rm == RUST_X64_REG_RSP && mod != RUST_X64_MODRM_MOD_REG) {
		if (pos >= len) {
			return false;
		}
		ut8 sib = b[pos++];
		if ((sib & RUST_X64_MODRM_REG_MASK) != RUST_X64_REG_RSP ||
			((sib >> RUST_X64_MODRM_REG_SHIFT) & RUST_X64_MODRM_REG_MASK) != RUST_X64_REG_RSP) {
			return false;
		}
		is_rbp = false;
	} else if (rm == RUST_X64_REG_RBP &&
		(mod == RUST_X64_MODRM_MOD_DISP8 || mod == RUST_X64_MODRM_MOD_DISP32)) {
		is_rbp = true;
	} else {
		return false;
	}
	st64 disp = 0;
	if (mod == RUST_X64_MODRM_MOD_DISP8) {
		if (pos >= len) {
			return false;
		}
		disp = (st8)b[pos++];
	} else if (mod == RUST_X64_MODRM_MOD_DISP32) {
		if (pos + sizeof(st32) > len) {
			return false;
		}
		disp = (st32)rz_read_le32(b + pos);
		pos += sizeof(st32);
	} else if (mod != RUST_X64_MODRM_MOD_DISP0) {
		return false;
	}
	*is_rbp_out = is_rbp;
	*disp_out = disp;
	*after_disp_out = pos;
	return true;
}

static size_t scan_x64_insn_window(RustRecoverCtx *ctx, ut64 pc, const ut8 *b, size_t len,
	RustRegVal regs[RUST_X64_NUM_REGS], RustStackSlot slots[RUST_TRACK_STACK_SLOTS]) {
	// 1. LEA r64, [rip + disp32]: 48|4c 8d modrm disp32 (7 bytes)
	if (x64_is_lea_rip(b, len)) {
		int reg = x64_modrm_reg(b[0], b[2]);
		st32 disp = (st32)rz_read_le32(b + 3);
		ut64 target = pc + RUST_X64_LEA_RIP_LEN + (st64)disp;
		RzCoreRustPanicLoc *loc = ht_up_find(ctx->loc_by_addr, target, NULL);
		if (loc) {
			annotate_panic_location_ref(ctx, pc, loc);
		}
		regs[reg] = (RustRegVal){ 0 };
		if (range_contains(&ctx->data_ranges, target, 1)) {
			regs[reg].has_ptr = true;
			regs[reg].ptr_val = target;
			regs[reg].ptr_pc = pc;
			try_emit_x64_reg_pairs(ctx, regs);
		}
		return RUST_X64_LEA_RIP_LEN;
	}

	// 2. MOV r32, imm32: b8..bf imm32 (5 bytes) or 41 b8..bf imm32 (6 bytes)
	if (len >= RUST_X64_MOV_IMM32_LEN &&
		b[0] >= RUST_X64_OP_MOV_IMM32_MIN && b[0] <= RUST_X64_OP_MOV_IMM32_MAX) {
		int reg = b[0] - RUST_X64_OP_MOV_IMM32_MIN;
		ut32 imm = rz_read_le32(b + 1);
		regs[reg] = (RustRegVal){ .has_imm = true, .imm_val = imm };
		try_emit_x64_reg_pairs(ctx, regs);
		return RUST_X64_MOV_IMM32_LEN;
	}
	if (len >= RUST_X64_MOV_REX_IMM32_LEN && b[0] == RUST_X64_REX_EXT_B &&
		b[1] >= RUST_X64_OP_MOV_IMM32_MIN && b[1] <= RUST_X64_OP_MOV_IMM32_MAX) {
		int reg = RUST_X64_REG_R8 + (b[1] - RUST_X64_OP_MOV_IMM32_MIN);
		ut32 imm = rz_read_le32(b + 2);
		regs[reg] = (RustRegVal){ .has_imm = true, .imm_val = imm };
		try_emit_x64_reg_pairs(ctx, regs);
		return RUST_X64_MOV_REX_IMM32_LEN;
	}

	// 3. MOV r64, sign-ext imm32: 48|49 c7 c0..c7 imm32 (7 bytes)
	if (len >= RUST_X64_MOV_R64_IMM32_LEN &&
		(b[0] == RUST_X64_REX_W || b[0] == RUST_X64_REX_WB) &&
		b[1] == RUST_X64_OP_MOV_RM_IMM32 &&
		(b[2] & RUST_X64_MODRM_IMM_REG_MASK) == RUST_X64_MODRM_REG_MODE) {
		int reg = x64_modrm_rm(b[0], b[2]);
		st32 simm = (st32)rz_read_le32(b + 3);
		regs[reg] = (RustRegVal){ 0 };
		if (simm > 0) {
			regs[reg].has_imm = true;
			regs[reg].imm_val = (ut64)simm;
			try_emit_x64_reg_pairs(ctx, regs);
		}
		return RUST_X64_MOV_R64_IMM32_LEN;
	}

	// 3b. PUSH imm8; POP r64: 6a imm8 (58..5f | 41 58..5f) — LLVM -Os/-Oz idiom
	if (len >= RUST_X64_PUSH_POP_MIN_LEN && b[0] == RUST_X64_OP_PUSH_IMM8 && (st8)b[1] > 0) {
		int reg = -1;
		size_t insn_len = 0;
		if (b[2] >= RUST_X64_OP_POP_MIN &&
			b[2] <= RUST_X64_OP_POP_MAX) {
			reg = b[2] - RUST_X64_OP_POP_MIN;
			insn_len = RUST_X64_PUSH_POP_MIN_LEN;
		} else if (len >= RUST_X64_PUSH_POP_REX_LEN && b[2] == RUST_X64_REX_EXT_B &&
			b[3] >= RUST_X64_OP_POP_MIN &&
			b[3] <= RUST_X64_OP_POP_MAX) {
			reg = RUST_X64_REG_R8 + (b[3] - RUST_X64_OP_POP_MIN);
			insn_len = RUST_X64_PUSH_POP_REX_LEN;
		}
		if (reg >= 0) {
			regs[reg] = (RustRegVal){ .has_imm = true, .imm_val = (ut64)(st8)b[1] };
			try_emit_x64_reg_pairs(ctx, regs);
			return insn_len;
		}
	}

	// 4. MOV r/m64, r64: 48|49|4c|4d 89 modrm ... (reg-to-reg or stack store)
	if (len >= RUST_X64_MOV_REG_MIN_LEN &&
		(b[0] == RUST_X64_REX_W || b[0] == RUST_X64_REX_WB ||
			b[0] == RUST_X64_REX_WR || b[0] == RUST_X64_REX_WRB) &&
		b[1] == RUST_X64_OP_MOV_RM_R) {
		int src_reg = x64_modrm_reg(b[0], b[2]);
		if ((b[2] & RUST_X64_MODRM_REG_MODE) == RUST_X64_MODRM_REG_MODE) {
			int dst_reg = x64_modrm_rm(b[0], b[2]);
			regs[dst_reg] = regs[src_reg];
			try_emit_x64_reg_pairs(ctx, regs);
			return RUST_X64_MOV_REG_MIN_LEN;
		}
		if (len >= RUST_X64_MOV_MEM_MIN_LEN && (b[0] == RUST_X64_REX_W || b[0] == RUST_X64_REX_WR)) {
			bool is_rbp = false;
			st64 disp = 0;
			size_t after = 0;
			if (decode_x64_stack_modrm(b, len, 2, &is_rbp, &disp, &after)) {
				if (regs[src_reg].has_ptr) {
					stack_slot_record_ptr(slots, is_rbp, disp, regs[src_reg].ptr_val, regs[src_reg].ptr_pc);
					flush_stack_str_pairs(ctx, slots);
				} else if (regs[src_reg].has_imm) {
					stack_slot_record_imm(slots, is_rbp, disp, regs[src_reg].imm_val);
					flush_stack_str_pairs(ctx, slots);
				} else {
					stack_slot_clear(slots, is_rbp, disp);
				}
				return after;
			}
		}
	}

	// 5. MOV qword [rsp/rbp + disp], imm32: 48 c7 modrm [sib] [disp] imm32
	if (len >= RUST_X64_MOV_STACK_MIN_LEN && b[0] == RUST_X64_REX_W &&
		b[1] == RUST_X64_OP_MOV_RM_IMM32 &&
		((b[2] >> RUST_X64_MODRM_REG_SHIFT) & RUST_X64_MODRM_REG_MASK) == 0) {
		bool is_rbp = false;
		st64 disp = 0;
		size_t after = 0;
		if (decode_x64_stack_modrm(b, len, 2, &is_rbp, &disp, &after) &&
			after + sizeof(st32) <= len) {
			st32 simm = (st32)rz_read_le32(b + after);
			if (simm > 0) {
				stack_slot_record_imm(slots, is_rbp, disp, (ut64)simm);
				flush_stack_str_pairs(ctx, slots);
			} else {
				stack_slot_clear(slots, is_rbp, disp);
			}
			return after + sizeof(st32);
		}
	}

	// 6. Clobber tracking for XOR reg, reg, MOV r64/r32, POP r64, and ADD/SUB rsp, imm
	if (len >= RUST_X64_ADD_SUB_IMM8_LEN && b[0] == RUST_X64_REX_W &&
		b[1] == RUST_X64_OP_ADD_SUB_IMM8 &&
		(b[2] == RUST_X64_MODRM_ADD_RSP || b[2] == RUST_X64_MODRM_SUB_RSP)) {
		memset(slots, 0, sizeof(RustStackSlot) * RUST_TRACK_STACK_SLOTS);
		return RUST_X64_ADD_SUB_IMM8_LEN;
	}
	if (len >= RUST_X64_ADD_SUB_IMM32_LEN && b[0] == RUST_X64_REX_W &&
		b[1] == RUST_X64_OP_ADD_SUB_IMM32 &&
		(b[2] == RUST_X64_MODRM_ADD_RSP || b[2] == RUST_X64_MODRM_SUB_RSP)) {
		memset(slots, 0, sizeof(RustStackSlot) * RUST_TRACK_STACK_SLOTS);
		return RUST_X64_ADD_SUB_IMM32_LEN;
	}
	if (b[0] >= RUST_X64_OP_POP_MIN && b[0] <= RUST_X64_OP_POP_MAX) {
		int reg = b[0] - RUST_X64_OP_POP_MIN;
		regs[reg] = (RustRegVal){ 0 };
		return 1;
	}
	if (len >= 2 && b[0] == RUST_X64_REX_EXT_B &&
		b[1] >= RUST_X64_OP_POP_MIN && b[1] <= RUST_X64_OP_POP_MAX) {
		int reg = RUST_X64_REG_R8 + (b[1] - RUST_X64_OP_POP_MIN);
		regs[reg] = (RustRegVal){ 0 };
		return 2;
	}
	if (len >= RUST_X64_XOR_MIN_LEN &&
		(b[0] == RUST_X64_OP_XOR_RM_R || b[0] == RUST_X64_OP_XOR_R_RM) &&
		(b[1] & RUST_X64_MODRM_REG_MODE) == RUST_X64_MODRM_REG_MODE) {
		int reg = (b[1] >> RUST_X64_MODRM_REG_SHIFT) & RUST_X64_MODRM_REG_MASK;
		int rm = b[1] & RUST_X64_MODRM_REG_MASK;
		if (reg == rm) {
			regs[reg] = (RustRegVal){ 0 };
			return RUST_X64_XOR_MIN_LEN;
		}
	}
	if (len >= RUST_X64_XOR_REX_MIN_LEN &&
		(b[0] & RUST_X64_REX_PREFIX_MASK) == RUST_X64_REX_PREFIX_VAL &&
		(b[1] == RUST_X64_OP_XOR_RM_R || b[1] == RUST_X64_OP_XOR_R_RM) &&
		(b[2] & RUST_X64_MODRM_REG_MODE) == RUST_X64_MODRM_REG_MODE) {
		int reg = x64_modrm_reg(b[0], b[2]);
		int rm = x64_modrm_rm(b[0], b[2]);
		if (reg == rm) {
			regs[reg] = (RustRegVal){ 0 };
			return RUST_X64_XOR_REX_MIN_LEN;
		}
	}
	if (len >= RUST_X64_MOV_REG_MIN_LEN &&
		(b[0] == RUST_X64_REX_W || b[0] == RUST_X64_REX_WB ||
			b[0] == RUST_X64_REX_WR || b[0] == RUST_X64_REX_WRB) &&
		b[1] == RUST_X64_OP_MOV_R_RM) {
		int dst_reg = x64_modrm_reg(b[0], b[2]);
		if ((b[2] & RUST_X64_MODRM_REG_MODE) == RUST_X64_MODRM_REG_MODE) {
			int src_reg = x64_modrm_rm(b[0], b[2]);
			regs[dst_reg] = regs[src_reg];
			try_emit_x64_reg_pairs(ctx, regs);
			return RUST_X64_MOV_REG_MIN_LEN;
		}
		regs[dst_reg] = (RustRegVal){ 0 };
		return 0;
	}
	// 32-bit MOV r32, r/m32 or r/m32, r32 clears tracked 64-bit pointer/len state in dst
	if (len >= 2 && (b[0] == RUST_X64_OP_MOV_RM_R || b[0] == RUST_X64_OP_MOV_R_RM)) {
		if (b[0] == RUST_X64_OP_MOV_R_RM) {
			int dst_reg = (b[1] >> RUST_X64_MODRM_REG_SHIFT) & RUST_X64_MODRM_REG_MASK;
			regs[dst_reg] = (RustRegVal){ 0 };
		} else if ((b[1] & RUST_X64_MODRM_REG_MODE) == RUST_X64_MODRM_REG_MODE) {
			int dst_reg = b[1] & RUST_X64_MODRM_REG_MASK;
			regs[dst_reg] = (RustRegVal){ 0 };
		}
		return (b[1] & RUST_X64_MODRM_REG_MODE) == RUST_X64_MODRM_REG_MODE ? 2 : 0;
	}
	if (len >= RUST_X64_MOV_REG_MIN_LEN &&
		(b[0] & RUST_X64_REX_PREFIX_MASK) == RUST_X64_REX_PREFIX_VAL &&
		!(b[0] & RUST_X64_REX_W_BIT) &&
		(b[1] == RUST_X64_OP_MOV_RM_R || b[1] == RUST_X64_OP_MOV_R_RM)) {
		if (b[1] == RUST_X64_OP_MOV_R_RM) {
			int dst_reg = x64_modrm_reg(b[0], b[2]);
			regs[dst_reg] = (RustRegVal){ 0 };
		} else if ((b[2] & RUST_X64_MODRM_REG_MODE) == RUST_X64_MODRM_REG_MODE) {
			int dst_reg = x64_modrm_rm(b[0], b[2]);
			regs[dst_reg] = (RustRegVal){ 0 };
		}
		return (b[2] & RUST_X64_MODRM_REG_MODE) == RUST_X64_MODRM_REG_MODE ? RUST_X64_MOV_REG_MIN_LEN : 0;
	}

	// 7. Reset tracking on CALL / JMP / RET boundaries (including REX-prefixed indirect FF)
	bool has_rex_grp5 = len >= RUST_X64_GRP5_REX_MIN_LEN &&
		(b[0] & RUST_X64_REX_PREFIX_MASK) == RUST_X64_REX_PREFIX_VAL &&
		b[1] == RUST_X64_OP_GRP5;
	size_t grp5_modrm_off = has_rex_grp5 ? 2 : 1;
	bool is_grp5 = has_rex_grp5 || (len >= RUST_X64_GRP5_MIN_LEN && b[0] == RUST_X64_OP_GRP5);
	ut8 grp5_ext = is_grp5
		? ((b[grp5_modrm_off] >> RUST_X64_MODRM_REG_SHIFT) & RUST_X64_MODRM_REG_MASK)
		: 0;
	bool is_indir_call = is_grp5 && grp5_ext == RUST_X64_GRP5_CALL_INDIR;
	bool is_indir_jmp = is_grp5 && grp5_ext == RUST_X64_GRP5_JMP_INDIR;
	if (b[0] == RUST_X64_OP_CALL_REL32 || b[0] == RUST_X64_OP_JMP_REL32 ||
		b[0] == RUST_X64_OP_JMP_REL8 || b[0] == RUST_X64_OP_RET ||
		b[0] == RUST_X64_OP_RET_IMM16 || is_indir_call || is_indir_jmp) {
		try_emit_x64_reg_pairs(ctx, regs);
		flush_stack_str_pairs(ctx, slots);
		memset(regs, 0, sizeof(RustRegVal) * RUST_X64_NUM_REGS);
		if (b[0] == RUST_X64_OP_RET || b[0] == RUST_X64_OP_RET_IMM16 ||
			b[0] == RUST_X64_OP_JMP_REL32 || b[0] == RUST_X64_OP_JMP_REL8 ||
			is_indir_jmp) {
			memset(slots, 0, sizeof(RustStackSlot) * RUST_TRACK_STACK_SLOTS);
		}
	}
	return 0;
}

static void try_emit_arm64_reg_pair(RustRecoverCtx *ctx, RustRegVal regs[RUST_ARM64_NUM_REGS], ut32 ptr_reg) {
	if (ptr_reg >= RUST_ARM64_ARG_REG_MAX || !regs[ptr_reg].has_ptr || !regs[ptr_reg + 1].has_imm) {
		return;
	}
	ut64 len = regs[ptr_reg + 1].imm_val;
	if (len >= RUST_MIN_CODE_STR_LEN && len <= RUST_MAX_STRING_SIZE &&
		register_rust_string(ctx, regs[ptr_reg].ptr_val, len, regs[ptr_reg].ptr_pc, true, true)) {
		regs[ptr_reg].has_ptr = false;
		regs[ptr_reg + 1].has_imm = false;
	}
}

static void scan_arm64_block(RustRecoverCtx *ctx, ut64 base_addr, const ut8 *buf, size_t size) {
	RustRegVal regs[RUST_ARM64_NUM_REGS] = { 0 };
	ut64 page_base[RUST_ARM64_NUM_REGS] = { 0 };
	bool has_page[RUST_ARM64_NUM_REGS] = { 0 };
	ut64 page_pc[RUST_ARM64_NUM_REGS] = { 0 };
	RustStackSlot slots[RUST_TRACK_STACK_SLOTS] = { 0 };

	for (size_t off = 0; off + RUST_ARM64_INSN_SIZE <= size; off += RUST_ARM64_INSN_SIZE) {
		if ((off & RUST_ARM64_INTR_CHECK_MSK) == 0 && rz_interrupt_is_breaked(ctx->core->intr)) {
			break;
		}
		ut64 pc = base_addr + off;
		ut32 insn = rz_read_le32(buf + off);
		ut32 rd = insn & RUST_ARM64_REG_MASK;

		// ADD/SUB sp, sp, #imm invalidates SP-relative tracked slots
		if ((insn & RUST_ARM64_ADD_SUB_SP_MSK) == RUST_ARM64_ADD_SUB_SP_OP) {
			ZERO_FILL(slots);
			continue;
		}

		// ADRP Xd, label: op=1, bit 28..24 = 10000
		if ((insn & RUST_ARM64_PC_REL_MASK) == RUST_ARM64_ADRP_OP) {
			if (rd < RUST_ARM64_ZR_REG) {
				st64 imm21 = arm64_decode_imm21(insn);
				page_base[rd] = (pc & RUST_ARM64_PAGE_MASK) + ((ut64)imm21 << RUST_ARM64_PAGE_SHIFT);
				has_page[rd] = true;
				page_pc[rd] = pc;
				regs[rd] = (RustRegVal){ 0 };
			}
			continue;
		}

		// ADR Xd, label
		if ((insn & RUST_ARM64_PC_REL_MASK) == RUST_ARM64_ADR_OP) {
			if (rd < RUST_ARM64_ZR_REG) {
				st64 imm21 = arm64_decode_imm21(insn);
				ut64 target = pc + (ut64)imm21;
				has_page[rd] = false;
				regs[rd] = (RustRegVal){ 0 };
				RzCoreRustPanicLoc *loc = ht_up_find(ctx->loc_by_addr, target, NULL);
				if (loc) {
					annotate_panic_location_ref(ctx, pc, loc);
				}
				if (range_contains(&ctx->data_ranges, target, 1)) {
					regs[rd].has_ptr = true;
					regs[rd].ptr_val = target;
					regs[rd].ptr_pc = pc;
					try_emit_arm64_reg_pair(ctx, regs, rd);
				}
			}
			continue;
		}

		// ADD Xd, Xn, #imm12 (64-bit immediate)
		if ((insn & RUST_ARM64_ADD_IMM_MASK) == RUST_ARM64_ADD_IMM_OP) {
			ut32 rn = (insn >> RUST_ARM64_RN_SHIFT) & RUST_ARM64_REG_MASK;
			ut64 imm12 = (insn >> RUST_ARM64_IMM12_SHIFT) & RUST_ARM64_IMM12_MASK;
			if (insn & RUST_ARM64_ADD_SH_BIT) {
				imm12 <<= RUST_ARM64_PAGE_SHIFT;
			}
			if (rd < RUST_ARM64_ZR_REG) {
				if (rn < RUST_ARM64_ZR_REG && has_page[rn]) {
					ut64 target = page_base[rn] + imm12;
					ut64 ref_pc = page_pc[rn];
					has_page[rd] = false;
					regs[rd] = (RustRegVal){ 0 };
					RzCoreRustPanicLoc *loc = ht_up_find(ctx->loc_by_addr, target, NULL);
					if (loc) {
						annotate_panic_location_ref(ctx, ref_pc, loc);
					}
					if (range_contains(&ctx->data_ranges, target, 1)) {
						regs[rd].has_ptr = true;
						regs[rd].ptr_val = target;
						regs[rd].ptr_pc = ref_pc;
						try_emit_arm64_reg_pair(ctx, regs, rd);
					}
				} else {
					has_page[rd] = false;
					regs[rd] = (RustRegVal){ 0 };
				}
			}
			continue;
		}

		// MOVZ Wd/Xd, #imm16 (shift 0)
		if ((insn & RUST_ARM64_MOVZ_MASK) == RUST_ARM64_MOVZ_OP && rd < RUST_ARM64_ZR_REG) {
			ut64 imm16 = (insn >> RUST_ARM64_IMM16_SHIFT) & RUST_ARM64_IMM16_MASK;
			has_page[rd] = false;
			regs[rd] = (RustRegVal){ .has_imm = true, .imm_val = imm16 };
			if (rd > 0) {
				try_emit_arm64_reg_pair(ctx, regs, rd - 1);
			}
			continue;
		}

		// STR Xt, [sp, #uimm12*8]
		if ((insn & RUST_ARM64_STR_SP_MASK) == RUST_ARM64_STR_SP_OP) {
			ut64 disp = ((insn >> RUST_ARM64_IMM12_SHIFT) & RUST_ARM64_IMM12_MASK) * RUST_ARM64_STR_SCALE;
			if (regs[rd].has_ptr) {
				stack_slot_record_ptr(slots, false, (st64)disp, regs[rd].ptr_val, regs[rd].ptr_pc);
				flush_stack_str_pairs(ctx, slots);
			} else if (regs[rd].has_imm) {
				stack_slot_record_imm(slots, false, (st64)disp, regs[rd].imm_val);
				flush_stack_str_pairs(ctx, slots);
			} else {
				stack_slot_clear(slots, false, (st64)disp);
			}
			continue;
		}

		// MOV Xd, Xm (ORR Xd, XZR, Xm)
		if ((insn & RUST_ARM64_MOV_REG_MASK) == RUST_ARM64_MOV_REG_OP) {
			if (rd < RUST_ARM64_ZR_REG) {
				ut32 rm = (insn >> RUST_ARM64_RM_SHIFT) & RUST_ARM64_REG_MASK;
				if (rm < RUST_ARM64_ZR_REG) {
					page_base[rd] = page_base[rm];
					has_page[rd] = has_page[rm];
					page_pc[rd] = page_pc[rm];
					regs[rd] = regs[rm];
					if (regs[rd].has_ptr) {
						try_emit_arm64_reg_pair(ctx, regs, rd);
					} else if (regs[rd].has_imm && rd > 0) {
						try_emit_arm64_reg_pair(ctx, regs, rd - 1);
					}
				} else {
					has_page[rd] = false;
					regs[rd] = (RustRegVal){ 0 };
				}
			}
			continue;
		}

		// Branch / call / return boundaries reset register tracking
		bool is_ret = insn == RUST_ARM64_RET_INSN || insn == RUST_ARM64_RETAA_INSN ||
			insn == RUST_ARM64_RETAB_INSN;
		bool is_uncond_b = (insn & RUST_ARM64_B_UNCOND_MASK) == RUST_ARM64_BRANCH_OP;
		bool is_br_reg = (insn & RUST_ARM64_BR_REG_MASK) == RUST_ARM64_BR_REG_OP;
		bool is_uncond_br = is_br_reg && (insn & RUST_ARM64_BR_LINK_BIT) == 0;
		if ((insn & RUST_ARM64_BRANCH_MASK) == RUST_ARM64_BRANCH_OP ||
			(insn & RUST_ARM64_BCOND_MASK) == RUST_ARM64_BCOND_OP ||
			(insn & RUST_ARM64_CBZ_MASK) == RUST_ARM64_CBZ_OP ||
			(insn & RUST_ARM64_TBZ_MASK) == RUST_ARM64_TBZ_OP ||
			is_br_reg) {
			flush_stack_str_pairs(ctx, slots);
			ZERO_FILL(regs);
			ZERO_FILL(has_page);
			if (is_ret || is_uncond_b || is_uncond_br) {
				ZERO_FILL(slots);
			}
			continue;
		}

		// Invalidate destination GPRs written by unhandled loads and ALU instructions
		if ((insn & RUST_ARM64_LDP_GPR_MASK) == RUST_ARM64_LDP_GPR_OP) {
			ut32 rt2 = (insn >> RUST_ARM64_RT2_SHIFT) & RUST_ARM64_REG_MASK;
			if (rd < RUST_ARM64_ZR_REG) {
				has_page[rd] = false;
				regs[rd] = (RustRegVal){ 0 };
			}
			if (rt2 < RUST_ARM64_ZR_REG) {
				has_page[rt2] = false;
				regs[rt2] = (RustRegVal){ 0 };
			}
			continue;
		}
		if (rd < RUST_ARM64_ZR_REG &&
			((insn & RUST_ARM64_DP_IMM_MASK) == RUST_ARM64_DP_IMM_OP ||
				(insn & RUST_ARM64_DP_REG_MASK) == RUST_ARM64_DP_REG_OP ||
				((insn & RUST_ARM64_LDR_GPR_MASK) == RUST_ARM64_LDR_GPR_OP &&
					(insn & RUST_ARM64_LDR_OPC_MASK) != 0 &&
					(insn & RUST_ARM64_PRFM_MASK) != RUST_ARM64_PRFM_OP) ||
				((insn & RUST_ARM64_LDR_LIT_MASK) == RUST_ARM64_LDR_LIT_OP &&
					(insn & RUST_ARM64_PRFM_LIT_MASK) != RUST_ARM64_PRFM_LIT_MASK) ||
				(insn & RUST_ARM64_LDXR_GPR_MASK) == RUST_ARM64_LDXR_GPR_OP)) {
			has_page[rd] = false;
			regs[rd] = (RustRegVal){ 0 };
		}
	}
}

static void append_covered_range(RzVector /*<RustMemRange>*/ *covered, ut64 start, ut64 size) {
	if (!size || UT64_ADD_OVFCHK(start, size)) {
		return;
	}
	ut64 end = start + size;
	if (!rz_vector_empty(covered)) {
		RustMemRange *last = rz_vector_index_ptr(covered, rz_vector_len(covered) - 1);
		if (start <= last->end) {
			if (end > last->end) {
				last->end = end;
			}
			return;
		}
	}
	RustMemRange r = { .start = start, .end = end };
	rz_vector_push(covered, &r);
}

static void build_uncovered_exec_ranges(const RzVector /*<RustMemRange>*/ *exec_ranges,
	const RzVector /*<RustMemRange>*/ *covered,
	RzVector /*<RustMemRange>*/ *out) {
	RustMemRange *r;
	rz_vector_foreach (exec_ranges, r) {
		ut64 cur = r->start;
		RustMemRange *c;
		rz_vector_foreach (covered, c) {
			if (c->end <= cur) {
				continue;
			}
			if (c->start >= r->end) {
				break;
			}
			if (c->start > cur) {
				RustMemRange gap = { .start = cur, .end = c->start };
				rz_vector_push(out, &gap);
			}
			cur = RZ_MAX(cur, c->end);
			if (cur >= r->end) {
				break;
			}
		}
		if (cur < r->end) {
			RustMemRange gap = { .start = cur, .end = r->end };
			rz_vector_push(out, &gap);
		}
	}
}

static void scan_x64_analyzed_fcns(RustRecoverCtx *ctx, RzVector /*<RustMemRange>*/ *covered) {
	RBTree *bb_tree = rz_analysis_get_bb_tree(ctx->core->analysis);
	if (!bb_tree || !*bb_tree) {
		return;
	}
	ut8 *bb_buf = NULL;
	ut32 bb_cap = 0;
	RBIter iter;
	RzAnalysisBlock *bb;
	rz_rbtree_foreach ((*bb_tree), iter, bb, RzAnalysisBlock, _rb) {
		if (rz_interrupt_is_breaked(ctx->core->intr)) {
			break;
		}
		if (!bb->size || bb->size > RUST_MAX_BB_SIZE) {
			continue;
		}
		if (bb->size > bb_cap) {
			ut8 *nb = realloc(bb_buf, bb->size);
			if (!nb) {
				free(bb_buf);
				return;
			}
			bb_buf = nb;
			bb_cap = bb->size;
		}
		int nr = rz_io_nread_at(ctx->core->io, bb->addr, bb_buf, (int)bb->size);
		if (nr <= 0 || (!ctx->core->io->ff && (ut64)nr != bb->size)) {
			continue;
		}
		append_covered_range(covered, bb->addr, (ut64)nr);
		size_t avail = (size_t)nr;
		RustRegVal regs[RUST_X64_NUM_REGS] = { 0 };
		RustStackSlot slots[RUST_TRACK_STACK_SLOTS] = { 0 };
		if (bb->ninstr > 0 && bb->size <= UT16_MAX &&
			bb->op_pos && (size_t)(bb->ninstr - 1) <= bb->op_pos_size) {
			ut64 min_off = 0;
			for (int idx = 0; idx < bb->ninstr; idx++) {
				ut16 off = rz_analysis_block_get_op_offset(bb, idx);
				if (off >= avail) {
					break;
				}
				if ((ut64)off < min_off) {
					continue;
				}
				size_t dec_sz = scan_x64_insn_window(ctx, bb->addr + off, bb_buf + off,
					avail - off, regs, slots);
				if (dec_sz > 0) {
					min_off = (ut64)off + dec_sz;
				}
			}
		} else {
			for (ut64 off = 0; off < avail;) {
				if (rz_interrupt_is_breaked(ctx->core->intr)) {
					break;
				}
				size_t dec_sz = scan_x64_insn_window(ctx, bb->addr + off, bb_buf + off,
					avail - off, regs, slots);
				if (dec_sz > 0) {
					off += dec_sz;
					continue;
				}
				RzAnalysisOp aop = { 0 };
				rz_analysis_op_init(&aop);
				int sz = rz_analysis_op(ctx->core->analysis, &aop, bb->addr + off,
					bb_buf + off, (int)RZ_MIN(avail - off, (ut64)RUST_X64_MAX_INSN),
					RZ_ANALYSIS_OP_MASK_BASIC);
				rz_analysis_op_fini(&aop);
				off += sz > 0 ? (ut64)sz : 1;
			}
		}
		try_emit_x64_reg_pairs(ctx, regs);
		flush_stack_str_pairs(ctx, slots);
	}
	free(bb_buf);
}

static bool x64_tracks_target_ptr(const RustRegVal regs[RUST_X64_NUM_REGS],
	const RustStackSlot slots[RUST_TRACK_STACK_SLOTS], ut64 target) {
	for (size_t i = 0; i < RUST_X64_NUM_REGS; i++) {
		if (regs[i].has_ptr && regs[i].ptr_val == target) {
			return true;
		}
	}
	for (size_t i = 0; i < RUST_TRACK_STACK_SLOTS; i++) {
		if (slots[i].valid && slots[i].has_ptr && slots[i].ptr_val == target) {
			return true;
		}
	}
	return false;
}

static void scan_x64_exec_sections_fast(RustRecoverCtx *ctx, const RzVector /*<RustMemRange>*/ *ranges) {
	ut8 *buf = malloc(RUST_SCAN_CHUNK_SZ + RUST_X64_SCAN_PREFIX_BYTES + RUST_X64_SCAN_TAIL_BYTES);
	if (!buf) {
		return;
	}
	RustMemRange *r;
	rz_vector_foreach (ranges, r) {
		if (rz_interrupt_is_breaked(ctx->core->intr)) {
			break;
		}
		ut64 cur = r->start;
		while (cur < r->end) {
			if (rz_interrupt_is_breaked(ctx->core->intr)) {
				break;
			}
			size_t prefix = (cur > r->start) ? (size_t)RZ_MIN(cur - r->start, (ut64)RUST_X64_SCAN_PREFIX_BYTES) : 0;
			ut64 read_va = cur - prefix;
			size_t want = prefix + (size_t)RZ_MIN(r->end - cur, (ut64)(RUST_SCAN_CHUNK_SZ + RUST_X64_SCAN_TAIL_BYTES));
			int nread = rz_io_nread_at(ctx->core->io, read_va, buf, (int)want);
			if (nread < (int)(prefix + RUST_X64_LEA_RIP_LEN)) {
				break;
			}
			size_t avail = (size_t)nread;
			size_t scan_end = (avail < r->end - read_va && avail > prefix + RUST_X64_SCAN_TAIL_BYTES)
				? (avail - RUST_X64_SCAN_TAIL_BYTES)
				: avail;
			for (size_t i = prefix; i < scan_end && i + RUST_X64_LEA_RIP_LEN <= avail; i++) {
				// Fast pre-filter for x86-64 RIP-relative LEA: 48|4c 8d [mod=00,rm=101] disp32
				if (!x64_is_lea_rip(buf + i, avail - i)) {
					continue;
				}
				ut64 lea_pc = read_va + i;
				st32 disp = (st32)rz_read_le32(buf + i + 3);
				ut64 target = lea_pc + RUST_X64_LEA_RIP_LEN + (st64)disp;
				if (!range_contains(&ctx->data_ranges, target, 1)) {
					continue;
				}
				// Check panic::Location direct reference first
				RzCoreRustPanicLoc *loc = ht_up_find(ctx->loc_by_addr, target, NULL);
				if (loc) {
					annotate_panic_location_ref(ctx, lea_pc, loc);
					continue;
				}

				int ptr_reg = x64_modrm_reg(buf[i], buf[i + 2]);
				RustRegVal regs[RUST_X64_NUM_REGS] = { 0 };
				RustStackSlot slots[RUST_TRACK_STACK_SLOTS] = { 0 };
				regs[ptr_reg].has_ptr = true;
				regs[ptr_reg].ptr_val = target;
				regs[ptr_reg].ptr_pc = lea_pc;

				// Check immediately preceding mov imm (6-byte REX.B before 5-byte form, then 7-byte form)
				if (i >= RUST_X64_MOV_REX_IMM32_LEN) {
					const ut8 *m = buf + i - RUST_X64_MOV_REX_IMM32_LEN;
					if (m[0] == RUST_X64_REX_EXT_B &&
						m[1] >= RUST_X64_OP_MOV_IMM32_MIN &&
						m[1] <= RUST_X64_OP_MOV_IMM32_MAX) {
						int lr = RUST_X64_REG_R8 + (m[1] - RUST_X64_OP_MOV_IMM32_MIN);
						if (x64_is_str_reg_pair(ptr_reg, lr)) {
							ut32 imm = rz_read_le32(m + 2);
							if (imm >= RUST_MIN_CODE_STR_LEN && imm <= RUST_MAX_STRING_SIZE &&
								register_rust_string(ctx, target, imm, lea_pc, true, true)) {
								continue;
							}
						}
					}
				}
				if (i >= RUST_X64_MOV_IMM32_LEN &&
					!(i >= RUST_X64_MOV_REX_IMM32_LEN &&
						(buf[i - RUST_X64_MOV_REX_IMM32_LEN] & RUST_X64_REX_PREFIX_MASK) == RUST_X64_REX_PREFIX_VAL)) {
					const ut8 *m = buf + i - RUST_X64_MOV_IMM32_LEN;
					if (m[0] >= RUST_X64_OP_MOV_IMM32_MIN &&
						m[0] <= RUST_X64_OP_MOV_IMM32_MAX) {
						int lr = m[0] - RUST_X64_OP_MOV_IMM32_MIN;
						if (x64_is_str_reg_pair(ptr_reg, lr)) {
							ut32 imm = rz_read_le32(m + 1);
							if (imm >= RUST_MIN_CODE_STR_LEN && imm <= RUST_MAX_STRING_SIZE &&
								register_rust_string(ctx, target, imm, lea_pc, true, true)) {
								continue;
							}
						}
					}
				}
				if (i >= RUST_X64_MOV_R64_IMM32_LEN) {
					const ut8 *m = buf + i - RUST_X64_MOV_R64_IMM32_LEN;
					if ((m[0] == RUST_X64_REX_W || m[0] == RUST_X64_REX_WB) &&
						m[1] == RUST_X64_OP_MOV_RM_IMM32 &&
						(m[2] & RUST_X64_MODRM_IMM_REG_MASK) == RUST_X64_MODRM_REG_MODE) {
						int lr = x64_modrm_rm(m[0], m[2]);
						if (x64_is_str_reg_pair(ptr_reg, lr)) {
							st32 simm = (st32)rz_read_le32(m + 3);
							if (simm >= RUST_MIN_CODE_STR_LEN && simm <= RUST_MAX_STRING_SIZE &&
								register_rust_string(ctx, target, (ut64)simm, lea_pc, true, true)) {
								continue;
							}
						}
					}
				}
				if (i >= RUST_X64_PUSH_POP_REX_LEN) {
					const ut8 *m = buf + i - RUST_X64_PUSH_POP_REX_LEN;
					if (m[0] == RUST_X64_OP_PUSH_IMM8 && (st8)m[1] >= RUST_MIN_CODE_STR_LEN &&
						m[2] == RUST_X64_REX_EXT_B &&
						m[3] >= RUST_X64_OP_POP_MIN &&
						m[3] <= RUST_X64_OP_POP_MAX) {
						int lr = RUST_X64_REG_R8 + (m[3] - RUST_X64_OP_POP_MIN);
						if (x64_is_str_reg_pair(ptr_reg, lr) &&
							register_rust_string(ctx, target, (ut64)(st8)m[1], lea_pc, true, true)) {
							continue;
						}
					}
				}
				if (i >= RUST_X64_PUSH_POP_MIN_LEN &&
					!(i >= RUST_X64_PUSH_POP_REX_LEN &&
						buf[i - RUST_X64_PUSH_POP_REX_LEN] == RUST_X64_OP_PUSH_IMM8 &&
						buf[i - RUST_X64_PUSH_POP_REX_LEN + 2] == RUST_X64_REX_EXT_B)) {
					const ut8 *m = buf + i - RUST_X64_PUSH_POP_MIN_LEN;
					if (m[0] == RUST_X64_OP_PUSH_IMM8 && (st8)m[1] >= RUST_MIN_CODE_STR_LEN &&
						m[2] >= RUST_X64_OP_POP_MIN &&
						m[2] <= RUST_X64_OP_POP_MAX) {
						int lr = m[2] - RUST_X64_OP_POP_MIN;
						if (x64_is_str_reg_pair(ptr_reg, lr) &&
							register_rust_string(ctx, target, (ut64)(st8)m[1], lea_pc, true, true)) {
							continue;
						}
					}
				}

				// Decode up to 4 subsequent instructions within 32 bytes for len or stack pair
				size_t pos = i + RUST_X64_LEA_RIP_LEN;
				size_t win_end = RZ_MIN(avail, pos + RUST_X64_FOLLOW_WIN_BYTES);
				ut32 before_code_strs = ctx->info->code_strings_recovered;
				for (int step = 0; step < RUST_X64_FOLLOW_MAX_STEPS && pos < win_end &&
					ctx->info->code_strings_recovered == before_code_strs &&
					x64_tracks_target_ptr(regs, slots, target);
					step++) {
					size_t dec_sz = scan_x64_insn_window(ctx, read_va + pos, buf + pos,
						win_end - pos, regs, slots);
					if (dec_sz > 0) {
						pos += dec_sz;
						continue;
					}
					RzAnalysisOp aop = { 0 };
					rz_analysis_op_init(&aop);
					int sz = rz_analysis_op(ctx->core->analysis, &aop, read_va + pos,
						buf + pos, (int)RZ_MIN(win_end - pos, (size_t)RUST_X64_MAX_INSN),
						RZ_ANALYSIS_OP_MASK_BASIC);
					rz_analysis_op_fini(&aop);
					if (sz <= 0) {
						break;
					}
					pos += (size_t)sz;
				}
			}
			if (avail >= r->end - read_va || scan_end <= prefix) {
				break;
			}
			cur += (scan_end - prefix);
		}
	}
	free(buf);
}

static void scan_arm64_code(RustRecoverCtx *ctx) {
	RzVector /*<RustMemRange>*/ covered;
	rz_vector_init(&covered, sizeof(RustMemRange), NULL, NULL);
	RBTree *bb_tree = rz_analysis_get_bb_tree(ctx->core->analysis);
	ut8 *bb_buf = NULL;
	ut32 bb_cap = 0;
	if (bb_tree && *bb_tree) {
		RBIter iter;
		RzAnalysisBlock *bb;
		rz_rbtree_foreach ((*bb_tree), iter, bb, RzAnalysisBlock, _rb) {
			if (rz_interrupt_is_breaked(ctx->core->intr)) {
				break;
			}
			if (bb->size < RUST_ARM64_MIN_BLOCK_SIZE || bb->size > RUST_MAX_BB_SIZE) {
				continue;
			}
			if (bb->size > bb_cap) {
				ut8 *nb = realloc(bb_buf, bb->size);
				if (!nb) {
					free(bb_buf);
					rz_vector_fini(&covered);
					return;
				}
				bb_buf = nb;
				bb_cap = bb->size;
			}
			int nr = rz_io_nread_at(ctx->core->io, bb->addr, bb_buf, (int)bb->size);
			if (nr < RUST_ARM64_MIN_BLOCK_SIZE || (!ctx->core->io->ff && (ut64)nr != bb->size)) {
				continue;
			}
			append_covered_range(&covered, bb->addr, (ut64)nr);
			scan_arm64_block(ctx, bb->addr, bb_buf, (size_t)nr);
		}
	}
	free(bb_buf);

	RzVector /*<RustMemRange>*/ uncovered;
	rz_vector_init(&uncovered, sizeof(RustMemRange), NULL, NULL);
	build_uncovered_exec_ranges(&ctx->exec_ranges, &covered, &uncovered);
	rz_vector_fini(&covered);

	if (!rz_vector_empty(&uncovered)) {
		ut8 *buf = malloc(RUST_SCAN_CHUNK_SZ);
		if (!buf) {
			rz_vector_fini(&uncovered);
			return;
		}
		RustMemRange *r;
		rz_vector_foreach (&uncovered, r) {
			if (rz_interrupt_is_breaked(ctx->core->intr)) {
				break;
			}
			ut64 rem = r->start % RUST_ARM64_INSN_SIZE;
			if (rem != 0 && UT64_ADD_OVFCHK(r->start, RUST_ARM64_INSN_SIZE - rem)) {
				continue;
			}
			ut64 cur = rem ? r->start + (RUST_ARM64_INSN_SIZE - rem) : r->start;
			while (cur < r->end) {
				if (rz_interrupt_is_breaked(ctx->core->intr)) {
					break;
				}
				size_t want = (size_t)RZ_MIN(r->end - cur, (ut64)RUST_SCAN_CHUNK_SZ);
				int nr = rz_io_nread_at(ctx->core->io, cur, buf, (int)want);
				if (nr < RUST_ARM64_MIN_BLOCK_SIZE) {
					break;
				}
				scan_arm64_block(ctx, cur, buf, (size_t)nr);
				ut64 aligned = ((ut64)nr) & ~(ut64)(RUST_ARM64_INSN_SIZE - 1);
				if (aligned >= r->end - cur) {
					break;
				}
				ut64 step = aligned > RUST_ARM64_SCAN_OVERLAP ? aligned - RUST_ARM64_SCAN_OVERLAP : aligned;
				if (!step) {
					break;
				}
				cur += step;
			}
		}
		free(buf);
	}
	rz_vector_fini(&uncovered);
}

typedef struct {
	const char *name;
	int idx;
} RustX64RegAlias;

static const RustX64RegAlias rust_x64_reg_aliases[] = {
	{ "rax", RUST_X64_REG_RAX },
	{ "eax", RUST_X64_REG_RAX },
	{ "ax", RUST_X64_REG_RAX },
	{ "al", RUST_X64_REG_RAX },
	{ "ah", RUST_X64_REG_RAX },
	{ "rcx", RUST_X64_REG_RCX },
	{ "ecx", RUST_X64_REG_RCX },
	{ "cx", RUST_X64_REG_RCX },
	{ "cl", RUST_X64_REG_RCX },
	{ "ch", RUST_X64_REG_RCX },
	{ "rdx", RUST_X64_REG_RDX },
	{ "edx", RUST_X64_REG_RDX },
	{ "dx", RUST_X64_REG_RDX },
	{ "dl", RUST_X64_REG_RDX },
	{ "dh", RUST_X64_REG_RDX },
	{ "rbx", RUST_X64_REG_RBX },
	{ "ebx", RUST_X64_REG_RBX },
	{ "bx", RUST_X64_REG_RBX },
	{ "bl", RUST_X64_REG_RBX },
	{ "bh", RUST_X64_REG_RBX },
	{ "rsp", RUST_X64_REG_RSP },
	{ "esp", RUST_X64_REG_RSP },
	{ "sp", RUST_X64_REG_RSP },
	{ "spl", RUST_X64_REG_RSP },
	{ "rbp", RUST_X64_REG_RBP },
	{ "ebp", RUST_X64_REG_RBP },
	{ "bp", RUST_X64_REG_RBP },
	{ "bpl", RUST_X64_REG_RBP },
	{ "rsi", RUST_X64_REG_RSI },
	{ "esi", RUST_X64_REG_RSI },
	{ "si", RUST_X64_REG_RSI },
	{ "sil", RUST_X64_REG_RSI },
	{ "rdi", RUST_X64_REG_RDI },
	{ "edi", RUST_X64_REG_RDI },
	{ "di", RUST_X64_REG_RDI },
	{ "dil", RUST_X64_REG_RDI },
	{ "r8", RUST_X64_REG_R8 },
	{ "r8d", RUST_X64_REG_R8 },
	{ "r8w", RUST_X64_REG_R8 },
	{ "r8b", RUST_X64_REG_R8 },
	{ "r9", RUST_X64_REG_R9 },
	{ "r9d", RUST_X64_REG_R9 },
	{ "r9w", RUST_X64_REG_R9 },
	{ "r9b", RUST_X64_REG_R9 },
	{ "r10", RUST_X64_REG_R10 },
	{ "r10d", RUST_X64_REG_R10 },
	{ "r10w", RUST_X64_REG_R10 },
	{ "r10b", RUST_X64_REG_R10 },
	{ "r11", RUST_X64_REG_R11 },
	{ "r11d", RUST_X64_REG_R11 },
	{ "r11w", RUST_X64_REG_R11 },
	{ "r11b", RUST_X64_REG_R11 },
	{ "r12", RUST_X64_REG_R12 },
	{ "r12d", RUST_X64_REG_R12 },
	{ "r12w", RUST_X64_REG_R12 },
	{ "r12b", RUST_X64_REG_R12 },
	{ "r13", RUST_X64_REG_R13 },
	{ "r13d", RUST_X64_REG_R13 },
	{ "r13w", RUST_X64_REG_R13 },
	{ "r13b", RUST_X64_REG_R13 },
	{ "r14", RUST_X64_REG_R14 },
	{ "r14d", RUST_X64_REG_R14 },
	{ "r14w", RUST_X64_REG_R14 },
	{ "r14b", RUST_X64_REG_R14 },
	{ "r15", RUST_X64_REG_R15 },
	{ "r15d", RUST_X64_REG_R15 },
	{ "r15w", RUST_X64_REG_R15 },
	{ "r15b", RUST_X64_REG_R15 },
};

/**
 * \brief Maps an x86-64 general-purpose register alias name to its 0..15 index, or -1.
 */
static int x64_reg_name_to_idx(const char *name) {
	if (RZ_STR_ISEMPTY(name)) {
		return -1;
	}
	for (size_t i = 0; i < RZ_ARRAY_SIZE(rust_x64_reg_aliases); i++) {
		if (RZ_STR_EQ(name, rust_x64_reg_aliases[i].name)) {
			return rust_x64_reg_aliases[i].idx;
		}
	}
	return -1;
}

static inline bool x64_is_arg0_reg(int reg, bool is_pe) {
	return is_pe ? reg == RUST_X64_REG_RCX
		     : (reg == RUST_X64_REG_RDI || reg == RUST_X64_REG_RCX);
}

static void x64_clear_wrapper_reg(int reg, ut64 reg_text[RUST_X64_NUM_REGS],
	ut64 *cand_rcx, ut64 *cand_rdi, int *arg0_stack_reg, int *vtable_reg) {
	if (reg < 0 || reg >= RUST_X64_NUM_REGS) {
		return;
	}
	reg_text[reg] = UT64_MAX;
	if (reg == RUST_X64_REG_RCX) {
		*cand_rcx = UT64_MAX;
	} else if (reg == RUST_X64_REG_RDI) {
		*cand_rdi = UT64_MAX;
	}
	if (*arg0_stack_reg == reg) {
		*arg0_stack_reg = -1;
	}
	if (*vtable_reg == reg) {
		*vtable_reg = -1;
	}
}

static void x64_reset_wrapper_regs(ut64 reg_text[RUST_X64_NUM_REGS],
	ut64 *cand_rcx, ut64 *cand_rdi, int *arg0_stack_reg, int *vtable_reg) {
	for (size_t i = 0; i < RUST_X64_NUM_REGS; i++) {
		reg_text[i] = UT64_MAX;
	}
	*cand_rcx = UT64_MAX;
	*cand_rdi = UT64_MAX;
	*arg0_stack_reg = -1;
	*vtable_reg = -1;
}

static bool inspect_x64_lang_start_wrapper(RustRecoverCtx *ctx, ut64 wrapper_va,
	ut64 *user_main_out, ut64 *lang_start_out) {
	if (!range_contains(&ctx->exec_ranges, wrapper_va, RUST_WRAPPER_MIN_BYTES)) {
		return false;
	}
	ut8 code[RUST_WRAPPER_READ_BYTES] = { 0 };
	int nr = rz_io_nread_at(ctx->core->io, wrapper_va, code, sizeof(code));
	if (nr < RUST_WRAPPER_MIN_BYTES) {
		return false;
	}
	ut64 reg_text[RUST_X64_NUM_REGS];
	ut64 cand_rcx = UT64_MAX;
	ut64 cand_rdi = UT64_MAX;
	ut64 stack_fn_va = UT64_MAX;
	bool stack_fn_is_rbp = false;
	st64 stack_fn_disp = 0;
	int arg0_stack_reg = -1;
	bool arg0_stack_is_rbp = false;
	st64 arg0_stack_disp = 0;
	int vtable_reg = -1;
	x64_reset_wrapper_regs(reg_text, &cand_rcx, &cand_rdi, &arg0_stack_reg, &vtable_reg);
	ut64 user_main = UT64_MAX;
	ut64 call_target = UT64_MAX;
	ut32 calls = 0;
	ut32 calls_after_arg = 0;
	for (size_t off = 0; off < (size_t)nr;) {
		ut64 pc = wrapper_va + off;
		bool handled = false;
		// LEA r64, [rip + disp32]
		if (x64_is_lea_rip(code + off, (size_t)nr - off)) {
			handled = true;
			int reg = x64_modrm_reg(code[off], code[off + 2]);
			ut64 t = pc + RUST_X64_LEA_RIP_LEN + (st64)(st32)rz_read_le32(code + off + 3);
			x64_clear_wrapper_reg(reg, reg_text, &cand_rcx, &cand_rdi,
				&arg0_stack_reg, &vtable_reg);
			if (range_contains(&ctx->exec_ranges, t, 1)) {
				reg_text[reg] = t;
				if (reg == RUST_X64_REG_RCX) {
					cand_rcx = t;
				} else if (reg == RUST_X64_REG_RDI) {
					cand_rdi = t;
				}
			} else if (range_contains(&ctx->data_ranges, t, 1)) {
				// Inlined lang_start_internal passes trait vtable in rdx (Win64) or rsi (SysV)
				if ((ctx->is_pe && reg == RUST_X64_REG_RDX) ||
					(!ctx->is_pe && (reg == RUST_X64_REG_RSI || reg == RUST_X64_REG_RDX))) {
					vtable_reg = reg;
				}
			}
		} else if (off + RUST_X64_MOV_REG_MIN_LEN <= (size_t)nr &&
			(code[off] == RUST_X64_REX_W || code[off] == RUST_X64_REX_WB ||
				code[off] == RUST_X64_REX_WR || code[off] == RUST_X64_REX_WRB) &&
			(code[off + 1] == RUST_X64_OP_MOV_RM_R || code[off + 1] == RUST_X64_OP_MOV_R_RM) &&
			(code[off + 2] & RUST_X64_MODRM_REG_MODE) == RUST_X64_MODRM_REG_MODE) {
			handled = true;
			// MOV r64, r64: propagate text ptr or record MOV rdi/rcx, rsp for [rsp+0] fat pointer
			int r_reg = x64_modrm_reg(code[off], code[off + 2]);
			int r_rm = x64_modrm_rm(code[off], code[off + 2]);
			int src_reg = code[off + 1] == RUST_X64_OP_MOV_RM_R ? r_reg : r_rm;
			int dst_reg = code[off + 1] == RUST_X64_OP_MOV_RM_R ? r_rm : r_reg;
			if (src_reg == RUST_X64_REG_RSP && x64_is_arg0_reg(dst_reg, ctx->is_pe)) {
				x64_clear_wrapper_reg(dst_reg, reg_text, &cand_rcx, &cand_rdi,
					&arg0_stack_reg, &vtable_reg);
				arg0_stack_reg = dst_reg;
				arg0_stack_is_rbp = false;
				arg0_stack_disp = 0;
			} else {
				ut64 src_val = reg_text[src_reg];
				x64_clear_wrapper_reg(dst_reg, reg_text, &cand_rcx, &cand_rdi,
					&arg0_stack_reg, &vtable_reg);
				reg_text[dst_reg] = src_val;
				if (dst_reg == RUST_X64_REG_RCX) {
					cand_rcx = src_val;
				} else if (dst_reg == RUST_X64_REG_RDI) {
					cand_rdi = src_val;
				}
			}
		} else if (off + RUST_X64_MOV_MEM_MIN_LEN <= (size_t)nr &&
			(code[off] == RUST_X64_REX_W || code[off] == RUST_X64_REX_WR) &&
			code[off + 1] == RUST_X64_OP_MOV_RM_R) {
			handled = true;
			// MOV [rsp/rbp + disp], r64 (storing user_main pointer for fat pointer arg)
			int src_reg = x64_modrm_reg(code[off], code[off + 2]);
			bool is_rbp = false;
			st64 disp = 0;
			size_t after = 0;
			if (decode_x64_stack_modrm(code, (size_t)nr, off + 2, &is_rbp, &disp, &after)) {
				if (reg_text[src_reg] != UT64_MAX) {
					stack_fn_va = reg_text[src_reg];
					stack_fn_is_rbp = is_rbp;
					stack_fn_disp = disp;
				} else if (stack_fn_va != UT64_MAX && is_rbp == stack_fn_is_rbp && disp == stack_fn_disp) {
					stack_fn_va = UT64_MAX;
				}
			}
		} else if (off + RUST_X64_MOV_MEM_MIN_LEN <= (size_t)nr &&
			(code[off] == RUST_X64_REX_W || code[off] == RUST_X64_REX_WR) &&
			code[off + 1] == RUST_X64_OP_LEA) {
			handled = true;
			// LEA rcx/rdi, [rsp/rbp + disp] for stack fat pointer arg
			int dst_reg = x64_modrm_reg(code[off], code[off + 2]);
			bool is_rbp = false;
			st64 disp = 0;
			size_t after = 0;
			x64_clear_wrapper_reg(dst_reg, reg_text, &cand_rcx, &cand_rdi,
				&arg0_stack_reg, &vtable_reg);
			if (x64_is_arg0_reg(dst_reg, ctx->is_pe) &&
				decode_x64_stack_modrm(code, (size_t)nr, off + 2, &is_rbp, &disp, &after)) {
				arg0_stack_reg = dst_reg;
				arg0_stack_is_rbp = is_rbp;
				arg0_stack_disp = disp;
			}
		}
		// Direct CALL/JMP rel32, short JMP rel8, or RIP-relative GOT indirect CALL/JMP [rip + disp32]
		ut64 t = UT64_MAX;
		bool is_call_or_jmp = false;
		bool is_tail = false;
		if (!handled) {
			if (off + RUST_X64_CALL_REL32_LEN <= (size_t)nr &&
				(code[off] == RUST_X64_OP_CALL_REL32 || code[off] == RUST_X64_OP_JMP_REL32)) {
				t = pc + RUST_X64_CALL_REL32_LEN + (st64)(st32)rz_read_le32(code + off + 1);
				is_call_or_jmp = true;
				is_tail = code[off] == RUST_X64_OP_JMP_REL32;
			} else if (off + RUST_X64_JMP_REL8_LEN <= (size_t)nr && code[off] == RUST_X64_OP_JMP_REL8) {
				t = pc + RUST_X64_JMP_REL8_LEN + (st64)(st8)code[off + 1];
				is_call_or_jmp = true;
				is_tail = true;
			} else if (off + RUST_X64_CALL_RIP_LEN <= (size_t)nr && code[off] == RUST_X64_OP_GRP5 &&
				(code[off + 1] == RUST_X64_MODRM_CALL_RIP || code[off + 1] == RUST_X64_MODRM_JMP_RIP)) {
				ut64 got_va = pc + RUST_X64_CALL_RIP_LEN +
					(st64)(st32)rz_read_le32(code + off + RUST_X64_CALL_RIP_DISP_OFF);
				ut8 ptr_buf[sizeof(ut64)];
				if (rz_io_nread_at(ctx->core->io, got_va, ptr_buf, sizeof(ptr_buf)) == sizeof(ptr_buf)) {
					t = rz_read_le64(ptr_buf);
				}
				is_call_or_jmp = true;
				is_tail = code[off + 1] == RUST_X64_MODRM_JMP_RIP;
			}
		}
		if (is_call_or_jmp) {
			calls++;
			if (t != UT64_MAX && range_contains(&ctx->exec_ranges, t, 1)) {
				ut64 cand_main = ctx->is_pe ? cand_rcx : (cand_rdi != UT64_MAX ? cand_rdi : cand_rcx);
				if (cand_main == UT64_MAX && arg0_stack_reg >= 0 && stack_fn_va != UT64_MAX &&
					arg0_stack_is_rbp == stack_fn_is_rbp && arg0_stack_disp == stack_fn_disp &&
					vtable_reg != -1) {
					cand_main = stack_fn_va;
				}
				if (cand_main != UT64_MAX) {
					calls_after_arg++;
					if (calls_after_arg == 1) {
						user_main = cand_main;
						call_target = t;
					}
				}
			}
			if (is_tail) {
				break;
			}
			x64_reset_wrapper_regs(reg_text, &cand_rcx, &cand_rdi, &arg0_stack_reg, &vtable_reg);
		}
		if (code[off] == RUST_X64_OP_RET || code[off] == RUST_X64_OP_RET_IMM16) {
			break;
		}
		RzAnalysisOp aop = { 0 };
		rz_analysis_op_init(&aop);
		int sz = rz_analysis_op(ctx->core->analysis, &aop, pc, code + off,
			(int)RZ_MIN((size_t)nr - off, (size_t)RUST_X64_MAX_INSN),
			RZ_ANALYSIS_OP_MASK_BASIC | RZ_ANALYSIS_OP_MASK_VAL);
		if (!handled && !is_call_or_jmp) {
			ut32 base_type = aop.type & RZ_ANALYSIS_OP_TYPE_MASK;
			switch (base_type) {
			case RZ_ANALYSIS_OP_TYPE_UJMP:
			case RZ_ANALYSIS_OP_TYPE_IJMP:
			case RZ_ANALYSIS_OP_TYPE_MJMP:
			case RZ_ANALYSIS_OP_TYPE_RET:
			case RZ_ANALYSIS_OP_TYPE_TRAP:
				rz_analysis_op_fini(&aop);
				sz = 0;
				break;
			case RZ_ANALYSIS_OP_TYPE_UCALL:
			case RZ_ANALYSIS_OP_TYPE_ICALL:
				calls++;
				// fallthrough
			case RZ_ANALYSIS_OP_TYPE_CJMP:
				x64_reset_wrapper_regs(reg_text, &cand_rcx, &cand_rdi, &arg0_stack_reg, &vtable_reg);
				break;
			case RZ_ANALYSIS_OP_TYPE_PUSH:
			case RZ_ANALYSIS_OP_TYPE_POP:
				if (stack_fn_va != UT64_MAX && !stack_fn_is_rbp) {
					stack_fn_va = UT64_MAX;
				}
				if (arg0_stack_reg >= 0 && !arg0_stack_is_rbp) {
					arg0_stack_reg = -1;
				}
				if (base_type == RZ_ANALYSIS_OP_TYPE_POP && aop.dst &&
					aop.dst->type == RZ_ANALYSIS_VAL_REG && aop.dst->reg && aop.dst->reg->name) {
					x64_clear_wrapper_reg(x64_reg_name_to_idx(aop.dst->reg->name),
						reg_text, &cand_rcx, &cand_rdi, &arg0_stack_reg, &vtable_reg);
				}
				break;
			case RZ_ANALYSIS_OP_TYPE_CMP:
				break;
			default:
				if (aop.dst && aop.dst->type == RZ_ANALYSIS_VAL_REG &&
					aop.dst->reg && aop.dst->reg->name) {
					int dst_idx = x64_reg_name_to_idx(aop.dst->reg->name);
					if (dst_idx >= 0) {
						x64_clear_wrapper_reg(dst_idx, reg_text, &cand_rcx, &cand_rdi,
							&arg0_stack_reg, &vtable_reg);
						if (dst_idx == RUST_X64_REG_RSP) {
							if (stack_fn_va != UT64_MAX && !stack_fn_is_rbp) {
								stack_fn_va = UT64_MAX;
							}
							if (arg0_stack_reg >= 0 && !arg0_stack_is_rbp) {
								arg0_stack_reg = -1;
							}
						}
					}
					if (base_type == RZ_ANALYSIS_OP_TYPE_XCHG &&
						aop.src[0] && aop.src[0]->type == RZ_ANALYSIS_VAL_REG &&
						aop.src[0]->reg && aop.src[0]->reg->name) {
						x64_clear_wrapper_reg(x64_reg_name_to_idx(aop.src[0]->reg->name),
							reg_text, &cand_rcx, &cand_rdi, &arg0_stack_reg, &vtable_reg);
					}
				} else if (aop.dst && aop.dst->type == RZ_ANALYSIS_VAL_MEM &&
					aop.dst->reg && aop.dst->reg->name && stack_fn_va != UT64_MAX) {
					bool mem_is_rbp = RZ_STR_EQ(aop.dst->reg->name, "rbp");
					bool mem_is_rsp = RZ_STR_EQ(aop.dst->reg->name, "rsp");
					if (((mem_is_rbp && stack_fn_is_rbp) || (mem_is_rsp && !stack_fn_is_rbp)) &&
						aop.dst->delta == stack_fn_disp) {
						stack_fn_va = UT64_MAX;
					}
				}
				break;
			}
			if (sz == 0) {
				break;
			}
		}
		rz_analysis_op_fini(&aop);
		if (sz <= 0) {
			break;
		}
		off += (size_t)sz;
	}
	if (calls > RUST_WRAPPER_MAX_CALLS || calls_after_arg != 1 ||
		user_main == UT64_MAX || call_target == UT64_MAX ||
		user_main == wrapper_va || user_main == call_target) {
		return false;
	}
	*user_main_out = user_main;
	*lang_start_out = call_target;
	return true;
}

static void arm64_clear_wrapper_reg(ut32 reg, bool reg_has_page[RUST_ARM64_NUM_REGS],
	ut64 reg_text[RUST_ARM64_NUM_REGS], bool *arg0_is_sp, bool *has_vtable_arg1) {
	if (reg >= RUST_ARM64_ZR_REG) {
		return;
	}
	reg_has_page[reg] = false;
	reg_text[reg] = UT64_MAX;
	if (reg == RUST_ARM64_REG_X0) {
		*arg0_is_sp = false;
	} else if (reg == RUST_ARM64_REG_X1) {
		*has_vtable_arg1 = false;
	}
}

static void arm64_reset_wrapper_regs(bool reg_has_page[RUST_ARM64_NUM_REGS],
	ut64 reg_text[RUST_ARM64_NUM_REGS], bool *arg0_is_sp, bool *has_vtable_arg1) {
	for (size_t i = 0; i < RUST_ARM64_NUM_REGS; i++) {
		reg_text[i] = UT64_MAX;
	}
	memset(reg_has_page, 0, sizeof(bool) * RUST_ARM64_NUM_REGS);
	*arg0_is_sp = false;
	*has_vtable_arg1 = false;
}

static bool inspect_arm64_lang_start_wrapper(RustRecoverCtx *ctx, ut64 wrapper_va,
	ut64 *user_main_out, ut64 *lang_start_out) {
	if (!range_contains(&ctx->exec_ranges, wrapper_va, RUST_WRAPPER_MIN_BYTES)) {
		return false;
	}
	ut8 code[RUST_WRAPPER_READ_BYTES] = { 0 };
	int nr = rz_io_nread_at(ctx->core->io, wrapper_va, code, sizeof(code));
	if (nr < RUST_WRAPPER_MIN_BYTES) {
		return false;
	}
	ut64 reg_page[RUST_ARM64_NUM_REGS] = { 0 };
	bool reg_has_page[RUST_ARM64_NUM_REGS] = { 0 };
	ut64 reg_text[RUST_ARM64_NUM_REGS];
	ut64 stack_fn_va = UT64_MAX;
	ut64 stack_fn_disp = 0;
	bool arg0_is_sp = false;
	ut64 arg0_sp_disp = 0;
	bool has_vtable_arg1 = false;
	arm64_reset_wrapper_regs(reg_has_page, reg_text, &arg0_is_sp, &has_vtable_arg1);
	ut64 user_main = UT64_MAX;
	ut64 call_target = UT64_MAX;
	ut32 calls = 0;
	ut32 calls_after_arg = 0;
	for (size_t off = 0; off + RUST_ARM64_INSN_SIZE <= (size_t)nr; off += RUST_ARM64_INSN_SIZE) {
		ut64 pc = wrapper_va + off;
		ut32 insn = rz_read_le32(code + off);
		ut32 rd = insn & RUST_ARM64_REG_MASK;
		if ((insn & RUST_ARM64_PC_REL_MASK) == RUST_ARM64_ADRP_OP) {
			// ADRP Xd, page
			if (rd < RUST_ARM64_ZR_REG) {
				st64 imm21 = arm64_decode_imm21(insn);
				arm64_clear_wrapper_reg(rd, reg_has_page, reg_text, &arg0_is_sp, &has_vtable_arg1);
				reg_page[rd] = (pc & RUST_ARM64_PAGE_MASK) + ((ut64)imm21 << RUST_ARM64_PAGE_SHIFT);
				reg_has_page[rd] = true;
			}
		} else if ((insn & RUST_ARM64_PC_REL_MASK) == RUST_ARM64_ADR_OP) {
			// ADR Xd, label
			if (rd < RUST_ARM64_ZR_REG) {
				st64 imm21 = arm64_decode_imm21(insn);
				ut64 t = pc + (ut64)imm21;
				arm64_clear_wrapper_reg(rd, reg_has_page, reg_text, &arg0_is_sp, &has_vtable_arg1);
				if (range_contains(&ctx->exec_ranges, t, 1)) {
					reg_text[rd] = t;
				} else if (rd == RUST_ARM64_REG_X1 && range_contains(&ctx->data_ranges, t, 1)) {
					has_vtable_arg1 = true;
				}
			}
		} else if ((insn & RUST_ARM64_ADD_IMM_MASK) == RUST_ARM64_ADD_IMM_OP) {
			// ADD Xd, Xn, #imm12 (either page+offset or sp+disp)
			ut32 rn = (insn >> RUST_ARM64_RN_SHIFT) & RUST_ARM64_REG_MASK;
			ut64 imm12 = (insn >> RUST_ARM64_IMM12_SHIFT) & RUST_ARM64_IMM12_MASK;
			if (insn & RUST_ARM64_ADD_SH_BIT) {
				imm12 <<= RUST_ARM64_PAGE_SHIFT;
			}
			if (rd < RUST_ARM64_ZR_REG) {
				if (rn == RUST_ARM64_ZR_REG && rd == RUST_ARM64_REG_X0) {
					arm64_clear_wrapper_reg(rd, reg_has_page, reg_text, &arg0_is_sp, &has_vtable_arg1);
					arg0_is_sp = true;
					arg0_sp_disp = imm12;
				} else if (rn < RUST_ARM64_ZR_REG && reg_has_page[rn]) {
					ut64 t = reg_page[rn] + imm12;
					arm64_clear_wrapper_reg(rd, reg_has_page, reg_text, &arg0_is_sp, &has_vtable_arg1);
					if (range_contains(&ctx->exec_ranges, t, 1)) {
						reg_text[rd] = t;
					} else if (rd == RUST_ARM64_REG_X1 && range_contains(&ctx->data_ranges, t, 1)) {
						has_vtable_arg1 = true;
					}
				} else {
					arm64_clear_wrapper_reg(rd, reg_has_page, reg_text, &arg0_is_sp, &has_vtable_arg1);
				}
			} else {
				stack_fn_va = UT64_MAX;
				arg0_is_sp = false;
			}
		} else if ((insn & RUST_ARM64_MOV_REG_MASK) == RUST_ARM64_MOV_REG_OP) {
			// MOV Xd, Xm (ORR Xd, XZR, Xm)
			if (rd < RUST_ARM64_ZR_REG) {
				ut32 rm = (insn >> RUST_ARM64_RM_SHIFT) & RUST_ARM64_REG_MASK;
				ut64 src_val = rm < RUST_ARM64_ZR_REG ? reg_text[rm] : UT64_MAX;
				arm64_clear_wrapper_reg(rd, reg_has_page, reg_text, &arg0_is_sp, &has_vtable_arg1);
				reg_text[rd] = src_val;
			}
		} else if ((insn & RUST_ARM64_STR_SP_MASK) == RUST_ARM64_STR_SP_OP) {
			// STR Xt, [sp, #uimm12*8]
			ut64 disp = ((insn >> RUST_ARM64_IMM12_SHIFT) & RUST_ARM64_IMM12_MASK) * RUST_ARM64_STR_SCALE;
			if (rd < RUST_ARM64_ZR_REG && reg_text[rd] != UT64_MAX) {
				stack_fn_va = reg_text[rd];
				stack_fn_disp = disp;
			} else if (stack_fn_va != UT64_MAX && disp == stack_fn_disp) {
				stack_fn_va = UT64_MAX;
			}
		} else if ((insn & RUST_ARM64_BRANCH_MASK) == RUST_ARM64_BRANCH_OP) {
			st64 imm26 = rz_bits_sign_ext64(insn & RUST_ARM64_IMM26_MASK, RUST_ARM64_IMM26_BITS);
			ut64 t = pc + ((ut64)imm26 << RUST_ARM64_BRANCH_SHIFT);
			calls++;
			if (range_contains(&ctx->exec_ranges, t, 1)) {
				ut64 cand_main = reg_text[RUST_ARM64_REG_X0];
				if (cand_main == UT64_MAX && arg0_is_sp && stack_fn_va != UT64_MAX &&
					arg0_sp_disp == stack_fn_disp && has_vtable_arg1) {
					cand_main = stack_fn_va;
				}
				if (cand_main != UT64_MAX) {
					calls_after_arg++;
					if (calls_after_arg == 1) {
						user_main = cand_main;
						call_target = t;
					}
				}
			}
			if ((insn & RUST_ARM64_BL_BIT) == 0) {
				break;
			}
			arm64_reset_wrapper_regs(reg_has_page, reg_text, &arg0_is_sp, &has_vtable_arg1);
		} else if (insn == RUST_ARM64_RET_INSN || insn == RUST_ARM64_RETAA_INSN ||
			insn == RUST_ARM64_RETAB_INSN) {
			break;
		} else if ((insn & RUST_ARM64_BR_REG_MASK) == RUST_ARM64_BR_REG_OP) {
			if ((insn & RUST_ARM64_BR_LINK_BIT) == 0) {
				break;
			}
			calls++;
			arm64_reset_wrapper_regs(reg_has_page, reg_text, &arg0_is_sp, &has_vtable_arg1);
		} else if ((insn & RUST_ARM64_BCOND_MASK) == RUST_ARM64_BCOND_OP ||
			(insn & RUST_ARM64_CBZ_MASK) == RUST_ARM64_CBZ_OP ||
			(insn & RUST_ARM64_TBZ_MASK) == RUST_ARM64_TBZ_OP) {
			arm64_reset_wrapper_regs(reg_has_page, reg_text, &arg0_is_sp, &has_vtable_arg1);
		} else if ((insn & RUST_ARM64_LDP_GPR_MASK) == RUST_ARM64_LDP_GPR_OP) {
			ut32 rt2 = (insn >> RUST_ARM64_RT2_SHIFT) & RUST_ARM64_REG_MASK;
			arm64_clear_wrapper_reg(rd, reg_has_page, reg_text, &arg0_is_sp, &has_vtable_arg1);
			arm64_clear_wrapper_reg(rt2, reg_has_page, reg_text, &arg0_is_sp, &has_vtable_arg1);
		} else if ((insn & RUST_ARM64_DP_IMM_MASK) == RUST_ARM64_DP_IMM_OP ||
			(insn & RUST_ARM64_DP_REG_MASK) == RUST_ARM64_DP_REG_OP ||
			((insn & RUST_ARM64_LDR_GPR_MASK) == RUST_ARM64_LDR_GPR_OP &&
				(insn & RUST_ARM64_LDR_OPC_MASK) != 0 &&
				(insn & RUST_ARM64_PRFM_MASK) != RUST_ARM64_PRFM_OP) ||
			((insn & RUST_ARM64_LDR_LIT_MASK) == RUST_ARM64_LDR_LIT_OP &&
				(insn & RUST_ARM64_PRFM_LIT_MASK) != RUST_ARM64_PRFM_LIT_MASK) ||
			(insn & RUST_ARM64_LDXR_GPR_MASK) == RUST_ARM64_LDXR_GPR_OP) {
			if (rd < RUST_ARM64_ZR_REG) {
				arm64_clear_wrapper_reg(rd, reg_has_page, reg_text, &arg0_is_sp, &has_vtable_arg1);
			} else if ((insn & RUST_ARM64_DP_IMM_MASK) == RUST_ARM64_DP_IMM_OP &&
				(insn & RUST_ARM64_DP_IMM_S_BIT) == 0) {
				stack_fn_va = UT64_MAX;
				arg0_is_sp = false;
			}
		}
	}
	if (calls > RUST_WRAPPER_MAX_CALLS || calls_after_arg != 1 ||
		user_main == UT64_MAX || call_target == UT64_MAX ||
		user_main == wrapper_va || user_main == call_target) {
		return false;
	}
	*user_main_out = user_main;
	*lang_start_out = call_target;
	return true;
}

static bool has_rust_binary_evidence(RustRecoverCtx *ctx) {
	const char *bin_lang = rz_config_get(ctx->core->config, "bin.lang");
	if (bin_lang && rz_str_startswith(bin_lang, "rust")) {
		return true;
	}
	if (!rz_pvector_empty(ctx->info->panic_locs)) {
		return true;
	}
	if (RZ_BIN_LANGUAGE_MASK(ctx->obj->lang) == RZ_BIN_LANGUAGE_RUST) {
		return true;
	}
	RzBin *bin = rz_core_get_bin(ctx->core);
	RzBinFile *bf = bin ? rz_bin_cur(bin) : NULL;
	if (bf && RZ_BIN_LANGUAGE_MASK(rz_bin_language_detect(bf)) == RZ_BIN_LANGUAGE_RUST) {
		return true;
	}
	return false;
}

static void recover_rust_main(RustRecoverCtx *ctx) {
	const char *asm_arch = rz_config_get_string(ctx->core->config, "asm.arch");
	if (RZ_STR_ISEMPTY(asm_arch) || ctx->bits != 64 || !has_rust_binary_evidence(ctx)) {
		return;
	}

	ut64 main_va = UT64_MAX;
	const RzBinAddr *bin_main = rz_bin_object_get_special_symbol(ctx->obj, RZ_BIN_SPECIAL_SYMBOL_MAIN);
	if (bin_main && bin_main->vaddr != UT64_MAX) {
		main_va = rz_bin_object_addr_with_base(ctx->obj, bin_main->vaddr);
	}
	if (main_va == UT64_MAX) {
		RzFlagItem *fi = rz_flag_get(ctx->core->flags, "main");
		if (!fi) {
			fi = rz_flag_get(ctx->core->flags, "sym.main");
		}
		if (fi) {
			main_va = fi->offset;
		}
	}
	if (main_va == UT64_MAX) {
		return;
	}

	ut64 user_main = UT64_MAX;
	ut64 lang_start = UT64_MAX;
	bool found = false;
	if (RZ_STR_EQ(asm_arch, "x86")) {
		found = inspect_x64_lang_start_wrapper(ctx, main_va, &user_main, &lang_start);
	} else if (RZ_STR_EQ(asm_arch, "arm")) {
		found = inspect_arm64_lang_start_wrapper(ctx, main_va, &user_main, &lang_start);
	}
	if (!found) {
		return;
	}

	ctx->info->main_addr = user_main;
	ctx->info->lang_start_addr = lang_start;
	rz_flag_space_push(ctx->core->flags, RZ_FLAGS_FS_SYMBOLS);
	if (!rz_flag_get(ctx->core->flags, "sym.rust.main")) {
		rz_flag_set(ctx->core->flags, "sym.rust.main", user_main, 1);
	}
	if (!rz_flag_get(ctx->core->flags, "sym.rust.lang_start")) {
		rz_flag_set(ctx->core->flags, "sym.rust.lang_start", lang_start, 1);
	}
	rz_flag_space_pop(ctx->core->flags);
}

static void recover_rust_code_strings(RustRecoverCtx *ctx) {
	const char *asm_arch = rz_config_get_string(ctx->core->config, "asm.arch");
	if (RZ_STR_ISEMPTY(asm_arch) || ctx->bits != 64) {
		return;
	}
	if (RZ_STR_EQ(asm_arch, "x86")) {
		RzVector /*<RustMemRange>*/ covered;
		rz_vector_init(&covered, sizeof(RustMemRange), NULL, NULL);
		scan_x64_analyzed_fcns(ctx, &covered);
		RzVector /*<RustMemRange>*/ uncovered;
		rz_vector_init(&uncovered, sizeof(RustMemRange), NULL, NULL);
		build_uncovered_exec_ranges(&ctx->exec_ranges, &covered, &uncovered);
		rz_vector_fini(&covered);
		if (!rz_vector_empty(&uncovered)) {
			scan_x64_exec_sections_fast(ctx, &uncovered);
		}
		rz_vector_fini(&uncovered);
	} else if (RZ_STR_EQ(asm_arch, "arm")) {
		scan_arm64_code(ctx);
	}
}

/**
 * \brief Frees an \ref RzCoreRustInfo structure and all owned collections.
 * \param info Structure to free (NULL-safe)
 */
RZ_API void rz_core_rust_info_free(RZ_NULLABLE RzCoreRustInfo *info) {
	if (!info) {
		return;
	}
	rz_pvector_free(info->panic_locs);
	rz_pvector_free(info->crates);
	rz_pvector_free(info->user_files);
	rz_pvector_free(info->source_files);
	free(info);
}

/**
 * \brief Recovers Rust `&str` literals, `core::panic::Location` entries, Cargo crates,
 *        user `.rs` source files, and user `main` via `std::rt::lang_start`.
 *
 * \param core RzCore pointer
 * \return Owned \ref RzCoreRustInfo summary, or NULL on error
 */
RZ_API RZ_OWN RzCoreRustInfo *rz_core_analysis_recover_rust_metadata(RZ_NONNULL RzCore *core) {
	rz_return_val_if_fail(core && core->io && core->analysis && core->rasm, NULL);
	RzBin *bin = rz_core_get_bin(core);
	rz_return_val_if_fail(bin, NULL);

	RzBinObject *obj = rz_bin_cur_object(bin);
	if (!obj) {
		return NULL;
	}

	RzCoreRustInfo *info = RZ_NEW0(RzCoreRustInfo);
	if (!info) {
		return NULL;
	}
	info->main_addr = UT64_MAX;
	info->lang_start_addr = UT64_MAX;
	info->panic_locs = rz_pvector_new((RzPVectorFree)rust_panic_loc_free);
	info->crates = rz_pvector_new(free);
	info->user_files = rz_pvector_new(free);
	info->source_files = rz_pvector_new(free);
	if (!info->panic_locs || !info->crates || !info->user_files || !info->source_files) {
		rz_core_rust_info_free(info);
		return NULL;
	}

	RustRecoverCtx ctx = { 0 };
	ctx.core = core;
	ctx.obj = obj;
	ctx.info = info;
	ctx.bits = rz_analysis_get_address_bits(core->analysis);
	ctx.word_size = ctx.bits / 8;
	ctx.big_endian = rz_asm_is_big_endian_set(core->rasm);
	ctx.is_pe = obj->info && obj->info->rclass && RZ_STR_EQ(obj->info->rclass, "pe");
	ctx.pe_baddr = ctx.is_pe ? rz_bin_get_baddr(bin) : UT64_MAX;
	rz_vector_init(&ctx.data_ranges, sizeof(RustMemRange), NULL, NULL);
	rz_vector_init(&ctx.exec_ranges, sizeof(RustMemRange), NULL, NULL);
	ctx.seen_strings = rz_set_u_new();
	ctx.seen_loc_xrefs = rz_set_u_new();
	ctx.seen_crates = rz_set_s_new(HT_STR_DUP);
	ctx.seen_user_files = rz_set_s_new(HT_STR_DUP);
	ctx.seen_source_files = rz_set_s_new(HT_STR_DUP);
	ctx.loc_by_addr = ht_up_new(NULL, NULL);

	if (!ctx.seen_strings || !ctx.seen_loc_xrefs ||
		!ctx.seen_crates || !ctx.seen_user_files || !ctx.seen_source_files ||
		!ctx.loc_by_addr) {
		rz_core_rust_info_free(info);
		info = NULL;
		goto cleanup;
	}
	if (ctx.bits != 32 && ctx.bits != 64) {
		goto cleanup;
	}

	collect_memory_ranges(&ctx);
	if (rz_vector_empty(&ctx.data_ranges) && rz_vector_empty(&ctx.exec_ranges)) {
		goto cleanup;
	}
	ctx.has_relocs = !rz_vector_empty(&ctx.data_ranges) && detect_data_relocs(&ctx);

	rz_interrupt_break_push(core->intr, NULL, NULL);
	if (!rz_vector_empty(&ctx.data_ranges)) {
		recover_rust_panic_locations_and_data_strings(&ctx);
		if (!rz_interrupt_is_breaked(core->intr)) {
			recover_rust_code_strings(&ctx);
		}
	}
	if (!rz_interrupt_is_breaked(core->intr)) {
		recover_rust_main(&ctx);
	}
	rz_interrupt_break_pop(core->intr);

	rz_pvector_sort(info->crates, (RzPVectorComparator)compare_str_ptr, NULL);
	rz_pvector_sort(info->user_files, (RzPVectorComparator)compare_str_ptr, NULL);
	rz_pvector_sort(info->source_files, (RzPVectorComparator)compare_str_ptr, NULL);

cleanup:
	rz_vector_fini(&ctx.data_ranges);
	rz_vector_fini(&ctx.exec_ranges);
	rz_set_u_free(ctx.seen_strings);
	rz_set_u_free(ctx.seen_loc_xrefs);
	rz_set_s_free(ctx.seen_crates);
	rz_set_s_free(ctx.seen_user_files);
	rz_set_s_free(ctx.seen_source_files);
	ht_up_free(ctx.loc_by_addr);
	free(ctx.raw_buf);
	free(ctx.flag_buf);
	return info;
}

/**
 * \brief Recovers Rust strings and metadata and returns the number of registered strings.
 * \param core RzCore pointer
 * \return Number of recovered Rust strings
 */
RZ_API ut32 rz_core_analysis_resolve_rust_strings(RZ_NONNULL RzCore *core) {
	rz_return_val_if_fail(core && rz_core_get_bin(core) && core->io && core->analysis && core->rasm, 0);
	RzCoreRustInfo *info = rz_core_analysis_recover_rust_metadata(core);
	if (!info) {
		return 0;
	}
	ut32 count = info->strings_recovered;
	rz_core_rust_info_free(info);
	return count;
}
