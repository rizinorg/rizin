// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file
 * \brief Bounded RzIL abstract-evaluation CFG repair for obfuscated control flow
 */

#include "analysis_private.h"
#include <limits.h>
#include <rz_il/rz_il_abstract.h>
#include <rz_types_overflow.h>
#include <rz_util/rz_structured_data.h>
#include <string.h>

#define CFG_REPAIR_MAX_INSN_BYTES 32
#define CFG_REPAIR_DEFAULT_WINDOW 32
#define CFG_REPAIR_MAX_WINDOW     256

#define PE32_LOAD_CFG_GUARD_CF_CHECK_OFF    0x48
#define PE32_LOAD_CFG_GUARD_CF_DISPATCH_OFF 0x4c
#define PE64_LOAD_CFG_GUARD_CF_CHECK_OFF    0x70
#define PE64_LOAD_CFG_GUARD_CF_DISPATCH_OFF 0x78

static bool cfg_repair_is_dynamic_reloc_section(const char *name) {
	if (!name) {
		return false;
	}
	return RZ_STR_EQ(name, ".got") || RZ_STR_EQ(name, ".got.plt") ||
		RZ_STR_EQ(name, ".plt.got") || RZ_STR_EQ(name, ".idata") ||
		RZ_STR_EQ(name, ".dynamic") || rz_str_startswith(name, ".data.rel.ro") ||
		rz_str_endswith(name, ".__got") || rz_str_endswith(name, ".__auth_got") ||
		rz_str_endswith(name, ".__auth_ptr") || rz_str_endswith(name, ".__nl_symbol_ptr") ||
		rz_str_endswith(name, ".__la_symbol_ptr") || rz_str_endswith(name, ".__got.plt") ||
		(strstr(name, "__DATA_CONST.") &&
			(rz_str_endswith(name, ".__const") || rz_str_endswith(name, ".__auth_const")));
}

static bool cfg_repair_ranges_overlap(ut64 a_start, ut64 a_len, ut64 b_start, ut64 b_len) {
	if (a_len == 0 || b_len == 0 || UT64_ADD_OVFCHK(a_start, a_len) || UT64_ADD_OVFCHK(b_start, b_len)) {
		return false;
	}
	return a_start < b_start + b_len && b_start < a_start + a_len;
}

static bool cfg_repair_obj_has_sections(RZ_NONNULL RzBinObject *obj) {
	if (!obj->sections) {
		return false;
	}
	void **it;
	rz_pvector_foreach (obj->sections, it) {
		RzBinSection *sec = *it;
		if (sec && !sec->is_segment && sec->vsize > 0) {
			return true;
		}
	}
	return false;
}

static bool cfg_repair_obj_has_segments(RZ_NONNULL RzBinObject *obj) {
	if (!obj->sections) {
		return false;
	}
	void **it;
	rz_pvector_foreach (obj->sections, it) {
		RzBinSection *sec = *it;
		if (sec && sec->is_segment && sec->vsize > 0) {
			return true;
		}
	}
	return false;
}

static bool cfg_repair_reloc_is_noop(RZ_NONNULL const RzBinReloc *r) {
	return r->print_name && RZ_STR_EQ(r->print_name, "IMAGE_REL_BASED_ABSOLUTE");
}

static bool cfg_repair_reloc_storage_overlaps(RZ_NONNULL RzBinRelocStorage *storage, ut64 qaddr, size_t len, ut64 default_width) {
	if (!storage->relocs || storage->relocs_count == 0 || len == 0 || UT64_ADD_OVFCHK(qaddr, len)) {
		return false;
	}
	/* Binary search first reloc with vaddr >= qaddr */
	size_t lo = 0;
	size_t hi = storage->relocs_count;
	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2;
		if (storage->relocs[mid]->vaddr < qaddr) {
			lo = mid + 1;
		} else {
			hi = mid;
		}
	}
	/* Check preceding relocs whose width extends past qaddr */
	for (size_t j = lo; j > 0; j--) {
		RzBinReloc *r = storage->relocs[j - 1];
		if (!r || qaddr - r->vaddr >= 16) {
			break;
		}
		if (cfg_repair_reloc_is_noop(r)) {
			continue;
		}
		ut64 rbytes = rz_bin_reloc_size(r) / 8;
		if (rbytes == 0) {
			rbytes = default_width;
		}
		if (cfg_repair_ranges_overlap(qaddr, len, r->vaddr, rbytes)) {
			return true;
		}
	}
	/* Check relocs starting inside [qaddr, qaddr + len) */
	ut64 qend = qaddr + len;
	for (size_t j = lo; j < storage->relocs_count; j++) {
		RzBinReloc *r = storage->relocs[j];
		if (!r) {
			continue;
		}
		if (r->vaddr >= qend) {
			break;
		}
		if (!cfg_repair_reloc_is_noop(r)) {
			return true;
		}
	}
	return false;
}

typedef struct {
	int depth;
	bool in_pe;
	bool is_pe64;
	int dir_kind; /* 0=none, 1=IAT, 2=LOAD_CONFIG */
	const char *last_key;
	ut64 iat_rva;
	ut64 iat_size;
	ut64 lc_rva;
	ut64 lc_size;
} CfgRepairPeDirCtx;

static void pe_dir_iter_new(RZ_NULLABLE void *user, RzStructuredDataBlock block, size_t n_elems) {
	(void)block;
	(void)n_elems;
	CfgRepairPeDirCtx *ctx = user;
	ctx->depth++;
	if (ctx->depth == 2 && ctx->last_key) {
		if (RZ_STR_EQ(ctx->last_key, "pe64")) {
			ctx->in_pe = true;
			ctx->is_pe64 = true;
		} else if (RZ_STR_EQ(ctx->last_key, "pe")) {
			ctx->in_pe = true;
			ctx->is_pe64 = false;
		}
	} else if (ctx->depth == 3 && ctx->in_pe && ctx->last_key) {
		if (RZ_STR_EQ(ctx->last_key, "IMAGE_DIRECTORY_ENTRY_IAT")) {
			ctx->dir_kind = 1;
		} else if (RZ_STR_EQ(ctx->last_key, "IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG")) {
			ctx->dir_kind = 2;
		}
	}
	ctx->last_key = NULL;
}

static void pe_dir_iter_end(RZ_NULLABLE void *user) {
	CfgRepairPeDirCtx *ctx = user;
	if (ctx->depth == 3) {
		ctx->dir_kind = 0;
	} else if (ctx->depth == 2) {
		ctx->in_pe = false;
	}
	if (ctx->depth > 0) {
		ctx->depth--;
	}
	ctx->last_key = NULL;
}

static void pe_dir_iter_key(RZ_NULLABLE void *user, RZ_NONNULL const char *key) {
	CfgRepairPeDirCtx *ctx = user;
	ctx->last_key = key;
}

static void pe_dir_iter_unsigned(RZ_NULLABLE void *user, ut64 n, bool hex) {
	(void)hex;
	CfgRepairPeDirCtx *ctx = user;
	if (ctx->depth == 3 && ctx->dir_kind != 0 && ctx->last_key) {
		if (ctx->dir_kind == 1) {
			if (RZ_STR_EQ(ctx->last_key, "VirtualAddress")) {
				ctx->iat_rva = n;
			} else if (RZ_STR_EQ(ctx->last_key, "Size")) {
				ctx->iat_size = n;
			}
		} else if (ctx->dir_kind == 2) {
			if (RZ_STR_EQ(ctx->last_key, "VirtualAddress")) {
				ctx->lc_rva = n;
			} else if (RZ_STR_EQ(ctx->last_key, "Size")) {
				ctx->lc_size = n;
			}
		}
	}
	ctx->last_key = NULL;
}

static void pe_dir_iter_signed(RZ_NULLABLE void *user, st64 n) {
	(void)n;
	((CfgRepairPeDirCtx *)user)->last_key = NULL;
}

static void pe_dir_iter_double(RZ_NULLABLE void *user, double d) {
	(void)d;
	((CfgRepairPeDirCtx *)user)->last_key = NULL;
}

static void pe_dir_iter_bool(RZ_NULLABLE void *user, bool b) {
	(void)b;
	((CfgRepairPeDirCtx *)user)->last_key = NULL;
}

static void pe_dir_iter_string(RZ_NULLABLE void *user, RZ_NONNULL const char *v) {
	(void)v;
	((CfgRepairPeDirCtx *)user)->last_key = NULL;
}

static void pe_dir_iter_null(RZ_NULLABLE void *user) {
	((CfgRepairPeDirCtx *)user)->last_key = NULL;
}

static bool cfg_repair_is_pe_guard_symbol(RZ_NULLABLE const char *name) {
	if (!name) {
		return false;
	}
	return strstr(name, "guard_dispatch_icall") != NULL ||
		strstr(name, "guard_check_icall") != NULL;
}

static bool cfg_repair_overlaps_dynamic_slot(RZ_NONNULL RzAnalysis *analysis, RZ_NONNULL RzBinObject *obj, ut64 addr, size_t len) {
	ut64 ptr_sz = analysis->bits > 0 ? (ut64)(analysis->bits / 8) : 8;
	if (ptr_sz == 0) {
		ptr_sz = 8;
	}
	bool is_pe = obj->plugin && obj->plugin->name &&
		(RZ_STR_EQ(obj->plugin->name, "pe") || RZ_STR_EQ(obj->plugin->name, "pe64"));
	ut64 pe_base = obj->opts.baseaddr != UT64_MAX ? obj->opts.baseaddr : obj->baddr_shift;

	if (obj->relocs) {
		ut64 unshifted = addr - obj->baddr_shift;
		if (cfg_repair_reloc_storage_overlaps(obj->relocs, unshifted, len, ptr_sz)) {
			return true;
		}
		if (is_pe && addr >= pe_base) {
			ut64 rva = addr - pe_base;
			if (cfg_repair_reloc_storage_overlaps(obj->relocs, rva, len, ptr_sz)) {
				return true;
			}
		}
	}

	if (obj->symbols) {
		void **it;
		rz_pvector_foreach (obj->symbols, it) {
			RzBinSymbol *sym = *it;
			if (!sym || (!sym->is_imported && !cfg_repair_is_pe_guard_symbol(sym->name))) {
				continue;
			}
			ut64 sym_va = rz_bin_object_addr_with_base(obj, sym->vaddr);
			ut64 sym_sz = sym->size > 0 ? sym->size : ptr_sz;
			if (cfg_repair_ranges_overlap(addr, len, sym_va, sym_sz)) {
				return true;
			}
		}
	}

	if (obj->structured_data) {
		CfgRepairPeDirCtx ctx = { 0 };
		static const RzStructuredDataIterator iter = {
			.new_struct = pe_dir_iter_new,
			.end_struct = pe_dir_iter_end,
			.key = pe_dir_iter_key,
			.val_unsigned = pe_dir_iter_unsigned,
			.val_signed = pe_dir_iter_signed,
			.val_double = pe_dir_iter_double,
			.val_bool = pe_dir_iter_bool,
			.val_string = pe_dir_iter_string,
			.val_null = pe_dir_iter_null,
		};
		rz_structured_data_iterate(obj->structured_data, &iter, &ctx);
		if (ctx.iat_rva > 0 && ctx.iat_size > 0 && !UT64_ADD_OVFCHK(pe_base, ctx.iat_rva)) {
			if (cfg_repair_ranges_overlap(addr, len, pe_base + ctx.iat_rva, ctx.iat_size)) {
				return true;
			}
		}
		if (ctx.lc_rva > 0 && analysis->iob.read_at && !UT64_ADD_OVFCHK(pe_base, ctx.lc_rva)) {
			ut64 lc_va = pe_base + ctx.lc_rva;
			ut64 slot_sz = ctx.is_pe64 ? 8 : 4;
			ut64 offs[2] = {
				ctx.is_pe64 ? PE64_LOAD_CFG_GUARD_CF_CHECK_OFF : PE32_LOAD_CFG_GUARD_CF_CHECK_OFF,
				ctx.is_pe64 ? PE64_LOAD_CFG_GUARD_CF_DISPATCH_OFF : PE32_LOAD_CFG_GUARD_CF_DISPATCH_OFF,
			};
			for (size_t k = 0; k < RZ_ARRAY_SIZE(offs); k++) {
				if (ctx.lc_size < offs[k] + slot_sz || UT64_ADD_OVFCHK(lc_va, offs[k])) {
					continue;
				}
				ut8 raw[8] = { 0 };
				if (!analysis->iob.read_at(analysis->iob.io, lc_va + offs[k], raw, (int)slot_sz)) {
					continue;
				}
				ut64 guard_ptr = slot_sz == 8 ? rz_read_le64(raw) : (ut64)rz_read_le32(raw);
				if (guard_ptr == 0) {
					continue;
				}
				ut64 slot_va = rz_bin_object_addr_with_base(obj, guard_ptr);
				if (cfg_repair_ranges_overlap(addr, len, slot_va, slot_sz)) {
					return true;
				}
			}
		}
	}

	return false;
}

static bool cfg_repair_read_ro(ut64 addr, RZ_OUT RZ_NONNULL ut8 *buf, size_t len, RZ_NULLABLE void *user) {
	RzAnalysis *analysis = user;
	if (!analysis || !analysis->iob.io || !analysis->iob.io->va || !analysis->iob.read_at ||
		len == 0 || len > INT_MAX || UT64_ADD_OVFCHK(addr, len)) {
		return false;
	}
	/* When a binary object is loaded, check section/segment permissions directly:
	 * file-backed IO maps opened read-only mask out RZ_PERM_W even for .data/.got.
	 */
	RzBinObject *obj = (analysis->binb.bin && analysis->binb.get_bin_object)
		? analysis->binb.get_bin_object(analysis->binb.bin)
		: NULL;
	bool checked_bin_region = false;
	if (obj) {
		if (cfg_repair_obj_has_sections(obj)) {
			RzBinSection *sec = analysis->binb.get_vsect_at
				? analysis->binb.get_vsect_at(analysis->binb.bin, addr)
				: rz_bin_get_section_at(obj, addr, true);
			if (!sec || !(sec->perm & RZ_PERM_R) || (sec->perm & RZ_PERM_W) ||
				cfg_repair_is_dynamic_reloc_section(sec->name)) {
				return false;
			}
			ut64 sec_vaddr = rz_bin_object_addr_with_base(obj, sec->vaddr);
			if (addr < sec_vaddr || (addr - sec_vaddr) > sec->vsize ||
				len > sec->vsize - (addr - sec_vaddr)) {
				return false;
			}
			checked_bin_region = true;
		} else if (cfg_repair_obj_has_segments(obj)) {
			RzBinSection *seg = rz_bin_get_segment_at(obj, addr, true);
			if (!seg || !(seg->perm & RZ_PERM_R) || (seg->perm & RZ_PERM_W)) {
				return false;
			}
			ut64 seg_vaddr = rz_bin_object_addr_with_base(obj, seg->vaddr);
			if (addr < seg_vaddr || (addr - seg_vaddr) > seg->vsize ||
				len > seg->vsize - (addr - seg_vaddr)) {
				return false;
			}
			checked_bin_region = true;
		}
		if (cfg_repair_overlaps_dynamic_slot(analysis, obj, addr, len)) {
			return false;
		}
	}
	if (!checked_bin_region) {
		if (!analysis->iob.map_get) {
			return false;
		}
		RzIOMap *map = analysis->iob.map_get(analysis->iob.io, addr);
		if (!map) {
			return false;
		}
		if (!(map->perm & RZ_PERM_R) || (map->perm & RZ_PERM_W)) {
			return false;
		}
		ut64 map_start = rz_io_map_get_from(map);
		ut64 map_size = rz_itv_size(map->itv);
		if (addr < map_start || (addr - map_start) > map_size || len > map_size - (addr - map_start)) {
			return false;
		}
	}
	memset(buf, 0, len);
	if (analysis->iob.nread_at) {
		return analysis->iob.nread_at(analysis->iob.io, addr, buf, (int)len) == (int)len;
	}
	return analysis->iob.read_at(analysis->iob.io, addr, buf, (int)len);
}

/**
 * \brief Check whether \p target is a valid mapped executable address.
 */
RZ_API bool rz_analysis_cfg_repair_is_valid_target(RZ_NONNULL RzAnalysis *analysis, ut64 target) {
	rz_return_val_if_fail(analysis, false);
	if (!analysis->iob.io || target == 0 || target == UT64_MAX) {
		return false;
	}
	if (analysis->iob.is_valid_offset && !analysis->iob.is_valid_offset(analysis->iob.io, target, 0)) {
		return false;
	}
	if (!analysis->iob.io->va) {
		return true;
	}
	if (analysis->iob.map_get) {
		RzIOMap *map = analysis->iob.map_get(analysis->iob.io, target);
		if (!map || !(map->perm & RZ_PERM_X)) {
			return false;
		}
	}
	RzBinObject *obj = (analysis->binb.bin && analysis->binb.get_bin_object)
		? analysis->binb.get_bin_object(analysis->binb.bin)
		: NULL;
	if (obj) {
		if (cfg_repair_obj_has_sections(obj)) {
			RzBinSection *sec = analysis->binb.get_vsect_at
				? analysis->binb.get_vsect_at(analysis->binb.bin, target)
				: rz_bin_get_section_at(obj, target, true);
			if (!sec || !(sec->perm & RZ_PERM_X)) {
				return false;
			}
		} else if (cfg_repair_obj_has_segments(obj)) {
			RzBinSection *seg = rz_bin_get_segment_at(obj, target, true);
			if (!seg || !(seg->perm & RZ_PERM_X)) {
				return false;
			}
		}
	}
	return true;
}

/**
 * \brief Return true if \p call_op is a local get-PC call targeting the immediately following instruction.
 */
RZ_API bool rz_analysis_cfg_repair_is_getpc_call(RZ_NONNULL RzAnalysis *analysis, RZ_NONNULL const RzAnalysisOp *call_op) {
	rz_return_val_if_fail(analysis && call_op, false);
	if (call_op->type != RZ_ANALYSIS_OP_TYPE_CALL || call_op->size <= 0) {
		return false;
	}
	if (UT64_ADD_OVFCHK(call_op->addr, (ut64)call_op->size)) {
		return false;
	}
	return call_op->jump == call_op->addr + (ut64)call_op->size;
}

static bool lift_insn_at(RzAnalysis *analysis, ut64 addr, RzAnalysisOp *op_out) {
	ut8 buf[CFG_REPAIR_MAX_INSN_BYTES] = { 0 };
	int nread = 0;
	if (analysis->iob.nread_at) {
		nread = analysis->iob.nread_at(analysis->iob.io, addr, buf, sizeof(buf));
	} else if (analysis->iob.read_at && analysis->iob.read_at(analysis->iob.io, addr, buf, sizeof(buf))) {
		nread = sizeof(buf);
	}
	if (nread <= 0) {
		return false;
	}
	rz_analysis_op_init(op_out);
	int sz = rz_analysis_op(analysis, op_out, addr, buf, nread, RZ_ANALYSIS_OP_MASK_BASIC | RZ_ANALYSIS_OP_MASK_IL);
	if (sz <= 0) {
		rz_analysis_op_fini(op_out);
		return false;
	}
	return true;
}

static bool try_eval_getpc_thunk(RzAnalysis *analysis, RzILAbsState *st, const RzAnalysisOp *call_op) {
	if (!call_op->il_op || call_op->size <= 0 ||
		UT64_ADD_OVFCHK(call_op->addr, (ut64)call_op->size) ||
		!rz_analysis_cfg_repair_is_valid_target(analysis, call_op->jump)) {
		return false;
	}
	RzAnalysisOp op1 = { 0 };
	RzAnalysisOp op2 = { 0 };
	bool ok = false;
	if (!lift_insn_at(analysis, call_op->jump, &op1) || !op1.il_op) {
		goto out;
	}
	ut32 t1 = op1.type & RZ_ANALYSIS_OP_TYPE_MASK;
	if (t1 != RZ_ANALYSIS_OP_TYPE_MOV && t1 != RZ_ANALYSIS_OP_TYPE_POP && t1 != RZ_ANALYSIS_OP_TYPE_LOAD) {
		goto out;
	}
	if (op1.size <= 0 || UT64_ADD_OVFCHK(op1.addr, (ut64)op1.size)) {
		goto out;
	}
	if (!lift_insn_at(analysis, op1.addr + (ut64)op1.size, &op2) || !op2.il_op) {
		goto out;
	}
	if ((op2.type & RZ_ANALYSIS_OP_TYPE_MASK) != RZ_ANALYSIS_OP_TYPE_RET) {
		goto out;
	}
	/* Evaluate call push + thunk mov/pop + thunk ret on state */
	RzILAbsStepResult step = { 0 };
	if (!rz_il_abs_state_eval_effect(st, call_op->il_op, &step) || step.unmodeled) {
		goto out;
	}
	if (!rz_il_abs_state_eval_effect(st, op1.il_op, &step) || step.unmodeled) {
		goto out;
	}
	if (!rz_il_abs_state_eval_effect(st, op2.il_op, &step) || step.unmodeled) {
		goto out;
	}
	if (step.has_jmp && step.jmp_is_const && step.jmp_target == call_op->addr + (ut64)call_op->size) {
		ok = true;
	}
out:
	rz_analysis_op_fini(&op1);
	rz_analysis_op_fini(&op2);
	return ok;
}

static RzILAbsState *new_seeded_state(RzAnalysis *analysis, ut32 pc_bits) {
	RzILAbsState *st = rz_il_abs_state_new(pc_bits, analysis->big_endian);
	if (!st) {
		return NULL;
	}
	if (analysis->reg) {
		const char *sp_name = rz_reg_get_name(analysis->reg, RZ_REG_NAME_SP);
		if (sp_name) {
			rz_il_abs_state_seed_sp(st, sp_name, pc_bits);
		}
	}
	/* In 32-bit flat x86 mode, x86 RzIL adds (ss << 4) to [esp] memory addresses. */
	if (pc_bits == 32 && analysis->cur && RZ_STR_EQ(analysis->cur->arch, "x86")) {
		RzILAbsVal seg0;
		rz_il_abs_val_init_const(&seg0, 16, 0);
		rz_il_abs_state_set_global(st, "ss", &seg0);
		rz_il_abs_state_set_global(st, "ds", &seg0);
		rz_il_abs_state_set_global(st, "es", &seg0);
		rz_il_abs_state_set_global(st, "cs", &seg0);
	}
	if (analysis->opt.deobf_ro_mem) {
		rz_il_abs_state_set_ro_mem(st, cfg_repair_read_ro, analysis);
	}
	return st;
}

/**
 * \brief Evaluate a bounded backward window of \p bb ending at \p term_op via RzIL abstract interpretation.
 *
 * Returns true if \p term_op was lifted and evaluated without internal errors.
 */
RZ_API bool rz_analysis_cfg_repair_eval_bb(RZ_NONNULL RzAnalysis *analysis,
	RZ_NONNULL const RzAnalysisBlock *bb, RZ_NONNULL const RzAnalysisOp *term_op,
	RZ_OUT RZ_NONNULL RzILAbsStepResult *res_out) {
	rz_return_val_if_fail(analysis && bb && term_op && res_out, false);
	memset(res_out, 0, sizeof(*res_out));
	if (!analysis->cur || !analysis->cur->il_config || !analysis->iob.io) {
		return false;
	}
	ut32 pc_bits = analysis->bits > 0 ? (ut32)analysis->bits : 64;
	ut32 max_win = analysis->opt.deobf_max_window ? analysis->opt.deobf_max_window : CFG_REPAIR_DEFAULT_WINDOW;
	if (max_win > CFG_REPAIR_MAX_WINDOW) {
		max_win = CFG_REPAIR_MAX_WINDOW;
	}

	RzILAbsState *st = new_seeded_state(analysis, pc_bits);
	if (!st) {
		return false;
	}

	/* bb->ninstr includes term_op (and any trailing delay-slot insn).
	 * Find term_op's index so we replay strictly preceding instructions [start_idx .. end_idx).
	 */
	int end_idx = bb->ninstr;
	for (int idx = bb->ninstr - 1; idx >= 0; idx--) {
		if (rz_analysis_block_get_op_addr((RzAnalysisBlock *)bb, idx) == term_op->addr) {
			end_idx = idx;
			break;
		}
	}
	int start_idx = end_idx > (int)max_win ? (end_idx - (int)max_win) : 0;

	for (int i = start_idx; i < end_idx; i++) {
		ut64 iaddr = rz_analysis_block_get_op_addr((RzAnalysisBlock *)bb, i);
		if (iaddr == UT64_MAX) {
			break;
		}
		RzAnalysisOp wop = { 0 };
		if (!lift_insn_at(analysis, iaddr, &wop)) {
			/* Unliftable instruction: conservatively reset state */
			rz_il_abs_state_free(st);
			st = new_seeded_state(analysis, pc_bits);
			if (!st) {
				return false;
			}
			continue;
		}
		ut32 wtype = wop.type & RZ_ANALYSIS_OP_TYPE_MASK;
		if (wtype == RZ_ANALYSIS_OP_TYPE_CALL) {
			if (rz_analysis_cfg_repair_is_getpc_call(analysis, &wop)) {
				RzILAbsStepResult wstep = { 0 };
				if (!wop.il_op || !rz_il_abs_state_eval_effect(st, wop.il_op, &wstep) || wstep.unmodeled) {
					rz_il_abs_state_free(st);
					st = new_seeded_state(analysis, pc_bits);
					rz_analysis_op_fini(&wop);
					if (!st) {
						return false;
					}
					continue;
				}
			} else if (!try_eval_getpc_thunk(analysis, st, &wop)) {
				/* Arbitrary callee clobbers registers and stack */
				rz_il_abs_state_free(st);
				st = new_seeded_state(analysis, pc_bits);
				rz_analysis_op_fini(&wop);
				if (!st) {
					return false;
				}
				continue;
			}
			rz_analysis_op_fini(&wop);
			continue;
		}
		if (wtype == RZ_ANALYSIS_OP_TYPE_UCALL || wtype == RZ_ANALYSIS_OP_TYPE_RCALL ||
			wtype == RZ_ANALYSIS_OP_TYPE_ICALL || wtype == RZ_ANALYSIS_OP_TYPE_IRCALL ||
			wtype == RZ_ANALYSIS_OP_TYPE_CCALL || wtype == RZ_ANALYSIS_OP_TYPE_UCCALL ||
			wtype == RZ_ANALYSIS_OP_TYPE_SWI || wtype == RZ_ANALYSIS_OP_TYPE_TRAP ||
			!wop.il_op ||
			(wop.il_op->code == RZ_IL_OP_EMPTY && wtype != RZ_ANALYSIS_OP_TYPE_NOP)) {
			/* Indirect calls, syscalls, and unlifted (empty-IL non-NOP) ops
			 * such as cpuid/setcc/rdtsc may clobber registers or flags. */
			rz_il_abs_state_free(st);
			st = new_seeded_state(analysis, pc_bits);
			rz_analysis_op_fini(&wop);
			if (!st) {
				return false;
			}
			continue;
		}
		if (wop.il_op) {
			RzILAbsStepResult wstep = { 0 };
			if (!rz_il_abs_state_eval_effect(st, wop.il_op, &wstep) || wstep.unmodeled) {
				rz_il_abs_state_free(st);
				st = new_seeded_state(analysis, pc_bits);
				rz_analysis_op_fini(&wop);
				if (!st) {
					return false;
				}
				continue;
			}
		}
		rz_analysis_op_fini(&wop);
	}

	bool ok = false;
	if (term_op->il_op) {
		ok = rz_il_abs_state_eval_effect(st, term_op->il_op, res_out);
	} else {
		RzAnalysisOp lifted = { 0 };
		if (lift_insn_at(analysis, term_op->addr, &lifted) && lifted.il_op) {
			ok = rz_il_abs_state_eval_effect(st, lifted.il_op, res_out);
		}
		rz_analysis_op_fini(&lifted);
	}

	rz_il_abs_state_free(st);
	return ok;
}

static bool il_effect_is_noop(RZ_NULLABLE const RzILOpEffect *eff) {
	return !eff || eff->code == RZ_IL_OP_NOP || eff->code == RZ_IL_OP_EMPTY;
}

static bool il_pure_is_side_effect_free_cond(RZ_NULLABLE const RzILOpPure *p, ut32 depth) {
	if (!p || depth > 16) {
		return false;
	}
	switch (p->code) {
	case RZ_IL_OP_B0:
	case RZ_IL_OP_B1:
	case RZ_IL_OP_BITV:
		return true;
	case RZ_IL_OP_VAR:
		return p->op.var.kind == RZ_IL_VAR_KIND_GLOBAL;
	case RZ_IL_OP_INV:
		return il_pure_is_side_effect_free_cond(p->op.boolinv.x, depth + 1);
	case RZ_IL_OP_AND:
	case RZ_IL_OP_OR:
	case RZ_IL_OP_XOR:
		return il_pure_is_side_effect_free_cond(p->op.binop_bool.x, depth + 1) &&
			il_pure_is_side_effect_free_cond(p->op.binop_bool.y, depth + 1);
	case RZ_IL_OP_MSB:
	case RZ_IL_OP_LSB:
	case RZ_IL_OP_IS_ZERO:
	case RZ_IL_OP_NEG:
	case RZ_IL_OP_LOGNOT:
		return il_pure_is_side_effect_free_cond(p->op.unop_bv.bv, depth + 1);
	case RZ_IL_OP_EQ:
	case RZ_IL_OP_ULE:
	case RZ_IL_OP_SLE:
	case RZ_IL_OP_ADD:
	case RZ_IL_OP_SUB:
	case RZ_IL_OP_LOGAND:
	case RZ_IL_OP_LOGOR:
	case RZ_IL_OP_LOGXOR:
		return il_pure_is_side_effect_free_cond(p->op.binop_bv.x, depth + 1) &&
			il_pure_is_side_effect_free_cond(p->op.binop_bv.y, depth + 1);
	case RZ_IL_OP_CAST:
		return il_pure_is_side_effect_free_cond(p->op.cast.fill, depth + 1) &&
			il_pure_is_side_effect_free_cond(p->op.cast.val, depth + 1);
	case RZ_IL_OP_SHIFTL:
	case RZ_IL_OP_SHIFTR:
		return il_pure_is_side_effect_free_cond(p->op.shift.fill_bit, depth + 1) &&
			il_pure_is_side_effect_free_cond(p->op.shift.x, depth + 1) &&
			il_pure_is_side_effect_free_cond(p->op.shift.y, depth + 1);
	case RZ_IL_OP_ITE:
		return il_pure_is_side_effect_free_cond(p->op.ite.condition, depth + 1) &&
			il_pure_is_side_effect_free_cond(p->op.ite.x, depth + 1) &&
			il_pure_is_side_effect_free_cond(p->op.ite.y, depth + 1);
	default:
		return false;
	}
}

static bool il_extract_pure_branch_jmp(RZ_NULLABLE const RzILOpEffect *eff,
	RZ_OUT RZ_NONNULL const RzILOpPure **cond_out, RZ_OUT RZ_NONNULL bool *jump_on_false_out) {
	if (!eff || eff->code != RZ_IL_OP_BRANCH || !eff->op.branch.condition) {
		return false;
	}
	const RzILOpEffect *t_eff = eff->op.branch.true_eff;
	const RzILOpEffect *f_eff = eff->op.branch.false_eff;
	if (t_eff && t_eff->code == RZ_IL_OP_JMP && il_effect_is_noop(f_eff)) {
		*jump_on_false_out = false;
	} else if (f_eff && f_eff->code == RZ_IL_OP_JMP && il_effect_is_noop(t_eff)) {
		*jump_on_false_out = true;
	} else {
		return false;
	}
	if (!il_pure_is_side_effect_free_cond(eff->op.branch.condition, 0)) {
		return false;
	}
	*cond_out = eff->op.branch.condition;
	return true;
}

static bool il_pure_is_complement(RZ_NULLABLE const RzILOpPure *a, RZ_NULLABLE const RzILOpPure *b, ut32 depth) {
	if (!a || !b || depth > 8) {
		return false;
	}
	if ((a->code == RZ_IL_OP_B0 && b->code == RZ_IL_OP_B1) ||
		(a->code == RZ_IL_OP_B1 && b->code == RZ_IL_OP_B0)) {
		return true;
	}
	if (a->code == RZ_IL_OP_INV && rz_il_op_pure_struct_eq(a->op.boolinv.x, b, 8)) {
		return true;
	}
	if (b->code == RZ_IL_OP_INV && rz_il_op_pure_struct_eq(b->op.boolinv.x, a, 8)) {
		return true;
	}
	/* De Morgan: !(X && Y) == (!X || !Y), e.g. x86 ja/jbe, jg/jle, ARM64 b.hi/b.ls */
	if (a->code == RZ_IL_OP_AND && b->code == RZ_IL_OP_OR) {
		return (il_pure_is_complement(a->op.booland.x, b->op.boolor.x, depth + 1) &&
			       il_pure_is_complement(a->op.booland.y, b->op.boolor.y, depth + 1)) ||
			(il_pure_is_complement(a->op.booland.x, b->op.boolor.y, depth + 1) &&
				il_pure_is_complement(a->op.booland.y, b->op.boolor.x, depth + 1));
	}
	if (a->code == RZ_IL_OP_OR && b->code == RZ_IL_OP_AND) {
		return il_pure_is_complement(b, a, depth + 1);
	}
	return false;
}

/**
 * \brief Decode and lift the terminating control-flow instruction of \p bb (honoring delay slots).
 */
RZ_API bool rz_analysis_cfg_repair_get_bb_term_op(RZ_NONNULL RzAnalysis *analysis,
	RZ_NONNULL const RzAnalysisBlock *bb, RZ_OUT RZ_NONNULL RzAnalysisOp *op_out) {
	rz_return_val_if_fail(analysis && bb && op_out, false);
	if (!bb->ninstr || !analysis->iob.io) {
		return false;
	}
	if (analysis->opt.delay && bb->ninstr >= 2) {
		ut64 prev_addr = rz_analysis_block_get_op_addr((RzAnalysisBlock *)bb, bb->ninstr - 2);
		if (prev_addr != UT64_MAX && lift_insn_at(analysis, prev_addr, op_out)) {
			ut32 pt = op_out->type & RZ_ANALYSIS_OP_TYPE_MASK;
			if (op_out->delay > 0 &&
				(pt == RZ_ANALYSIS_OP_TYPE_CJMP || pt == RZ_ANALYSIS_OP_TYPE_UJMP ||
					pt == RZ_ANALYSIS_OP_TYPE_JMP || pt == RZ_ANALYSIS_OP_TYPE_RET ||
					op_out->type == RZ_ANALYSIS_OP_TYPE_MJMP)) {
				return true;
			}
			rz_analysis_op_fini(op_out);
		}
	}
	ut64 last_addr = rz_analysis_block_get_op_addr((RzAnalysisBlock *)bb, bb->ninstr - 1);
	if (last_addr == UT64_MAX) {
		return false;
	}
	return lift_insn_at(analysis, last_addr, op_out);
}

/**
 * \brief Return true if two pure conditional-branch effects have logically complementary jump conditions.
 */
RZ_API bool rz_analysis_cfg_repair_are_complementary_branches(RZ_NULLABLE const RzILOpEffect *eff1,
	RZ_NULLABLE const RzILOpEffect *eff2) {
	const RzILOpPure *c1 = NULL;
	const RzILOpPure *c2 = NULL;
	bool inv1 = false;
	bool inv2 = false;
	if (!il_extract_pure_branch_jmp(eff1, &c1, &inv1) ||
		!il_extract_pure_branch_jmp(eff2, &c2, &inv2)) {
		return false;
	}
	if (inv1 != inv2) {
		return rz_il_op_pure_struct_eq(c1, c2, 8);
	}
	return il_pure_is_complement(c1, c2, 0);
}
