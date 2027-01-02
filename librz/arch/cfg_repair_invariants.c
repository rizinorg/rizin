// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file
 * \brief Function-invariant callee-saved register, stack-spill, and empty-IL SIMD classification for CFG repair
 */

#include "cfg_repair_private.h"
#include <string.h>

#define CFG_REPAIR_MAX_TAINTED_VARS 8

RZ_IPI RZ_OWN RZ_NULLABLE CfgRepairFcnInvariants *cfg_repair_invariants_new(void) {
	CfgRepairFcnInvariants *inv = RZ_NEW0(CfgRepairFcnInvariants);
	if (!inv) {
		return NULL;
	}
	inv->scanned_bbs = ht_up_new(NULL, NULL);
	if (!inv->scanned_bbs) {
		free(inv);
		return NULL;
	}
	return inv;
}

RZ_IPI void cfg_repair_invariants_reset(RZ_NULLABLE CfgRepairFcnInvariants *inv) {
	if (!inv) {
		return;
	}
	HtUP *scanned = inv->scanned_bbs;
	if (scanned) {
		ht_up_clear(scanned);
	}
	memset(inv, 0, sizeof(*inv));
	inv->scanned_bbs = scanned;
}

RZ_IPI void cfg_repair_invariants_free(RZ_NULLABLE CfgRepairFcnInvariants *inv) {
	if (!inv) {
		return;
	}
	ht_up_free(inv->scanned_bbs);
	free(inv);
}

RZ_IPI size_t cfg_repair_get_callee_saved_candidates(RZ_NONNULL const RzAnalysis *analysis,
	RZ_NULLABLE const RzAnalysisFunction *fcn, ut32 pc_bits,
	const char *out[CFG_REPAIR_MAX_INV_REGS]) {
	if (!analysis || !analysis->cur || !analysis->cur->arch) {
		return 0;
	}
	size_t n = 0;
	if (RZ_STR_EQ(analysis->cur->arch, "x86")) {
		if (pc_bits == 64) {
			out[n++] = "rbx";
			out[n++] = "rbp";
			out[n++] = "r12";
			out[n++] = "r13";
			out[n++] = "r14";
			out[n++] = "r15";
			bool is_win = false;
			if (fcn && fcn->cc && (RZ_STR_EQ(fcn->cc, "ms") || RZ_STR_EQ(fcn->cc, "win64"))) {
				is_win = true;
			} else if (fcn && fcn->cc && (RZ_STR_EQ(fcn->cc, "amd64") || RZ_STR_EQ(fcn->cc, "sysv"))) {
				is_win = false;
			} else if (analysis->binb.bin && analysis->binb.get_bin_object) {
				RzBinObject *obj = analysis->binb.get_bin_object(analysis->binb.bin);
				is_win = cfg_repair_is_pe_obj(obj);
			}
			if (is_win) {
				out[n++] = "rdi";
				out[n++] = "rsi";
			}
		} else if (pc_bits == 32) {
			out[n++] = "ebx";
			out[n++] = "ebp";
			out[n++] = "esi";
			out[n++] = "edi";
		}
	} else if (RZ_STR_EQ(analysis->cur->arch, "arm") && pc_bits == 64) {
		static const char *const arm64_cs[] = {
			"x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28"
		};
		for (size_t i = 0; i < RZ_ARRAY_SIZE(arm64_cs) && n < CFG_REPAIR_MAX_INV_REGS; i++) {
			out[n++] = arm64_cs[i];
		}
	}
	return n;
}

RZ_IPI void cfg_repair_save_callee_saved_consts(RZ_NONNULL const RzAnalysis *analysis,
	RZ_NULLABLE const RzAnalysisFunction *fcn, RZ_NONNULL const RzILAbsState *st,
	ut32 pc_bits, RZ_OUT RZ_NONNULL CfgRepairFcnInvariants *saved_out) {
	memset(saved_out, 0, sizeof(*saved_out));
	if (!st) {
		return;
	}
	const char *cands[CFG_REPAIR_MAX_INV_REGS];
	size_t ncands = cfg_repair_get_callee_saved_candidates(analysis, fcn, pc_bits, cands);
	for (size_t i = 0; i < ncands && saved_out->count < CFG_REPAIR_MAX_INV_REGS; i++) {
		const RzILAbsVal *v = rz_il_abs_state_get_global(st, cands[i]);
		ut64 c = 0;
		if (v && rz_il_abs_val_is_const_u64(v, &c)) {
			CfgRepairConstReg *dst = &saved_out->regs[saved_out->count++];
			rz_str_ncpy(dst->name, cands[i], sizeof(dst->name));
			dst->val = c;
			dst->width = v->width;
		}
	}
}

RZ_IPI bool cfg_repair_seed_invariants_into_state(RZ_NONNULL const RzAnalysis *analysis,
	RZ_NONNULL RzILAbsState *st, ut32 pc_bits, RZ_NULLABLE const CfgRepairFcnInvariants *inv) {
	if (!st || !inv) {
		return true;
	}
	for (size_t i = 0; i < inv->count; i++) {
		RzILAbsVal v;
		rz_il_abs_val_init_const(&v, inv->regs[i].width, inv->regs[i].val);
		if (!rz_il_abs_state_set_global(st, inv->regs[i].name, &v)) {
			return false;
		}
	}
	const char *sp_name = (analysis && analysis->reg) ? rz_reg_get_name(analysis->reg, RZ_REG_NAME_SP) : NULL;
	if (inv->has_fp && inv->fp_name[0] && sp_name) {
		const RzILAbsVal *spv = rz_il_abs_state_get_global(st, sp_name);
		if (spv && spv->kind == RZ_IL_ABS_STACK_OFF &&
			!ST64_ADD_OVFCHK(spv->data.stack_delta, inv->fp_rel_sp_delta)) {
			RzILAbsVal fpv;
			rz_il_abs_val_init_stack_off(&fpv, pc_bits, spv->data.stack_delta + inv->fp_rel_sp_delta);
			if (!rz_il_abs_state_set_global(st, inv->fp_name, &fpv)) {
				return false;
			}
		}
	}
	if (inv->slot_count > 0 && sp_name) {
		for (size_t i = 0; i < inv->slot_count; i++) {
			const CfgRepairConstStackSlot *slot = &inv->slots[i];
			RzILOpPure *sp_var = rz_il_op_new_var(sp_name, RZ_IL_VAR_KIND_GLOBAL);
			RzILOpPure *off_bv = rz_il_op_new_bitv_from_ut64(pc_bits, (ut64)slot->rel_sp_delta);
			RzILOpPure *val_bv = rz_il_op_new_bitv_from_ut64(slot->width, slot->val);
			if (!sp_var || !off_bv || !val_bv) {
				rz_il_op_pure_free(sp_var);
				rz_il_op_pure_free(off_bv);
				rz_il_op_pure_free(val_bv);
				return false;
			}
			RzILOpPure *addr_expr = rz_il_op_new_add(sp_var, off_bv);
			if (!addr_expr) {
				rz_il_op_pure_free(val_bv);
				return false;
			}
			RzILOpEffect *store_eff = rz_il_op_new_storew(0, addr_expr, val_bv);
			if (!store_eff) {
				return false;
			}
			RzILAbsStepResult dummy = { 0 };
			bool ok = rz_il_abs_state_eval_effect(st, store_eff, &dummy);
			rz_il_op_effect_free(store_eff);
			if (!ok) {
				return false;
			}
		}
	}
	return true;
}

static bool is_simd_reg_name(const RzAnalysis *analysis, const char *name) {
	if (!name || !*name) {
		return false;
	}
	if (analysis && analysis->reg && rz_reg_get(analysis->reg, name, RZ_REG_TYPE_GPR)) {
		return false;
	}
	return rz_str_startswith(name, "xmm") || rz_str_startswith(name, "ymm") ||
		rz_str_startswith(name, "zmm") || rz_str_startswith(name, "mm");
}

RZ_IPI CfgRepairEmptyOpKind cfg_repair_classify_empty_il_op(RZ_NONNULL RzAnalysis *analysis, ut64 addr, ut32 pc_bits,
	RZ_NULLABLE char *setcc_parent_out, size_t setcc_sz,
	RZ_NULLABLE st64 *store_sp_delta_out, RZ_NULLABLE ut32 *store_bytes_out,
	RZ_NULLABLE bool *store_is_fp_out) {
	if (setcc_parent_out && setcc_sz > 0) {
		setcc_parent_out[0] = '\0';
	}
	if (store_sp_delta_out) {
		*store_sp_delta_out = 0;
	}
	if (store_bytes_out) {
		*store_bytes_out = 0;
	}
	if (store_is_fp_out) {
		*store_is_fp_out = false;
	}
	if (!analysis || !analysis->iob.io) {
		return CFG_EMPTY_OP_UNKNOWN;
	}
	RzAnalysisOp vop = { 0 };
	if (!cfg_repair_lift_op_at(analysis, addr, RZ_ANALYSIS_OP_MASK_BASIC | RZ_ANALYSIS_OP_MASK_VAL, &vop)) {
		return CFG_EMPTY_OP_UNKNOWN;
	}
	CfgRepairEmptyOpKind kind = CFG_EMPTY_OP_UNKNOWN;
	ut32 vtype = vop.type & RZ_ANALYSIS_OP_TYPE_MASK;
	if (vtype == RZ_ANALYSIS_OP_TYPE_CMOV && analysis->reg &&
		vop.dst && !vop.dst->memref && vop.dst->reg && vop.dst->reg->name &&
		vop.dst->reg->size == 8) {
		RzRegItem *ri = rz_reg_get(analysis->reg, vop.dst->reg->name, RZ_REG_TYPE_GPR);
		RzRegItem *parent = ri ? rz_reg_get_at(analysis->reg, RZ_REG_TYPE_GPR, (int)pc_bits, BITS2BYTES(ri->offset)) : NULL;
		if (parent && parent->name && parent->offset == ri->offset) {
			if (setcc_parent_out && setcc_sz > 0) {
				rz_str_ncpy(setcc_parent_out, parent->name, setcc_sz);
			}
			kind = CFG_EMPTY_OP_SETCC;
		}
	} else if (vtype != RZ_ANALYSIS_OP_TYPE_CMP && vop.access) {
		/* Inspect op->access (populated even for RZ_ANALYSIS_OP_TYPE_NULL AVX/SIMD ops) */
		const char *pc_name = analysis->reg ? rz_reg_get_name(analysis->reg, RZ_REG_NAME_PC) : NULL;
		const char *sp_name = analysis->reg ? rz_reg_get_name(analysis->reg, RZ_REG_NAME_SP) : NULL;
		const char *bp_name = analysis->reg ? rz_reg_get_name(analysis->reg, RZ_REG_NAME_BP) : NULL;
		bool has_simd_write = false;
		bool has_simd_read = false;
		bool has_non_simd_reg_write = false;
		bool has_mem_write = false;
		bool has_unknown_mem_write = false;
		st64 mem_w_delta = 0;
		ut32 mem_w_bytes = 0;
		bool mem_w_is_fp = false;
		bool mem_w_known_stack = false;
		RzListIter *ait;
		RzAnalysisValue *av;
		rz_list_foreach (vop.access, ait, av) {
			if (!av) {
				continue;
			}
			if (av->type == RZ_ANALYSIS_VAL_REG) {
				if (!av->reg || !av->reg->name) {
					if (av->access & RZ_ANALYSIS_ACC_W) {
						has_non_simd_reg_write = true;
					}
					continue;
				}
				if (pc_name && RZ_STR_EQ(av->reg->name, pc_name)) {
					continue;
				}
				bool simd = is_simd_reg_name(analysis, av->reg->name);
				if (av->access & RZ_ANALYSIS_ACC_W) {
					if (simd) {
						has_simd_write = true;
					} else {
						has_non_simd_reg_write = true;
					}
				} else if (simd) {
					has_simd_read = true;
				}
			} else if (av->type == RZ_ANALYSIS_VAL_MEM) {
				if ((av->access & RZ_ANALYSIS_ACC_W) || av->access == RZ_ANALYSIS_ACC_UNKNOWN) {
					if (has_mem_write) {
						has_unknown_mem_write = true;
					}
					has_mem_write = true;
					ut32 nbytes = av->memref > 0 ? (ut32)av->memref : 0;
					if (av->reg && av->reg->name && !av->regdelta && nbytes > 0) {
						if (sp_name && RZ_STR_EQ(av->reg->name, sp_name)) {
							mem_w_delta = av->delta;
							mem_w_bytes = nbytes;
							mem_w_is_fp = false;
							mem_w_known_stack = true;
						} else if (bp_name && RZ_STR_EQ(av->reg->name, bp_name)) {
							mem_w_delta = av->delta;
							mem_w_bytes = nbytes;
							mem_w_is_fp = true;
							mem_w_known_stack = true;
						} else {
							has_unknown_mem_write = true;
						}
					} else {
						has_unknown_mem_write = true;
					}
				}
			}
		}
		if (has_simd_write && !has_non_simd_reg_write && !has_mem_write) {
			kind = CFG_EMPTY_OP_SIMD_REG;
		} else if (has_mem_write && has_simd_read && !has_non_simd_reg_write && !has_simd_write) {
			kind = CFG_EMPTY_OP_SIMD_STORE;
			if (mem_w_known_stack && !has_unknown_mem_write) {
				if (store_sp_delta_out) {
					*store_sp_delta_out = mem_w_delta;
				}
				if (store_bytes_out) {
					*store_bytes_out = mem_w_bytes;
				}
				if (store_is_fp_out) {
					*store_is_fp_out = mem_w_is_fp;
				}
			}
		}
	}
	rz_analysis_op_fini(&vop);
	return kind;
}

static void inv_remove_reg(CfgRepairFcnInvariants *inv, const char *reg_name) {
	if (!inv || !reg_name) {
		return;
	}
	for (size_t i = 0; i < inv->count;) {
		if (RZ_STR_EQ(inv->regs[i].name, reg_name)) {
			inv->regs[i] = inv->regs[--inv->count];
		} else {
			i++;
		}
	}
}

static void effect_prune_written_invs(const RzILOpEffect *eff, CfgRepairFcnInvariants *inv, int depth) {
	if (!eff || !inv || inv->count == 0 || depth > 32) {
		return;
	}
	switch (eff->code) {
	case RZ_IL_OP_SET:
		if (!eff->op.set.is_local && eff->op.set.v) {
			inv_remove_reg(inv, eff->op.set.v);
		}
		break;
	case RZ_IL_OP_SEQ:
		effect_prune_written_invs(eff->op.seq.x, inv, depth + 1);
		effect_prune_written_invs(eff->op.seq.y, inv, depth + 1);
		break;
	case RZ_IL_OP_BLK:
		effect_prune_written_invs(eff->op.blk.data_eff, inv, depth + 1);
		effect_prune_written_invs(eff->op.blk.ctrl_eff, inv, depth + 1);
		break;
	case RZ_IL_OP_BRANCH:
		effect_prune_written_invs(eff->op.branch.true_eff, inv, depth + 1);
		effect_prune_written_invs(eff->op.branch.false_eff, inv, depth + 1);
		break;
	case RZ_IL_OP_REPEAT:
		effect_prune_written_invs(eff->op.repeat.data_eff, inv, depth + 1);
		break;
	default:
		break;
	}
}

static bool slot_ranges_overlap(st64 a_lo, ut32 a_bytes, st64 b_lo, ut32 b_bytes) {
	if (a_bytes == 0 || b_bytes == 0) {
		return false;
	}
	if (ST64_ADD_OVFCHK(a_lo, (st64)a_bytes) || ST64_ADD_OVFCHK(b_lo, (st64)b_bytes)) {
		return true;
	}
	st64 a_hi = a_lo + (st64)a_bytes;
	st64 b_hi = b_lo + (st64)b_bytes;
	return a_lo < b_hi && b_lo < a_hi;
}

static void inv_prune_slot_range(CfgRepairFcnInvariants *inv, st64 lo, ut32 nbytes) {
	if (!inv || inv->slot_count == 0 || nbytes == 0) {
		return;
	}
	if (ST64_ADD_OVFCHK(lo, (st64)nbytes)) {
		inv->slot_count = 0;
		return;
	}
	for (size_t i = 0; i < inv->slot_count;) {
		ut32 sbytes = inv->slots[i].width / 8;
		if (slot_ranges_overlap(inv->slots[i].rel_sp_delta, sbytes, lo, nbytes)) {
			inv->slots[i] = inv->slots[--inv->slot_count];
		} else {
			i++;
		}
	}
}

static bool effect_writes_var(const RzILOpEffect *eff, const char *name, int depth) {
	if (!eff || !name || depth > 32) {
		return false;
	}
	switch (eff->code) {
	case RZ_IL_OP_SET:
		return !eff->op.set.is_local && eff->op.set.v && RZ_STR_EQ(eff->op.set.v, name);
	case RZ_IL_OP_SEQ:
		return effect_writes_var(eff->op.seq.x, name, depth + 1) ||
			effect_writes_var(eff->op.seq.y, name, depth + 1);
	case RZ_IL_OP_BLK:
		return effect_writes_var(eff->op.blk.data_eff, name, depth + 1) ||
			effect_writes_var(eff->op.blk.ctrl_eff, name, depth + 1);
	case RZ_IL_OP_BRANCH:
		return effect_writes_var(eff->op.branch.true_eff, name, depth + 1) ||
			effect_writes_var(eff->op.branch.false_eff, name, depth + 1);
	case RZ_IL_OP_REPEAT:
		return effect_writes_var(eff->op.repeat.data_eff, name, depth + 1);
	default:
		return false;
	}
}

static bool effect_has_set(const RzILOpEffect *eff, int depth) {
	if (!eff || depth > 32) {
		return true;
	}
	switch (eff->code) {
	case RZ_IL_OP_SET:
		return true;
	case RZ_IL_OP_SEQ:
		return effect_has_set(eff->op.seq.x, depth + 1) ||
			effect_has_set(eff->op.seq.y, depth + 1);
	case RZ_IL_OP_BLK:
		return effect_has_set(eff->op.blk.data_eff, depth + 1) ||
			effect_has_set(eff->op.blk.ctrl_eff, depth + 1);
	case RZ_IL_OP_BRANCH:
		return effect_has_set(eff->op.branch.true_eff, depth + 1) ||
			effect_has_set(eff->op.branch.false_eff, depth + 1);
	case RZ_IL_OP_REPEAT:
		return effect_has_set(eff->op.repeat.data_eff, depth + 1);
	default:
		return false;
	}
}

static bool effect_has_store(const RzILOpEffect *eff, int depth) {
	if (!eff || depth > 32) {
		return true;
	}
	switch (eff->code) {
	case RZ_IL_OP_STORE:
	case RZ_IL_OP_STOREW:
		return true;
	case RZ_IL_OP_SEQ:
		return effect_has_store(eff->op.seq.x, depth + 1) ||
			effect_has_store(eff->op.seq.y, depth + 1);
	case RZ_IL_OP_BLK:
		return effect_has_store(eff->op.blk.data_eff, depth + 1) ||
			effect_has_store(eff->op.blk.ctrl_eff, depth + 1);
	case RZ_IL_OP_BRANCH:
		return effect_has_store(eff->op.branch.true_eff, depth + 1) ||
			effect_has_store(eff->op.branch.false_eff, depth + 1);
	case RZ_IL_OP_REPEAT:
		return effect_has_store(eff->op.repeat.data_eff, depth + 1);
	default:
		return false;
	}
}

typedef struct {
	const char *locals[CFG_REPAIR_MAX_TAINTED_VARS];
	size_t n_locals;
	const char *lets[CFG_REPAIR_MAX_TAINTED_VARS];
	size_t n_lets;
} StackEscapeTaint;

static bool pure_escapes_stack(const RzILOpPure *p, const char *sp_name, RZ_NULLABLE const char *fp_name,
	StackEscapeTaint *taint, int depth) {
	if (!p) {
		return false;
	}
	if (depth > 24) {
		return true;
	}
	switch (p->code) {
	case RZ_IL_OP_B0:
	case RZ_IL_OP_B1:
	case RZ_IL_OP_BITV:
	case RZ_IL_OP_LOAD:
	case RZ_IL_OP_LOADW:
	case RZ_IL_OP_EQ:
	case RZ_IL_OP_ULE:
	case RZ_IL_OP_SLE:
	case RZ_IL_OP_IS_ZERO:
	case RZ_IL_OP_MSB:
	case RZ_IL_OP_LSB:
		return false;
	case RZ_IL_OP_VAR:
		if (!p->op.var.v) {
			return false;
		}
		if (p->op.var.kind == RZ_IL_VAR_KIND_GLOBAL) {
			return (sp_name && RZ_STR_EQ(p->op.var.v, sp_name)) ||
				(fp_name && RZ_STR_EQ(p->op.var.v, fp_name));
		}
		if (p->op.var.kind == RZ_IL_VAR_KIND_LOCAL) {
			for (size_t i = 0; i < taint->n_locals; i++) {
				if (RZ_STR_EQ(taint->locals[i], p->op.var.v)) {
					return true;
				}
			}
			return false;
		}
		for (size_t i = 0; i < taint->n_lets; i++) {
			if (RZ_STR_EQ(taint->lets[i], p->op.var.v)) {
				return true;
			}
		}
		return false;
	case RZ_IL_OP_LET: {
		bool exp_esc = pure_escapes_stack(p->op.let.exp, sp_name, fp_name, taint, depth + 1);
		size_t saved = taint->n_lets;
		if (exp_esc && p->op.let.name) {
			if (taint->n_lets >= CFG_REPAIR_MAX_TAINTED_VARS) {
				return true;
			}
			taint->lets[taint->n_lets++] = p->op.let.name;
		}
		bool body_esc = pure_escapes_stack(p->op.let.body, sp_name, fp_name, taint, depth + 1);
		taint->n_lets = saved;
		return body_esc;
	}
	case RZ_IL_OP_INV:
		return pure_escapes_stack(p->op.boolinv.x, sp_name, fp_name, taint, depth + 1);
	case RZ_IL_OP_AND:
	case RZ_IL_OP_OR:
	case RZ_IL_OP_XOR:
		return pure_escapes_stack(p->op.binop_bool.x, sp_name, fp_name, taint, depth + 1) ||
			pure_escapes_stack(p->op.binop_bool.y, sp_name, fp_name, taint, depth + 1);
	case RZ_IL_OP_NEG:
	case RZ_IL_OP_LOGNOT:
		return pure_escapes_stack(p->op.unop_bv.bv, sp_name, fp_name, taint, depth + 1);
	case RZ_IL_OP_ADD:
	case RZ_IL_OP_SUB:
	case RZ_IL_OP_MUL:
	case RZ_IL_OP_DIV:
	case RZ_IL_OP_SDIV:
	case RZ_IL_OP_MOD:
	case RZ_IL_OP_SMOD:
	case RZ_IL_OP_LOGAND:
	case RZ_IL_OP_LOGOR:
	case RZ_IL_OP_LOGXOR:
		return pure_escapes_stack(p->op.binop_bv.x, sp_name, fp_name, taint, depth + 1) ||
			pure_escapes_stack(p->op.binop_bv.y, sp_name, fp_name, taint, depth + 1);
	case RZ_IL_OP_APPEND:
		return pure_escapes_stack(p->op.append.high, sp_name, fp_name, taint, depth + 1) ||
			pure_escapes_stack(p->op.append.low, sp_name, fp_name, taint, depth + 1);
	case RZ_IL_OP_CAST:
		return pure_escapes_stack(p->op.cast.val, sp_name, fp_name, taint, depth + 1);
	case RZ_IL_OP_SHIFTL:
	case RZ_IL_OP_SHIFTR:
		return pure_escapes_stack(p->op.shift.x, sp_name, fp_name, taint, depth + 1) ||
			pure_escapes_stack(p->op.shift.y, sp_name, fp_name, taint, depth + 1);
	case RZ_IL_OP_ITE:
		return pure_escapes_stack(p->op.ite.x, sp_name, fp_name, taint, depth + 1) ||
			pure_escapes_stack(p->op.ite.y, sp_name, fp_name, taint, depth + 1);
	default:
		return false;
	}
}

static bool is_flag_only_var(const RzAnalysis *analysis, const char *name) {
	if (!analysis || !analysis->reg || !name) {
		return false;
	}
	return rz_reg_get(analysis->reg, name, RZ_REG_TYPE_FLG) != NULL &&
		rz_reg_get(analysis->reg, name, RZ_REG_TYPE_GPR) == NULL;
}

static bool effect_escapes_stack_reg_rec(const RzAnalysis *analysis, const RzILOpEffect *eff,
	const char *sp_name, RZ_NULLABLE const char *fp_name, StackEscapeTaint *taint, int depth) {
	if (!eff) {
		return false;
	}
	if (depth > 24) {
		return true;
	}
	switch (eff->code) {
	case RZ_IL_OP_SET:
		if (!eff->op.set.v || !eff->op.set.x) {
			return false;
		}
		if (eff->op.set.is_local) {
			if (pure_escapes_stack(eff->op.set.x, sp_name, fp_name, taint, 0)) {
				if (taint->n_locals >= CFG_REPAIR_MAX_TAINTED_VARS) {
					return true;
				}
				taint->locals[taint->n_locals++] = eff->op.set.v;
			}
			return false;
		}
		if ((sp_name && RZ_STR_EQ(eff->op.set.v, sp_name)) ||
			is_flag_only_var(analysis, eff->op.set.v)) {
			return false;
		}
		return pure_escapes_stack(eff->op.set.x, sp_name, fp_name, taint, 0);
	case RZ_IL_OP_STORE:
		return pure_escapes_stack(eff->op.store.value, sp_name, fp_name, taint, 0);
	case RZ_IL_OP_STOREW:
		return pure_escapes_stack(eff->op.storew.value, sp_name, fp_name, taint, 0);
	case RZ_IL_OP_SEQ:
		return effect_escapes_stack_reg_rec(analysis, eff->op.seq.x, sp_name, fp_name, taint, depth + 1) ||
			effect_escapes_stack_reg_rec(analysis, eff->op.seq.y, sp_name, fp_name, taint, depth + 1);
	case RZ_IL_OP_BLK:
		return effect_escapes_stack_reg_rec(analysis, eff->op.blk.data_eff, sp_name, fp_name, taint, depth + 1) ||
			effect_escapes_stack_reg_rec(analysis, eff->op.blk.ctrl_eff, sp_name, fp_name, taint, depth + 1);
	case RZ_IL_OP_BRANCH:
		return effect_escapes_stack_reg_rec(analysis, eff->op.branch.true_eff, sp_name, fp_name, taint, depth + 1) ||
			effect_escapes_stack_reg_rec(analysis, eff->op.branch.false_eff, sp_name, fp_name, taint, depth + 1);
	case RZ_IL_OP_REPEAT:
		return effect_escapes_stack_reg_rec(analysis, eff->op.repeat.data_eff, sp_name, fp_name, taint, depth + 1);
	default:
		return false;
	}
}

static bool effect_escapes_stack_reg(const RzAnalysis *analysis, const RzILOpEffect *eff,
	const char *sp_name, RZ_NULLABLE const char *fp_name) {
	StackEscapeTaint taint = { 0 };
	return effect_escapes_stack_reg_rec(analysis, eff, sp_name, fp_name, &taint, 0);
}

static void record_entry_stack_effect_rec(const RzAnalysis *analysis, RzILAbsState *st,
	const RzILOpEffect *eff, RZ_NULLABLE const char *sp_name, RZ_NULLABLE const char *bp_name,
	CfgRepairFcnInvariants *raw_slots, bool *saw_sp_escape_all, bool mutate_st, int depth) {
	if (!st || !eff || *saw_sp_escape_all) {
		return;
	}
	if (depth > 16) {
		raw_slots->slot_count = 0;
		*saw_sp_escape_all = true;
		return;
	}
	switch (eff->code) {
	case RZ_IL_OP_STOREW: {
		if (!eff->op.storew.key || !eff->op.storew.value) {
			raw_slots->slot_count = 0;
			return;
		}
		RzILAbsVal kval = { 0 };
		RzILAbsVal vval = { 0 };
		rz_il_abs_state_eval_pure(st, eff->op.storew.key, &kval);
		rz_il_abs_state_eval_pure(st, eff->op.storew.value, &vval);
		if (vval.kind == RZ_IL_ABS_STACK_OFF) {
			*saw_sp_escape_all = true;
			raw_slots->slot_count = 0;
		} else if (kval.kind == RZ_IL_ABS_STACK_OFF) {
			ut32 nbytes = vval.width >= 8 ? (vval.width / 8) : 0;
			if (nbytes == 0 || nbytes > 64) {
				raw_slots->slot_count = 0;
			} else {
				inv_prune_slot_range(raw_slots, kval.data.stack_delta, nbytes);
				ut64 cval = 0;
				if ((vval.width == 32 || vval.width == 64) &&
					rz_il_abs_val_is_const_u64(&vval, &cval) &&
					raw_slots->slot_count < CFG_REPAIR_MAX_INV_SLOTS) {
					CfgRepairConstStackSlot *dst = &raw_slots->slots[raw_slots->slot_count++];
					dst->rel_sp_delta = kval.data.stack_delta;
					dst->val = cval;
					dst->width = vval.width;
				}
			}
		} else {
			/* Store through unknown/non-stack pointer may alias stack slots */
			raw_slots->slot_count = 0;
		}
		rz_il_abs_val_fini(&kval);
		rz_il_abs_val_fini(&vval);
		if (mutate_st) {
			RzILAbsStepResult dummy = { 0 };
			rz_il_abs_state_eval_effect(st, eff, &dummy);
		}
		break;
	}
	case RZ_IL_OP_STORE: {
		if (!eff->op.store.key || !eff->op.store.value) {
			raw_slots->slot_count = 0;
			return;
		}
		RzILAbsVal kval = { 0 };
		RzILAbsVal vval = { 0 };
		rz_il_abs_state_eval_pure(st, eff->op.store.key, &kval);
		rz_il_abs_state_eval_pure(st, eff->op.store.value, &vval);
		if (vval.kind == RZ_IL_ABS_STACK_OFF) {
			*saw_sp_escape_all = true;
			raw_slots->slot_count = 0;
		} else if (kval.kind == RZ_IL_ABS_STACK_OFF) {
			inv_prune_slot_range(raw_slots, kval.data.stack_delta, 1);
		} else {
			raw_slots->slot_count = 0;
		}
		rz_il_abs_val_fini(&kval);
		rz_il_abs_val_fini(&vval);
		if (mutate_st) {
			RzILAbsStepResult dummy = { 0 };
			rz_il_abs_state_eval_effect(st, eff, &dummy);
		}
		break;
	}
	case RZ_IL_OP_SET:
		if (!eff->op.set.is_local && eff->op.set.v && eff->op.set.x &&
			(!sp_name || !RZ_STR_EQ(eff->op.set.v, sp_name)) &&
			(!bp_name || !RZ_STR_EQ(eff->op.set.v, bp_name)) &&
			!is_flag_only_var(analysis, eff->op.set.v)) {
			RzILAbsVal vval = { 0 };
			rz_il_abs_state_eval_pure(st, eff->op.set.x, &vval);
			if (vval.kind == RZ_IL_ABS_STACK_OFF) {
				*saw_sp_escape_all = true;
				raw_slots->slot_count = 0;
			}
			rz_il_abs_val_fini(&vval);
		}
		if (mutate_st) {
			RzILAbsStepResult dummy = { 0 };
			rz_il_abs_state_eval_effect(st, eff, &dummy);
		}
		break;
	case RZ_IL_OP_SEQ:
		record_entry_stack_effect_rec(analysis, st, eff->op.seq.x, sp_name, bp_name,
			raw_slots, saw_sp_escape_all, mutate_st, depth + 1);
		record_entry_stack_effect_rec(analysis, st, eff->op.seq.y, sp_name, bp_name,
			raw_slots, saw_sp_escape_all, mutate_st, depth + 1);
		break;
	case RZ_IL_OP_BLK:
		record_entry_stack_effect_rec(analysis, st, eff->op.blk.data_eff, sp_name, bp_name,
			raw_slots, saw_sp_escape_all, mutate_st, depth + 1);
		record_entry_stack_effect_rec(analysis, st, eff->op.blk.ctrl_eff, sp_name, bp_name,
			raw_slots, saw_sp_escape_all, mutate_st, depth + 1);
		break;
	case RZ_IL_OP_BRANCH: {
		RzILAbsVal cond = { 0 };
		if (eff->op.branch.condition) {
			rz_il_abs_state_eval_pure(st, eff->op.branch.condition, &cond);
		}
		bool mt = rz_il_abs_val_may_be_bool(&cond, true);
		bool mf = rz_il_abs_val_may_be_bool(&cond, false);
		rz_il_abs_val_fini(&cond);
		if (mt && !mf) {
			record_entry_stack_effect_rec(analysis, st, eff->op.branch.true_eff, sp_name, bp_name,
				raw_slots, saw_sp_escape_all, mutate_st, depth + 1);
		} else if (mf && !mt) {
			record_entry_stack_effect_rec(analysis, st, eff->op.branch.false_eff, sp_name, bp_name,
				raw_slots, saw_sp_escape_all, mutate_st, depth + 1);
		} else {
			if (effect_has_store(eff->op.branch.true_eff, 0) ||
				effect_has_store(eff->op.branch.false_eff, 0)) {
				raw_slots->slot_count = 0;
			}
			if (sp_name &&
				(effect_escapes_stack_reg(analysis, eff->op.branch.true_eff, sp_name, bp_name) ||
					effect_escapes_stack_reg(analysis, eff->op.branch.false_eff, sp_name, bp_name))) {
				*saw_sp_escape_all = true;
				raw_slots->slot_count = 0;
			}
			if (mutate_st) {
				RzILAbsStepResult dummy = { 0 };
				rz_il_abs_state_eval_effect(st, eff, &dummy);
			}
		}
		break;
	}
	case RZ_IL_OP_REPEAT:
		if (effect_has_store(eff->op.repeat.data_eff, 0)) {
			raw_slots->slot_count = 0;
		}
		if (sp_name && effect_escapes_stack_reg(analysis, eff->op.repeat.data_eff, sp_name, bp_name)) {
			*saw_sp_escape_all = true;
			raw_slots->slot_count = 0;
		}
		break;
	default:
		break;
	}
}

static void record_entry_stack_effect(const RzAnalysis *analysis, RzILAbsState *st,
	const RzILOpEffect *eff, RZ_NULLABLE const char *sp_name, RZ_NULLABLE const char *bp_name,
	CfgRepairFcnInvariants *raw_slots, bool *saw_sp_escape_all) {
	if (!st || !eff || *saw_sp_escape_all) {
		return;
	}
	if (eff->code == RZ_IL_OP_SEQ || eff->code == RZ_IL_OP_BLK || eff->code == RZ_IL_OP_BRANCH) {
		RzILAbsState *tmp = rz_il_abs_state_clone(st);
		if (!tmp) {
			raw_slots->slot_count = 0;
			*saw_sp_escape_all = true;
			return;
		}
		record_entry_stack_effect_rec(analysis, tmp, eff, sp_name, bp_name,
			raw_slots, saw_sp_escape_all, true, 0);
		rz_il_abs_state_free(tmp);
		return;
	}
	record_entry_stack_effect_rec(analysis, st, eff, sp_name, bp_name,
		raw_slots, saw_sp_escape_all, false, 0);
}

static bool fcn_contains_bb_addr(const RzAnalysisFunction *fcn, ut64 addr) {
	if (!fcn || !fcn->bbs || addr == UT64_MAX) {
		return false;
	}
	void **it;
	rz_pvector_foreach (fcn->bbs, it) {
		const RzAnalysisBlock *b = *it;
		if (b && b->addr == addr) {
			return true;
		}
	}
	return false;
}

/* Return true only if bb provably cannot transfer control to any other block inside fcn
 * (e.g. a leaf RET epilogue or direct tail-call outside fcn, never an unresolved indirect jump). */
static bool bb_is_leaf_exit(RzAnalysis *analysis, const RzAnalysisFunction *fcn, const RzAnalysisBlock *bb) {
	if (!bb || !bb->ninstr || bb->switch_op || bb->fail != UT64_MAX) {
		return false;
	}
	if (bb->jump != UT64_MAX) {
		return !fcn_contains_bb_addr(fcn, bb->jump);
	}
	ut64 last_addr = rz_analysis_block_get_op_addr((RzAnalysisBlock *)bb, bb->ninstr - 1);
	if (last_addr == UT64_MAX) {
		return false;
	}
	RzAnalysisOp op = { 0 };
	if (!cfg_repair_lift_op_at(analysis, last_addr, RZ_ANALYSIS_OP_MASK_BASIC, &op)) {
		return false;
	}
	ut32 otype = op.type & RZ_ANALYSIS_OP_TYPE_MASK;
	bool leaf = (otype == RZ_ANALYSIS_OP_TYPE_RET && op.cond == RZ_TYPE_COND_AL) ||
		otype == RZ_ANALYSIS_OP_TYPE_TRAP || otype == RZ_ANALYSIS_OP_TYPE_ILL;
	rz_analysis_op_fini(&op);
	return leaf;
}

static void prune_non_entry_stack_access(RzAnalysis *analysis, ut64 iaddr, ut32 otype,
	bool has_store, const char *sp_name, RZ_NULLABLE const char *bp_name,
	CfgRepairFcnInvariants *inv_out) {
	if (!inv_out || inv_out->slot_count == 0 || !sp_name) {
		return;
	}
	RzAnalysisOp vop = { 0 };
	if (!cfg_repair_lift_op_at(analysis, iaddr, RZ_ANALYSIS_OP_MASK_BASIC | RZ_ANALYSIS_OP_MASK_VAL, &vop)) {
		inv_out->slot_count = 0;
		inv_out->has_fp = false;
		return;
	}
	if (otype == RZ_ANALYSIS_OP_TYPE_LEA) {
		if (vop.src[0] && vop.src[0]->reg && vop.src[0]->reg->name) {
			const char *base = vop.src[0]->reg->name;
			bool is_sp = RZ_STR_EQ(base, sp_name);
			bool is_fp = inv_out->has_fp && bp_name && RZ_STR_EQ(base, bp_name);
			if (is_sp || is_fp) {
				bool dst_is_sp_or_fp = vop.dst && vop.dst->reg && vop.dst->reg->name &&
					(RZ_STR_EQ(vop.dst->reg->name, sp_name) ||
						(inv_out->has_fp && bp_name && RZ_STR_EQ(vop.dst->reg->name, bp_name)));
				if (!dst_is_sp_or_fp) {
					/* Stack address escaped into a general register: invalidate stack spills conservatively */
					inv_out->slot_count = 0;
					inv_out->has_fp = false;
				}
			}
		}
		rz_analysis_op_fini(&vop);
		return;
	}
	if (has_store) {
		ut32 vtype = vop.type & RZ_ANALYSIS_OP_TYPE_MASK;
		/* Unpopulated dst memory operand (e.g. stos*, movs*, xchg reg, [mem]) -> fail closed */
		if (!(vop.dst && vop.dst->memref > 0) ||
			(vtype == RZ_ANALYSIS_OP_TYPE_XCHG && vop.src[0] && vop.src[0]->memref > 0)) {
			inv_out->slot_count = 0;
			inv_out->has_fp = false;
			rz_analysis_op_fini(&vop);
			return;
		}
		ut32 nbytes = (ut32)vop.dst->memref;
		if (vop.dst->reg && vop.dst->reg->name) {
			const char *base = vop.dst->reg->name;
			bool is_sp = RZ_STR_EQ(base, sp_name);
			bool is_fp = bp_name && RZ_STR_EQ(base, bp_name);
			if (is_sp) {
				if (vop.dst->regdelta) {
					inv_out->slot_count = 0;
					inv_out->has_fp = false;
				} else {
					inv_prune_slot_range(inv_out, vop.dst->delta, nbytes);
				}
			} else if (is_fp) {
				if (!inv_out->has_fp || vop.dst->regdelta ||
					ST64_ADD_OVFCHK(inv_out->fp_rel_sp_delta, vop.dst->delta)) {
					inv_out->slot_count = 0;
					inv_out->has_fp = false;
				} else {
					inv_prune_slot_range(inv_out, inv_out->fp_rel_sp_delta + vop.dst->delta, nbytes);
				}
			} else {
				/* Non-SP/non-FP base store may alias stack slots */
				inv_out->slot_count = 0;
				inv_out->has_fp = false;
			}
		} else {
			inv_out->slot_count = 0;
			inv_out->has_fp = false;
		}
	}
	rz_analysis_op_fini(&vop);
}

static bool entry_last_op_is_pure_branch(const RzAnalysisOp *op) {
	if (!op || !op->il_op) {
		return false;
	}
	ut32 otype = op->type & RZ_ANALYSIS_OP_TYPE_MASK;
	if (otype != RZ_ANALYSIS_OP_TYPE_JMP && otype != RZ_ANALYSIS_OP_TYPE_CJMP &&
		otype != RZ_ANALYSIS_OP_TYPE_UJMP && op->type != RZ_ANALYSIS_OP_TYPE_MJMP) {
		return false;
	}
	return !effect_has_set(op->il_op, 0) && !effect_has_store(op->il_op, 0);
}

/**
 * \brief Compute (or incrementally refine) ABI callee-saved register and fixed-frame stack-spill invariants.
 */
RZ_IPI void cfg_repair_collect_fcn_invariants(RZ_NONNULL RzAnalysis *analysis,
	RZ_NONNULL const RzAnalysisFunction *fcn, ut32 pc_bits, ut32 max_win,
	RZ_INOUT RZ_NONNULL CfgRepairFcnInvariants *inv_out) {
	if (!analysis || !fcn || !fcn->bbs || rz_pvector_len(fcn->bbs) > CFG_REPAIR_MAX_INV_BBS) {
		cfg_repair_invariants_reset(inv_out);
		inv_out->computed = true;
		return;
	}
	const RzAnalysisBlock *entry_bb = NULL;
	void **it;
	rz_pvector_foreach (fcn->bbs, it) {
		const RzAnalysisBlock *b = *it;
		if (b && b->addr == fcn->addr) {
			entry_bb = b;
			break;
		}
	}
	if (!entry_bb || !entry_bb->ninstr) {
		cfg_repair_invariants_reset(inv_out);
		inv_out->computed = true;
		return;
	}

	const char *sp_name = analysis->reg ? rz_reg_get_name(analysis->reg, RZ_REG_NAME_SP) : NULL;
	const char *bp_name = analysis->reg ? rz_reg_get_name(analysis->reg, RZ_REG_NAME_BP) : NULL;

	/* Reuse cached invariants incrementally if entry_bb is unchanged */
	bool incremental = inv_out->computed && inv_out->scanned_bbs &&
		inv_out->entry_bb_addr == entry_bb->addr &&
		inv_out->entry_bb_size == entry_bb->size &&
		inv_out->entry_bb_ninstr == entry_bb->ninstr;

	if (!incremental) {
		cfg_repair_invariants_reset(inv_out);
		inv_out->computed = true;
		inv_out->entry_bb_addr = entry_bb->addr;
		inv_out->entry_bb_size = entry_bb->size;
		inv_out->entry_bb_ninstr = entry_bb->ninstr;

		RzILAbsState *st = cfg_repair_new_seeded_state(analysis, pc_bits, false);
		if (!st) {
			return;
		}
		CfgRepairFcnInvariants raw_slots = { 0 };
		bool saw_sp_escape_all = false;

		int end_idx = entry_bb->ninstr;
		ut32 entry_win = max_win < CFG_REPAIR_MAX_WINDOW ? CFG_REPAIR_MAX_WINDOW : max_win;
		int start_idx = end_idx > (int)entry_win ? (end_idx - (int)entry_win) : 0;
		for (int i = start_idx; i < end_idx; i++) {
			if (rz_interrupt_is_breaked(analysis->intr)) {
				rz_il_abs_state_free(st);
				return;
			}
			ut64 iaddr = rz_analysis_block_get_op_addr((RzAnalysisBlock *)entry_bb, i);
			if (iaddr == UT64_MAX) {
				break;
			}
			CfgRepairLiftedInsn item = { 0 };
			item.valid = cfg_repair_lift_insn_at(analysis, iaddr, &item.op);
			if (i == end_idx - 1 && item.valid && entry_last_op_is_pure_branch(&item.op)) {
				rz_analysis_op_fini(&item.op);
				continue;
			}
			if (!item.valid) {
				raw_slots.slot_count = 0;
			} else if (item.op.il_op) {
				ut32 otype = item.op.type & RZ_ANALYSIS_OP_TYPE_MASK;
				if (item.op.il_op->code == RZ_IL_OP_EMPTY && otype != RZ_ANALYSIS_OP_TYPE_NOP) {
					st64 simd_sp_delta = 0;
					ut32 simd_bytes = 0;
					bool simd_is_fp = false;
					CfgRepairEmptyOpKind ek = cfg_repair_classify_empty_il_op(analysis, iaddr, pc_bits,
						NULL, 0, &simd_sp_delta, &simd_bytes, &simd_is_fp);
					if (ek == CFG_EMPTY_OP_SIMD_STORE && raw_slots.slot_count > 0) {
						const RzILAbsVal *base_v = (!simd_is_fp && sp_name)
							? rz_il_abs_state_get_global(st, sp_name)
							: ((simd_is_fp && bp_name) ? rz_il_abs_state_get_global(st, bp_name) : NULL);
						if (simd_bytes > 0 && base_v && base_v->kind == RZ_IL_ABS_STACK_OFF &&
							!ST64_ADD_OVFCHK(base_v->data.stack_delta, simd_sp_delta)) {
							inv_prune_slot_range(&raw_slots, base_v->data.stack_delta + simd_sp_delta, simd_bytes);
						} else {
							raw_slots.slot_count = 0;
						}
					} else if (ek != CFG_EMPTY_OP_SIMD_REG) {
						raw_slots.slot_count = 0;
					}
				} else if (cfg_repair_is_swi_or_trap_type(otype)) {
					raw_slots.slot_count = 0;
					saw_sp_escape_all = true;
				} else if (otype == RZ_ANALYSIS_OP_TYPE_CALL) {
					if (rz_analysis_cfg_repair_is_getpc_call(analysis, &item.op)) {
						record_entry_stack_effect(analysis, st, item.op.il_op, sp_name, bp_name,
							&raw_slots, &saw_sp_escape_all);
					}
				} else if (!cfg_repair_is_indirect_call_type(otype)) {
					record_entry_stack_effect(analysis, st, item.op.il_op, sp_name, bp_name,
						&raw_slots, &saw_sp_escape_all);
				}
			}
			bool ok = cfg_repair_eval_lifted_op_into_state_ex(analysis, fcn, NULL, &st, &item,
				pc_bits, true, false);
			if (item.valid) {
				rz_analysis_op_fini(&item.op);
			}
			if (!ok) {
				rz_il_abs_state_free(st);
				return;
			}
		}
		CfgRepairFcnInvariants saved_regs = { 0 };
		cfg_repair_save_callee_saved_consts(analysis, fcn, st, pc_bits, &saved_regs);
		inv_out->count = saved_regs.count;
		memcpy(inv_out->regs, saved_regs.regs, saved_regs.count * sizeof(saved_regs.regs[0]));

		/* Convert surviving entry stack spills from SP_0-relative to entry-exit-SP-relative */
		if (sp_name && raw_slots.slot_count > 0 && !saw_sp_escape_all) {
			const RzILAbsVal *spv = rz_il_abs_state_get_global(st, sp_name);
			if (spv && spv->kind == RZ_IL_ABS_STACK_OFF) {
				st64 entry_sp_delta = spv->data.stack_delta;
				for (size_t si = 0; si < raw_slots.slot_count; si++) {
					st64 abs_d = raw_slots.slots[si].rel_sp_delta;
					if (ST64_SUB_OVFCHK(abs_d, entry_sp_delta)) {
						continue;
					}
					if (inv_out->slot_count < CFG_REPAIR_MAX_INV_SLOTS) {
						CfgRepairConstStackSlot *dst = &inv_out->slots[inv_out->slot_count++];
						dst->rel_sp_delta = abs_d - entry_sp_delta;
						dst->val = raw_slots.slots[si].val;
						dst->width = raw_slots.slots[si].width;
					}
				}
				if (bp_name && inv_out->slot_count > 0) {
					const RzILAbsVal *bpv = rz_il_abs_state_get_global(st, bp_name);
					if (bpv && bpv->kind == RZ_IL_ABS_STACK_OFF &&
						!ST64_SUB_OVFCHK(bpv->data.stack_delta, entry_sp_delta)) {
						inv_out->has_fp = true;
						rz_str_ncpy(inv_out->fp_name, bp_name, sizeof(inv_out->fp_name));
						inv_out->fp_rel_sp_delta = bpv->data.stack_delta - entry_sp_delta;
					}
				}
			}
		}
		rz_il_abs_state_free(st);
	}

	if (inv_out->count == 0 && inv_out->slot_count == 0) {
		return;
	}

	/* Verify none of the candidate callee-saved registers or stack slots are written
	 * or escaped in any non-entry, non-exit BB. */
	rz_pvector_foreach (fcn->bbs, it) {
		if ((inv_out->count == 0 && inv_out->slot_count == 0) || rz_interrupt_is_breaked(analysis->intr)) {
			break;
		}
		const RzAnalysisBlock *b = *it;
		if (!b || b == entry_bb || !b->ninstr || bb_is_leaf_exit(analysis, fcn, b)) {
			continue;
		}
		if (inv_out->scanned_bbs) {
			bool found = false;
			void *prev_ninstr = ht_up_find(inv_out->scanned_bbs, b->addr, &found);
			if (found && (uintptr_t)prev_ninstr == (uintptr_t)b->ninstr) {
				continue;
			}
		}
		for (int i = 0; i < b->ninstr && (inv_out->count > 0 || inv_out->slot_count > 0); i++) {
			if (++inv_out->scanned_ops > CFG_REPAIR_MAX_INV_OPS || rz_interrupt_is_breaked(analysis->intr)) {
				inv_out->count = 0;
				inv_out->slot_count = 0;
				inv_out->has_fp = false;
				return;
			}
			ut64 iaddr = rz_analysis_block_get_op_addr((RzAnalysisBlock *)b, i);
			if (iaddr == UT64_MAX) {
				inv_out->count = 0;
				inv_out->slot_count = 0;
				inv_out->has_fp = false;
				return;
			}
			RzAnalysisOp op = { 0 };
			if (!cfg_repair_lift_insn_at(analysis, iaddr, &op)) {
				inv_out->count = 0;
				inv_out->slot_count = 0;
				inv_out->has_fp = false;
				return;
			}
			ut32 otype = op.type & RZ_ANALYSIS_OP_TYPE_MASK;
			if (otype == RZ_ANALYSIS_OP_TYPE_CALL || cfg_repair_is_indirect_call_type(otype)) {
				/* ABI callee-saved registers and non-escaped stack slots survive calls */
				rz_analysis_op_fini(&op);
				continue;
			}
			if (cfg_repair_is_swi_or_trap_type(otype) || !op.il_op) {
				rz_analysis_op_fini(&op);
				inv_out->count = 0;
				inv_out->slot_count = 0;
				inv_out->has_fp = false;
				return;
			}
			if (op.il_op->code == RZ_IL_OP_EMPTY) {
				if (otype == RZ_ANALYSIS_OP_TYPE_NOP) {
					rz_analysis_op_fini(&op);
					continue;
				}
				char setcc_parent[32] = { 0 };
				st64 simd_sp_delta = 0;
				ut32 simd_bytes = 0;
				bool simd_is_fp = false;
				CfgRepairEmptyOpKind ek = cfg_repair_classify_empty_il_op(analysis, iaddr, pc_bits,
					setcc_parent, sizeof(setcc_parent),
					&simd_sp_delta, &simd_bytes, &simd_is_fp);
				rz_analysis_op_fini(&op);
				if (ek == CFG_EMPTY_OP_SIMD_REG) {
					continue;
				}
				if (ek == CFG_EMPTY_OP_SIMD_STORE) {
					if (inv_out->slot_count > 0) {
						if (simd_bytes > 0 && !simd_is_fp) {
							inv_prune_slot_range(inv_out, simd_sp_delta, simd_bytes);
						} else if (simd_bytes > 0 && simd_is_fp && inv_out->has_fp &&
							!ST64_ADD_OVFCHK(inv_out->fp_rel_sp_delta, simd_sp_delta)) {
							inv_prune_slot_range(inv_out, inv_out->fp_rel_sp_delta + simd_sp_delta, simd_bytes);
						} else {
							inv_out->slot_count = 0;
							inv_out->has_fp = false;
						}
					}
					continue;
				}
				if (ek == CFG_EMPTY_OP_SETCC && setcc_parent[0]) {
					inv_remove_reg(inv_out, setcc_parent);
					continue;
				}
				inv_out->count = 0;
				inv_out->slot_count = 0;
				inv_out->has_fp = false;
				return;
			}
			effect_prune_written_invs(op.il_op, inv_out, 0);
			if (inv_out->slot_count > 0) {
				if (sp_name && effect_writes_var(op.il_op, sp_name, 0)) {
					/* Non-fixed stack frame invalidates entry-SP-relative slots */
					inv_out->slot_count = 0;
					inv_out->has_fp = false;
				} else {
					const char *fp_watch = inv_out->has_fp ? inv_out->fp_name : NULL;
					bool has_store = effect_has_store(op.il_op, 0);
					if (sp_name && effect_escapes_stack_reg(analysis, op.il_op, sp_name, fp_watch)) {
						inv_out->slot_count = 0;
						inv_out->has_fp = false;
					} else {
						if (inv_out->has_fp && effect_writes_var(op.il_op, inv_out->fp_name, 0)) {
							inv_out->has_fp = false;
						}
						if (otype == RZ_ANALYSIS_OP_TYPE_LEA || has_store) {
							prune_non_entry_stack_access(analysis, iaddr, otype, has_store,
								sp_name, bp_name, inv_out);
						}
					}
				}
			}
			rz_analysis_op_fini(&op);
		}
		if (inv_out->scanned_bbs) {
			ht_up_update(inv_out->scanned_bbs, b->addr, (void *)(uintptr_t)b->ninstr);
		}
	}
}
