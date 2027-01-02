// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file
 * \brief Multi-block indirect jump and obfuscated switch-table recovery (Strategies 1-4)
 */

#include "cfg_repair_private.h"
#include <string.h>

typedef enum {
	CFG_SELECT_BRANCH = 0,
	CFG_SELECT_SET_ITE,
	CFG_SELECT_SET_CAST_ITE,
	CFG_SELECT_SET_LOGOR_CAST_ITE,
	CFG_SELECT_UNLIFTED_SETCC,
} CfgRepairSelectKind;

typedef struct {
	size_t idx;
	CfgRepairSelectKind kind;
	char reg[32];
} CfgRepairSelectOp;

typedef enum {
	CFG_SELECT_PATH_ERR = 0,
	CFG_SELECT_PATH_OK,
	CFG_SELECT_PATH_INFEASIBLE,
} CfgRepairSelectPathStatus;

typedef struct {
	size_t op_idx;
	char reg[32];
	ut32 width;
	ut64 zeros;
	ut64 ones;
	ut32 unk_bits;
} CfgRepairSmallDomainCand;

static void pred_list_free(void *val) {
	CfgRepairPredList *pl = val;
	if (!pl) {
		return;
	}
	rz_pvector_fini(&pl->preds);
	free(pl);
}

static bool pred_map_add_edge(HtUP /*<CfgRepairPredList *>*/ *map, ut64 target_addr,
	const RzAnalysisBlock *src, bool from_switch) {
	if (target_addr == UT64_MAX) {
		return true;
	}
	CfgRepairPredList *pl = ht_up_find(map, target_addr, NULL);
	if (!pl) {
		pl = RZ_NEW0(CfgRepairPredList);
		if (!pl) {
			return false;
		}
		rz_pvector_init(&pl->preds, NULL);
		if (!ht_up_insert(map, target_addr, pl)) {
			rz_pvector_fini(&pl->preds);
			free(pl);
			return false;
		}
	}
	if (from_switch) {
		pl->has_switch_pred = true;
	}
	if (src->addr == target_addr) {
		pl->has_self_loop = true;
		return true;
	}
	void **it;
	rz_pvector_foreach (&pl->preds, it) {
		if (*it == src) {
			return true;
		}
	}
	return rz_pvector_push(&pl->preds, (void *)src) != NULL;
}

/**
 * \brief Build a function-wide predecessor adjacency map (target_bb_addr -> CfgRepairPredList).
 */
RZ_IPI RZ_OWN RZ_NULLABLE HtUP /*<CfgRepairPredList *>*/ *cfg_repair_pred_map_build(RZ_NONNULL const RzAnalysisFunction *fcn) {
	if (!fcn || !fcn->bbs) {
		return NULL;
	}
	HtUP *map = ht_up_new(NULL, pred_list_free);
	if (!map) {
		return NULL;
	}
	void **it;
	rz_pvector_foreach (fcn->bbs, it) {
		const RzAnalysisBlock *bb = *it;
		if (!bb) {
			continue;
		}
		if (!pred_map_add_edge(map, bb->jump, bb, false) ||
			!pred_map_add_edge(map, bb->fail, bb, false)) {
			ht_up_free(map);
			return NULL;
		}
		if (bb->switch_op && bb->switch_op->cases) {
			void **cit;
			rz_pvector_foreach (bb->switch_op->cases, cit) {
				const RzAnalysisCaseOp *cop = *cit;
				if (cop && !pred_map_add_edge(map, cop->jump, bb, true)) {
					ht_up_free(map);
					return NULL;
				}
			}
		}
	}
	return map;
}

RZ_IPI void cfg_repair_pred_map_free(RZ_NULLABLE HtUP /*<CfgRepairPredList *>*/ *pred_map) {
	ht_up_free(pred_map);
}

static bool vec_add_unique_u64_capped(RzVector /*<ut64>*/ *vec, ut64 val, size_t max_len) {
	ut64 *it;
	rz_vector_foreach (vec, it) {
		if (*it == val) {
			return true;
		}
	}
	if (rz_vector_len(vec) >= max_len) {
		return false;
	}
	return rz_vector_push(vec, &val) != NULL;
}

static size_t count_unique_u64(const RzVector /*<ut64>*/ *vec) {
	size_t n = rz_vector_len(vec);
	size_t uniq = 0;
	for (size_t i = 0; i < n; i++) {
		ut64 v = *(const ut64 *)rz_vector_index_ptr((RzVector *)vec, i);
		bool dup = false;
		for (size_t j = 0; j < i; j++) {
			if (*(const ut64 *)rz_vector_index_ptr((RzVector *)vec, j) == v) {
				dup = true;
				break;
			}
		}
		if (!dup) {
			uniq++;
		}
	}
	return uniq;
}

static bool seed_index_reg(RzAnalysis *analysis, RzILAbsState *st, const char *reg_name,
	ut32 pc_bits, ut64 idx, RZ_NULLABLE ut32 *reg_bits_out) {
	if (!reg_name || !*reg_name || pc_bits == 0 || pc_bits > 64) {
		return false;
	}
	if (!analysis->reg) {
		RzILAbsVal v;
		rz_il_abs_val_init_const(&v, pc_bits, idx);
		if (reg_bits_out) {
			*reg_bits_out = pc_bits;
		}
		return rz_il_abs_state_set_global(st, reg_name, &v);
	}
	RzRegItem *ri = rz_reg_get(analysis->reg, reg_name, RZ_REG_TYPE_GPR);
	if (!ri || ri->size <= 0 || ri->size > 64 || (ut32)ri->size > pc_bits || (ri->offset % 8) != 0) {
		return false;
	}
	ut32 reg_bits = (ut32)ri->size;
	if (reg_bits_out) {
		*reg_bits_out = reg_bits;
	}
	if (reg_bits == pc_bits) {
		RzILAbsVal v;
		rz_il_abs_val_init_const(&v, pc_bits, idx);
		return rz_il_abs_state_set_global(st, ri->name, &v);
	}
	/* Narrow low subregisters (e.g. eax/di/al on x86-64, w0 on arm64):
	 * constrain only the low reg_bits of the full-width parent register and
	 * preserve any already-proven upper bits in st without fabricating 0s.
	 * Reject high-byte / shifted subregisters (e.g. ah) and big-endian aliasing.
	 */
	if (analysis->big_endian) {
		return false;
	}
	RzRegItem *parent = rz_reg_get_at(analysis->reg, RZ_REG_TYPE_GPR, (int)pc_bits, BITS2BYTES(ri->offset));
	if (!parent || !parent->name || parent->offset != ri->offset) {
		return false;
	}
	ut64 low_mask = (1ULL << reg_bits) - 1ULL;
	ut64 old_zeros = 0;
	ut64 old_ones = 0;
	const RzILAbsVal *cur = rz_il_abs_state_get_global(st, parent->name);
	if (cur && cur->kind == RZ_IL_ABS_KNOWN_BITS && cur->width == pc_bits) {
		old_zeros = cur->data.bits.zeros;
		old_ones = cur->data.bits.ones;
	}
	ut64 new_zeros = (old_zeros & ~low_mask) | ((~idx) & low_mask);
	ut64 new_ones = (old_ones & ~low_mask) | (idx & low_mask);
	RzILAbsVal v;
	rz_il_abs_val_init_known_bits(&v, pc_bits, new_zeros, new_ones);
	if (!rz_il_abs_state_set_global(st, parent->name, &v)) {
		return false;
	}
	if (!RZ_STR_EQ(parent->name, ri->name)) {
		RzILAbsVal sub_v;
		rz_il_abs_val_init_const(&sub_v, reg_bits, idx);
		if (!rz_il_abs_state_set_global(st, ri->name, &sub_v)) {
			return false;
		}
	}
	return true;
}

static bool state_index_reg_matches(RzAnalysis *analysis, const RzILAbsState *st,
	const char *reg_name, ut32 pc_bits, ut32 reg_bits, ut64 expected) {
	const char *query_name = reg_name;
	if (analysis->reg && reg_bits < pc_bits) {
		RzRegItem *ri = rz_reg_get(analysis->reg, reg_name, RZ_REG_TYPE_GPR);
		if (!ri) {
			return false;
		}
		RzRegItem *parent = rz_reg_get_at(analysis->reg, RZ_REG_TYPE_GPR, (int)pc_bits, BITS2BYTES(ri->offset));
		if (!parent || !parent->name || parent->offset != ri->offset) {
			return false;
		}
		query_name = parent->name;
	}
	const RzILAbsVal *val = rz_il_abs_state_get_global(st, query_name);
	if (!val || val->kind != RZ_IL_ABS_KNOWN_BITS || val->width > 64) {
		return false;
	}
	ut64 mask = reg_bits >= 64 ? UT64_MAX : ((1ULL << reg_bits) - 1ULL);
	if (((val->data.bits.zeros | val->data.bits.ones) & mask) != mask) {
		return false;
	}
	return (val->data.bits.ones & mask) == (expected & mask);
}

/* Probe pred[cmp_idx .. cjmp] for a concrete index value:
 * returns 1 if branch concretely targets bb_addr, 0 if other_addr, -1 if unknown/invalid. */
static int probe_pred_branch_dir(RzAnalysis *analysis, const RzVector /*<CfgRepairLiftedInsn>*/ *cmp_ops,
	const RzAnalysisOp *cjmp, const char *cmpreg, ut32 pc_bits, ut64 probe_val,
	ut64 bb_addr, ut64 other_addr, RZ_NULLABLE ut32 *reg_bits_out) {
	RzILAbsState *st = cfg_repair_new_seeded_state(analysis, pc_bits, false);
	if (!st) {
		return -1;
	}
	ut32 reg_bits = pc_bits;
	bool ok = seed_index_reg(analysis, st, cmpreg, pc_bits, probe_val, &reg_bits);
	if (ok && reg_bits_out) {
		*reg_bits_out = reg_bits;
	}
	if (ok) {
		ok = cfg_repair_eval_ops_range_into_state_ex(analysis, NULL, NULL, &st, cmp_ops,
			0, rz_vector_len(cmp_ops), pc_bits, false, false);
	}
	/* Reject if an instruction between cmp and cjmp overwrote the index register */
	if (ok && rz_vector_len(cmp_ops) > 1 &&
		!state_index_reg_matches(analysis, st, cmpreg, pc_bits, reg_bits, probe_val)) {
		ok = false;
	}
	RzILAbsStepResult step = { 0 };
	if (ok) {
		ok = rz_il_abs_state_eval_effect(st, cjmp->il_op, &step);
	}
	rz_il_abs_state_free(st);
	if (!ok || step.unmodeled || !step.has_branch || !step.branch_known) {
		return -1;
	}
	ut64 taken = UT64_MAX;
	if (step.has_jmp) {
		if (step.jmp_is_const) {
			taken = step.jmp_target;
		}
	} else {
		taken = cjmp->fail;
	}
	if (taken == bb_addr) {
		return 1;
	}
	if (taken == other_addr) {
		return 0;
	}
	return -1;
}

static bool extract_pred_unsigned_bound(RzAnalysis *analysis, const RzAnalysisBlock *pred,
	const RzAnalysisBlock *bb, ut32 pc_bits, char *reg_buf, size_t reg_buf_sz, ut64 *max_idx_out) {
	if (!pred || pred->ninstr < 2) {
		return false;
	}
	RzAnalysisOp cjmp = { 0 };
	if (!cfg_repair_get_bb_term_op(analysis, (RzAnalysisBlock *)pred, &cjmp)) {
		return false;
	}
	int cjmp_idx = pred->ninstr - 1;
	for (int idx = pred->ninstr - 1; idx >= 0; idx--) {
		if (rz_analysis_block_get_op_addr((RzAnalysisBlock *)pred, idx) == cjmp.addr) {
			cjmp_idx = idx;
			break;
		}
	}
	bool ok = false;
	RzVector /*<CfgRepairLiftedInsn>*/ cmp_ops;
	rz_vector_init(&cmp_ops, sizeof(CfgRepairLiftedInsn), cfg_repair_lifted_insn_fini, NULL);

	if (cjmp_idx < 1 || (cjmp.type & RZ_ANALYSIS_OP_TYPE_MASK) != RZ_ANALYSIS_OP_TYPE_CJMP ||
		!cjmp.il_op || cjmp.jump == UT64_MAX || cjmp.fail == UT64_MAX || cjmp.jump == cjmp.fail) {
		goto out;
	}
	bool bb_is_jump = (cjmp.jump == bb->addr);
	bool bb_is_fail = (cjmp.fail == bb->addr);
	if (bb_is_jump == bb_is_fail) {
		goto out;
	}
	ut64 other_addr = bb_is_jump ? cjmp.fail : cjmp.jump;

	/* Syntactic condition & polarity check.
	 * Note: x86 Zydis maps unsigned JA/JBE/JAE/JB onto GT/LE/GE/LT, so we accept
	 * those alongside HI/LS/HS/LO here and prove unsignedness (rejecting signed
	 * JG/JLE/JGE/JL) via concrete RzIL boundary probes below. */
	bool inclusive = false;
	if ((bb_is_fail && (cjmp.cond == RZ_TYPE_COND_HI || cjmp.cond == RZ_TYPE_COND_GT)) ||
		(bb_is_jump && (cjmp.cond == RZ_TYPE_COND_LS || cjmp.cond == RZ_TYPE_COND_LE))) {
		inclusive = true;
	} else if ((bb_is_fail && (cjmp.cond == RZ_TYPE_COND_HS || cjmp.cond == RZ_TYPE_COND_GE)) ||
		(bb_is_jump && (cjmp.cond == RZ_TYPE_COND_LO || cjmp.cond == RZ_TYPE_COND_LT))) {
		inclusive = false;
	} else {
		goto out;
	}

	/* Locate the comparison feeding cjmp (last CMP within 4 instructions before cjmp) */
	int min_cmp_idx = cjmp_idx > 4 ? (cjmp_idx - 4) : 0;
	int cmp_idx = -1;
	ut64 cmpval = UT64_MAX;
	char cmpreg[32] = { 0 };
	for (int i = cjmp_idx - 1; i >= min_cmp_idx; i--) {
		if (rz_interrupt_is_breaked(analysis->intr)) {
			goto out;
		}
		ut64 caddr = rz_analysis_block_get_op_addr((RzAnalysisBlock *)pred, i);
		if (caddr == UT64_MAX) {
			break;
		}
		RzAnalysisOp cand = { 0 };
		if (!cfg_repair_lift_op_at(analysis, caddr,
			    RZ_ANALYSIS_OP_MASK_BASIC | RZ_ANALYSIS_OP_MASK_VAL | RZ_ANALYSIS_OP_MASK_IL, &cand)) {
			break;
		}
		if ((cand.type & RZ_ANALYSIS_OP_TYPE_MASK) == RZ_ANALYSIS_OP_TYPE_CMP && cand.il_op) {
			const char *rname = NULL;
			if (cand.dst && !cand.dst->memref && cand.dst->reg && cand.dst->reg->name) {
				rname = cand.dst->reg->name;
			} else if (cand.src[0] && !cand.src[0]->memref && cand.src[0]->reg && cand.src[0]->reg->name) {
				rname = cand.src[0]->reg->name;
			} else if (cand.reg) {
				rname = cand.reg;
			}
			ut64 val = UT64_MAX;
			if (cand.val != UT64_MAX) {
				val = cand.val;
			} else if (cand.src[1] && cand.src[1]->type == RZ_ANALYSIS_VAL_IMM) {
				val = (ut64)cand.src[1]->imm;
			} else if (cand.ptr != UT64_MAX) {
				val = cand.ptr;
			}
			if (rname && *rname && val > 0 && val <= CFG_REPAIR_MAX_ENUM_CASES) {
				rz_str_ncpy(cmpreg, rname, sizeof(cmpreg));
				cmpval = val;
				cmp_idx = i;
			}
			rz_analysis_op_fini(&cand);
			break;
		}
		rz_analysis_op_fini(&cand);
	}
	if (cmp_idx < 0 || cmpval == 0 || cmpval == UT64_MAX) {
		goto out;
	}
	ut64 max_idx = inclusive ? cmpval : (cmpval - 1);
	if (max_idx >= CFG_REPAIR_MAX_ENUM_CASES) {
		goto out;
	}

	/* Lift pred[cmp_idx .. cjmp_idx - 1] once for semantic boundary probing */
	for (int i = cmp_idx; i < cjmp_idx; i++) {
		if (rz_interrupt_is_breaked(analysis->intr)) {
			goto out;
		}
		ut64 iaddr = rz_analysis_block_get_op_addr((RzAnalysisBlock *)pred, i);
		if (iaddr == UT64_MAX) {
			goto out;
		}
		CfgRepairLiftedInsn item = { 0 };
		item.valid = cfg_repair_lift_insn_at(analysis, iaddr, &item.op);
		if (!item.valid || !rz_vector_push(&cmp_ops, &item)) {
			if (item.valid) {
				rz_analysis_op_fini(&item.op);
			}
			goto out;
		}
	}

	/* Semantically prove unsigned [0..max_idx] bound on pred[cmp_idx..cjmp]:
	 * - 0 and max_idx MUST enter bb
	 * - (max_idx + 1), INT_MIN, and UINT_MAX (-1) MUST take other_addr (rejects signed jg/jge/jl/jle) */
	ut32 reg_bits = pc_bits;
	if (probe_pred_branch_dir(analysis, &cmp_ops, &cjmp, cmpreg, pc_bits, 0,
		    bb->addr, other_addr, &reg_bits) != 1) {
		goto out;
	}
	if (reg_bits < 8 || reg_bits > 64) {
		goto out;
	}
	ut64 v_sign = 1ULL << (reg_bits - 1);
	ut64 v_max = reg_bits == 64 ? UT64_MAX : ((1ULL << reg_bits) - 1ULL);
	if (max_idx + 1 >= v_sign) {
		goto out;
	}
	if (max_idx > 0 &&
		probe_pred_branch_dir(analysis, &cmp_ops, &cjmp, cmpreg, pc_bits, max_idx,
			bb->addr, other_addr, NULL) != 1) {
		goto out;
	}
	if (probe_pred_branch_dir(analysis, &cmp_ops, &cjmp, cmpreg, pc_bits, max_idx + 1,
		    bb->addr, other_addr, NULL) != 0) {
		goto out;
	}
	if (probe_pred_branch_dir(analysis, &cmp_ops, &cjmp, cmpreg, pc_bits, v_sign,
		    bb->addr, other_addr, NULL) != 0) {
		goto out;
	}
	if (probe_pred_branch_dir(analysis, &cmp_ops, &cjmp, cmpreg, pc_bits, v_max,
		    bb->addr, other_addr, NULL) != 0) {
		goto out;
	}

	rz_str_ncpy(reg_buf, cmpreg, reg_buf_sz);
	*max_idx_out = max_idx;
	ok = true;
out:
	rz_vector_fini(&cmp_ops);
	rz_analysis_op_fini(&cjmp);
	return ok;
}

static bool try_enumerate_bounded_table(RzAnalysis *analysis, const RzAnalysisBlock *pred,
	const RzVector /*<CfgRepairLiftedInsn>*/ *bb_ops, const RzAnalysisOp *eval_term,
	const char *cmpreg, ut64 max_idx, ut32 pc_bits, ut32 max_win,
	bool allow_rw_rdata_tbl, RzVector /*<ut64>*/ *targets_out) {
	if (!pred || !cmpreg || max_idx >= CFG_REPAIR_MAX_ENUM_CASES) {
		return false;
	}
	RzILAbsState *pred_state = cfg_repair_new_seeded_state(analysis, pc_bits, allow_rw_rdata_tbl);
	if (!pred_state) {
		return false;
	}
	bool ok = cfg_repair_eval_bb_prefix_into_state_ex(analysis, NULL, NULL, &pred_state, pred,
		UT64_MAX, pc_bits, max_win, false, allow_rw_rdata_tbl);
	if (!ok) {
		rz_il_abs_state_free(pred_state);
		return false;
	}

	RzVector /*<ut64>*/ tmp;
	rz_vector_init(&tmp, sizeof(ut64), NULL, NULL);
	bool res = false;
	size_t n_bb_ops = rz_vector_len(bb_ops);

	for (ut64 idx = 0; idx <= max_idx; idx++) {
		if (rz_interrupt_is_breaked(analysis->intr)) {
			goto out;
		}
		RzILAbsState *st = rz_il_abs_state_clone(pred_state);
		if (!st) {
			goto out;
		}
		bool step_ok = seed_index_reg(analysis, st, cmpreg, pc_bits, idx, NULL);
		if (step_ok) {
			step_ok = cfg_repair_eval_ops_range_into_state_ex(analysis, NULL, NULL, &st, bb_ops,
				0, n_bb_ops, pc_bits, false, allow_rw_rdata_tbl);
		}
		RzILAbsStepResult step = { 0 };
		if (step_ok) {
			step_ok = cfg_repair_eval_term_op_in_state(analysis, st, eval_term, &step);
		}
		rz_il_abs_state_free(st);
		if (!step_ok || step.unmodeled || !step.has_jmp || !step.jmp_is_const ||
			step.jmp_target == eval_term->addr ||
			!rz_analysis_cfg_repair_is_valid_target(analysis, step.jmp_target)) {
			goto out;
		}
		if (!rz_vector_push(&tmp, &step.jmp_target)) {
			goto out;
		}
	}

	/* Writable PE .rdata probing is strictly reserved for validated multi-target jump tables */
	if (allow_rw_rdata_tbl && count_unique_u64(&tmp) < 2) {
		goto out;
	}

	ut64 *t;
	rz_vector_foreach (&tmp, t) {
		if (!rz_vector_push(targets_out, t)) {
			goto out;
		}
	}
	res = rz_vector_len(targets_out) > 0;
out:
	rz_vector_fini(&tmp);
	rz_il_abs_state_free(pred_state);
	return res;
}

static bool eval_single_pred_chain_into_state(RzAnalysis *analysis, const RzAnalysisFunction *fcn,
	RZ_NULLABLE HtUP /*<CfgRepairPredList *>*/ *pred_map,
	RZ_NULLABLE const CfgRepairFcnInvariants *inv,
	const RzAnalysisBlock *pred, RzILAbsState **st_ptr, ut32 pc_bits, ut32 max_win,
	bool preserve_callee_saved, bool allow_rw_rdata_tbl) {
	/* Walk back up to 3 single-predecessor ancestors in O(1) via pred_map */
	const RzAnalysisBlock *chain[4];
	size_t depth = 0;
	const RzAnalysisBlock *cur = pred;
	while (cur && depth < 4) {
		if (rz_interrupt_is_breaked(analysis->intr)) {
			return false;
		}
		bool dup = false;
		for (size_t k = 0; k < depth; k++) {
			if (chain[k] == cur) {
				dup = true;
				break;
			}
		}
		if (dup) {
			break;
		}
		chain[depth++] = cur;
		if (cur->addr == fcn->addr || !pred_map) {
			break;
		}
		CfgRepairPredList *pl = ht_up_find(pred_map, cur->addr, NULL);
		if (!pl || pl->has_self_loop || rz_pvector_len(&pl->preds) != 1) {
			break;
		}
		cur = rz_pvector_at(&pl->preds, 0);
	}
	for (size_t idx = depth; idx > 0; idx--) {
		if (!cfg_repair_eval_bb_prefix_into_state_ex(analysis, fcn, inv, st_ptr, chain[idx - 1],
			    UT64_MAX, pc_bits, max_win, preserve_callee_saved, allow_rw_rdata_tbl)) {
			return false;
		}
	}
	return true;
}

/* Classify binary-select instructions:
 * - BRANCH (x86 cmovcc)
 * - SET(v, ITE(c, x, y)) (ARM64 64-bit csel/csinc/csinv/csneg/cset/csetm, lifted setcc)
 * - SET(v, CAST(len, fill, ITE(c, x, y))) (ARM64 32-bit csel w0, w1, w2)
 * - SET(v, LOGOR(hi, CAST(len, fill, ITE(c, x, y)))) (lifted x86 8-bit setcc)
 * - Unlifted x86 8-bit setcc (RZ_IL_OP_EMPTY + RZ_ANALYSIS_OP_TYPE_CMOV) */
static bool is_binary_select_insn(RzAnalysis *analysis, const RzAnalysisOp *op, ut32 pc_bits,
	CfgRepairSelectOp *out) {
	if (!op || !op->il_op) {
		return false;
	}
	const RzILOpEffect *eff = op->il_op;
	if (eff->code == RZ_IL_OP_BRANCH && eff->op.branch.true_eff && eff->op.branch.false_eff) {
		out->kind = CFG_SELECT_BRANCH;
		out->reg[0] = '\0';
		return true;
	}
	if (eff->code == RZ_IL_OP_SET && !eff->op.set.is_local && eff->op.set.v && eff->op.set.x) {
		const RzILOpPure *rhs = eff->op.set.x;
		if (rhs->code == RZ_IL_OP_ITE) {
			out->kind = CFG_SELECT_SET_ITE;
			rz_str_ncpy(out->reg, eff->op.set.v, sizeof(out->reg));
			return true;
		}
		if (rhs->code == RZ_IL_OP_CAST && rhs->op.cast.fill &&
			rhs->op.cast.val && rhs->op.cast.val->code == RZ_IL_OP_ITE) {
			out->kind = CFG_SELECT_SET_CAST_ITE;
			rz_str_ncpy(out->reg, eff->op.set.v, sizeof(out->reg));
			return true;
		}
		if (rhs->code == RZ_IL_OP_LOGOR && rhs->op.logor.x && rhs->op.logor.y &&
			rhs->op.logor.y->code == RZ_IL_OP_CAST && rhs->op.logor.y->op.cast.fill &&
			rhs->op.logor.y->op.cast.val &&
			rhs->op.logor.y->op.cast.val->code == RZ_IL_OP_ITE) {
			out->kind = CFG_SELECT_SET_LOGOR_CAST_ITE;
			rz_str_ncpy(out->reg, eff->op.set.v, sizeof(out->reg));
			return true;
		}
	}
	if (eff->code == RZ_IL_OP_EMPTY && (op->type & RZ_ANALYSIS_OP_TYPE_MASK) == RZ_ANALYSIS_OP_TYPE_CMOV) {
		char parent_reg[32] = { 0 };
		if (cfg_repair_classify_empty_il_op(analysis, op->addr, pc_bits,
			    parent_reg, sizeof(parent_reg), NULL, NULL, NULL) == CFG_EMPTY_OP_SETCC &&
			parent_reg[0]) {
			out->kind = CFG_SELECT_UNLIFTED_SETCC;
			rz_str_ncpy(out->reg, parent_reg, sizeof(out->reg));
			return true;
		}
	}
	return false;
}

static bool cond_arm_is_feasible(RzILAbsState *st, RZ_NULLABLE const RzILOpPure *cond, int dir) {
	if (!cond) {
		return true;
	}
	RzILAbsVal cval = { 0 };
	rz_il_abs_state_eval_pure(st, cond, &cval);
	bool feasible = rz_il_abs_val_may_be_bool(&cval, dir != 0);
	rz_il_abs_val_fini(&cval);
	return feasible;
}

static CfgRepairSelectPathStatus eval_multi_select_path(RzAnalysis *analysis, const RzAnalysisFunction *fcn,
	const RzILAbsState *entry_state, RZ_NULLABLE const CfgRepairFcnInvariants *inv,
	const RzVector /*<CfgRepairLiftedInsn>*/ *bb_ops,
	const CfgRepairSelectOp *sels, size_t n_sels, ut32 dir_mask,
	const RzAnalysisOp *eval_term, ut32 pc_bits, bool allow_rw_rdata_tbl, ut64 *target_out) {
	RzILAbsState *st = rz_il_abs_state_clone(entry_state);
	if (!st) {
		return CFG_SELECT_PATH_ERR;
	}
	bool preserve_cs = inv != NULL;
	bool ok = true;
	size_t cursor = 0;
	for (size_t si = 0; ok && si < n_sels; si++) {
		const CfgRepairSelectOp *so = &sels[si];
		ok = cfg_repair_eval_ops_range_into_state_ex(analysis, fcn, inv, &st, bb_ops,
			cursor, so->idx, pc_bits, preserve_cs, allow_rw_rdata_tbl);
		if (!ok) {
			break;
		}
		int dir = (dir_mask >> si) & 1;
		const CfgRepairLiftedInsn *sel = rz_vector_index_ptr((RzVector *)bb_ops, so->idx);
		if (!sel || !sel->op.il_op) {
			ok = false;
			break;
		}
		const RzILOpEffect *eff = sel->op.il_op;
		switch (so->kind) {
		case CFG_SELECT_BRANCH: {
			if (!cond_arm_is_feasible(st, eff->op.branch.condition, dir)) {
				rz_il_abs_state_free(st);
				return CFG_SELECT_PATH_INFEASIBLE;
			}
			const RzILOpEffect *chosen = dir ? eff->op.branch.true_eff : eff->op.branch.false_eff;
			RzILAbsStepResult sstep = { 0 };
			ok = rz_il_abs_state_eval_effect(st, chosen, &sstep) && !sstep.unmodeled;
			break;
		}
		case CFG_SELECT_SET_ITE: {
			const RzILOpPure *ite = eff->op.set.x;
			if (!cond_arm_is_feasible(st, ite->op.ite.condition, dir)) {
				rz_il_abs_state_free(st);
				return CFG_SELECT_PATH_INFEASIBLE;
			}
			const RzILOpPure *arm = dir ? ite->op.ite.x : ite->op.ite.y;
			RzILAbsVal val = { 0 };
			rz_il_abs_state_eval_pure(st, arm, &val);
			ok = rz_il_abs_state_set_global(st, eff->op.set.v, &val);
			rz_il_abs_val_fini(&val);
			break;
		}
		case CFG_SELECT_SET_CAST_ITE: {
			const RzILOpPure *cast = eff->op.set.x;
			const RzILOpPure *ite = cast->op.cast.val;
			if (!cond_arm_is_feasible(st, ite->op.ite.condition, dir)) {
				rz_il_abs_state_free(st);
				return CFG_SELECT_PATH_INFEASIBLE;
			}
			const RzILOpPure *arm = dir ? ite->op.ite.x : ite->op.ite.y;
			RzILAbsVal val = { 0 };
			RzILAbsVal fill = { 0 };
			rz_il_abs_state_eval_pure(st, arm, &val);
			rz_il_abs_state_eval_pure(st, cast->op.cast.fill, &fill);
			rz_il_abs_val_eval_cast(cast->op.cast.length, &fill, &val);
			ok = rz_il_abs_state_set_global(st, eff->op.set.v, &val);
			rz_il_abs_val_fini(&fill);
			rz_il_abs_val_fini(&val);
			break;
		}
		case CFG_SELECT_SET_LOGOR_CAST_ITE: {
			const RzILOpPure *logor = eff->op.set.x;
			const RzILOpPure *cast = logor->op.logor.y;
			const RzILOpPure *ite = cast->op.cast.val;
			if (!cond_arm_is_feasible(st, ite->op.ite.condition, dir)) {
				rz_il_abs_state_free(st);
				return CFG_SELECT_PATH_INFEASIBLE;
			}
			const RzILOpPure *arm = dir ? ite->op.ite.x : ite->op.ite.y;
			RzILAbsVal hi = { 0 };
			RzILAbsVal val = { 0 };
			RzILAbsVal fill = { 0 };
			rz_il_abs_state_eval_pure(st, logor->op.logor.x, &hi);
			rz_il_abs_state_eval_pure(st, arm, &val);
			rz_il_abs_state_eval_pure(st, cast->op.cast.fill, &fill);
			rz_il_abs_val_eval_cast(cast->op.cast.length, &fill, &val);
			rz_il_abs_val_eval_binop(RZ_IL_OP_LOGOR, &hi, &val);
			ok = rz_il_abs_state_set_global(st, eff->op.set.v, &hi);
			rz_il_abs_val_fini(&fill);
			rz_il_abs_val_fini(&val);
			rz_il_abs_val_fini(&hi);
			break;
		}
		case CFG_SELECT_UNLIFTED_SETCC: {
			if (!so->reg[0]) {
				ok = false;
				break;
			}
			const RzILAbsVal *cur = rz_il_abs_state_get_global(st, so->reg);
			ut64 old_zeros = 0;
			ut64 old_ones = 0;
			if (cur && cur->kind == RZ_IL_ABS_KNOWN_BITS && cur->width == pc_bits) {
				old_zeros = cur->data.bits.zeros;
				old_ones = cur->data.bits.ones;
			}
			ut64 low_mask = 0xffULL;
			ut64 val = dir ? 1ULL : 0ULL;
			ut64 new_zeros = (old_zeros & ~low_mask) | ((~val) & low_mask);
			ut64 new_ones = (old_ones & ~low_mask) | (val & low_mask);
			RzILAbsVal v;
			rz_il_abs_val_init_known_bits(&v, pc_bits, new_zeros, new_ones);
			ok = rz_il_abs_state_set_global(st, so->reg, &v);
			break;
		}
		default:
			ok = false;
			break;
		}
		cursor = so->idx + 1;
	}
	if (ok) {
		ok = cfg_repair_eval_ops_range_into_state_ex(analysis, fcn, inv, &st, bb_ops,
			cursor, rz_vector_len(bb_ops), pc_bits, preserve_cs, allow_rw_rdata_tbl);
	}
	RzILAbsStepResult step = { 0 };
	if (ok) {
		ok = cfg_repair_eval_term_op_in_state(analysis, st, eval_term, &step);
	}
	rz_il_abs_state_free(st);
	if (!ok || step.unmodeled || !step.has_jmp || !step.jmp_is_const ||
		step.jmp_target == eval_term->addr ||
		!rz_analysis_cfg_repair_is_valid_target(analysis, step.jmp_target)) {
		return CFG_SELECT_PATH_ERR;
	}
	*target_out = step.jmp_target;
	return CFG_SELECT_PATH_OK;
}

static bool try_resolve_binary_select_indirect(RzAnalysis *analysis, const RzAnalysisFunction *fcn,
	RZ_NULLABLE HtUP /*<CfgRepairPredList *>*/ *pred_map,
	const RzVector /*<CfgRepairLiftedInsn>*/ *bb_ops, const RzAnalysisOp *eval_term,
	const RzAnalysisBlock *const *preds, size_t n_preds,
	RZ_NULLABLE const CfgRepairFcnInvariants *inv, ut32 pc_bits, ut32 max_win,
	bool allow_rw_rdata_tbl, RzVector /*<ut64>*/ *targets_out) {
	/* Collect up to CFG_REPAIR_MAX_SELECTS binary-select ops near the end of bb_ops */
	size_t n_ops = rz_vector_len(bb_ops);
	CfgRepairSelectOp rev_sels[CFG_REPAIR_MAX_SELECTS];
	size_t n_rev = 0;
	for (size_t i = n_ops; i > 0 && n_rev < CFG_REPAIR_MAX_SELECTS; i--) {
		const CfgRepairLiftedInsn *li = rz_vector_index_ptr((RzVector *)bb_ops, i - 1);
		CfgRepairSelectOp cand = { 0 };
		if (li && is_binary_select_insn(analysis, &li->op, pc_bits, &cand)) {
			cand.idx = i - 1;
			rev_sels[n_rev++] = cand;
		}
	}
	if (n_rev == 0) {
		return false;
	}

	/* Evaluate each predecessor's exit state ONCE and clone per select mask */
	bool preserve_cs = inv != NULL;
	size_t n_states = n_preds > 0 ? n_preds : 1;
	if (n_states > CFG_REPAIR_MAX_PREDS) {
		return false;
	}
	RzILAbsState *entry_states[CFG_REPAIR_MAX_PREDS] = { 0 };
	for (size_t si = 0; si < n_states; si++) {
		if (rz_interrupt_is_breaked(analysis->intr)) {
			goto cleanup;
		}
		entry_states[si] = cfg_repair_new_seeded_state(analysis, pc_bits, allow_rw_rdata_tbl);
		if (!entry_states[si] ||
			!cfg_repair_seed_invariants_into_state(analysis, entry_states[si], pc_bits, inv)) {
			goto cleanup;
		}
		if (n_preds > 0) {
			if (!eval_single_pred_chain_into_state(analysis, fcn, pred_map, inv, preds[si],
				    &entry_states[si], pc_bits, max_win, preserve_cs, allow_rw_rdata_tbl)) {
				goto cleanup;
			}
		}
	}

	RzVector /*<ut64>*/ found;
	rz_vector_init(&found, sizeof(ut64), NULL, NULL);
	bool resolved = false;

	/* Try k = 1 (last select, 2 paths), then k = 2 (4 paths), then k = 3 (8 paths) */
	for (size_t k = 1; k <= n_rev && !resolved; k++) {
		CfgRepairSelectOp sels[CFG_REPAIR_MAX_SELECTS];
		for (size_t j = 0; j < k; j++) {
			sels[j] = rev_sels[k - 1 - j]; /* ascending op order */
		}
		ut32 n_combos = 1U << k;
		rz_vector_clear(&found);
		bool ok_k = true;
		for (size_t si = 0; ok_k && si < n_states; si++) {
			size_t feasible_for_pred = 0;
			for (ut32 mask = 0; ok_k && mask < n_combos; mask++) {
				if (rz_interrupt_is_breaked(analysis->intr)) {
					ok_k = false;
					break;
				}
				ut64 t = UT64_MAX;
				CfgRepairSelectPathStatus st_path = eval_multi_select_path(analysis, fcn,
					entry_states[si], inv, bb_ops, sels, k, mask, eval_term,
					pc_bits, allow_rw_rdata_tbl, &t);
				if (st_path == CFG_SELECT_PATH_INFEASIBLE) {
					continue;
				}
				if (st_path != CFG_SELECT_PATH_OK ||
					!vec_add_unique_u64_capped(&found, t, CFG_REPAIR_MAX_TARGETS)) {
					ok_k = false;
					break;
				}
				feasible_for_pred++;
			}
			if (feasible_for_pred == 0) {
				ok_k = false;
			}
		}
		size_t min_targets = allow_rw_rdata_tbl ? 2 : 1;
		if (ok_k && rz_vector_len(&found) >= min_targets) {
			ut64 *t;
			resolved = true;
			rz_vector_foreach (&found, t) {
				if (!rz_vector_push(targets_out, t)) {
					resolved = false;
					break;
				}
			}
		}
	}

	rz_vector_fini(&found);
	for (size_t si = 0; si < n_states; si++) {
		rz_il_abs_state_free(entry_states[si]);
	}
	return resolved;

cleanup:
	for (size_t si = 0; si < n_states; si++) {
		rz_il_abs_state_free(entry_states[si]);
	}
	return false;
}

static ut32 popcount_u64(ut64 x) {
	ut32 c = 0;
	while (x) {
		x &= x - 1;
		c++;
	}
	return c;
}

static void record_effect_small_domains(const RzAnalysis *analysis, const RzILAbsState *st,
	const RzILOpEffect *eff, size_t op_idx, CfgRepairSmallDomainCand *cands, size_t *n_cands, int depth) {
	if (!eff || !st || depth > 16) {
		return;
	}
	switch (eff->code) {
	case RZ_IL_OP_SET: {
		if (eff->op.set.is_local || !eff->op.set.v) {
			return;
		}
		if (analysis->reg) {
			RzRegItem *ri = rz_reg_get(analysis->reg, eff->op.set.v, RZ_REG_TYPE_GPR);
			if (!ri) {
				return;
			}
			const char *sp = rz_reg_get_name(analysis->reg, RZ_REG_NAME_SP);
			const char *pc = rz_reg_get_name(analysis->reg, RZ_REG_NAME_PC);
			if ((sp && RZ_STR_EQ(eff->op.set.v, sp)) || (pc && RZ_STR_EQ(eff->op.set.v, pc))) {
				return;
			}
		}
		const RzILAbsVal *val = rz_il_abs_state_get_global(st, eff->op.set.v);
		if (!val || val->kind != RZ_IL_ABS_KNOWN_BITS || val->width == 0 || val->width > 64) {
			return;
		}
		ut64 wmask = val->width == 64 ? UT64_MAX : ((1ULL << val->width) - 1ULL);
		ut64 unk = (~(val->data.bits.zeros | val->data.bits.ones)) & wmask;
		ut32 n_unk = popcount_u64(unk);
		if (n_unk < 1 || n_unk > CFG_REPAIR_MAX_DOMAIN_UNK_BITS) {
			return;
		}
		CfgRepairSmallDomainCand cand = { 0 };
		cand.op_idx = op_idx;
		rz_str_ncpy(cand.reg, eff->op.set.v, sizeof(cand.reg));
		cand.width = val->width;
		cand.zeros = val->data.bits.zeros & wmask;
		cand.ones = val->data.bits.ones & wmask;
		cand.unk_bits = n_unk;
		if (*n_cands < CFG_REPAIR_MAX_DOMAIN_CANDS) {
			cands[(*n_cands)++] = cand;
		} else {
			memmove(cands, cands + 1, (CFG_REPAIR_MAX_DOMAIN_CANDS - 1) * sizeof(*cands));
			cands[CFG_REPAIR_MAX_DOMAIN_CANDS - 1] = cand;
		}
		break;
	}
	case RZ_IL_OP_SEQ:
		record_effect_small_domains(analysis, st, eff->op.seq.x, op_idx, cands, n_cands, depth + 1);
		record_effect_small_domains(analysis, st, eff->op.seq.y, op_idx, cands, n_cands, depth + 1);
		break;
	default:
		break;
	}
}

/* Strategy 4: Soundly enumerate a GPR whose known-bits mask has <= 5 unknown bits (<= 32 values),
 * e.g. masked switch indices followed by MBA/opaque-zero arithmetic such as
 * ((edx >> 29) & 3) + C1 + C2 where C1 + C2 == 0 mod 2^32. */
static bool try_resolve_small_domain_indirect(RzAnalysis *analysis, const RzAnalysisFunction *fcn,
	RZ_NULLABLE HtUP /*<CfgRepairPredList *>*/ *pred_map,
	const RzVector /*<CfgRepairLiftedInsn>*/ *bb_ops, const RzAnalysisOp *eval_term,
	RZ_NULLABLE const RzAnalysisBlock *pred, RZ_NULLABLE const CfgRepairFcnInvariants *inv,
	ut32 pc_bits, ut32 max_win, bool allow_rw_rdata_tbl, RzVector /*<ut64>*/ *targets_out) {
	RzILAbsState *entry_st = NULL;
	RzILAbsState *st = NULL;
	RzVector /*<ut64>*/ found;
	rz_vector_init(&found, sizeof(ut64), NULL, NULL);
	bool resolved = false;
	bool preserve_cs = inv != NULL;

	entry_st = cfg_repair_new_seeded_state(analysis, pc_bits, allow_rw_rdata_tbl);
	if (!entry_st || !cfg_repair_seed_invariants_into_state(analysis, entry_st, pc_bits, inv)) {
		goto beach;
	}
	if (pred && !eval_single_pred_chain_into_state(analysis, fcn, pred_map, inv, pred, &entry_st, pc_bits, max_win, preserve_cs, allow_rw_rdata_tbl)) {
		goto beach;
	}
	st = rz_il_abs_state_clone(entry_st);
	if (!st) {
		goto beach;
	}

	CfgRepairSmallDomainCand cands[CFG_REPAIR_MAX_DOMAIN_CANDS];
	size_t n_cands = 0;
	size_t n_ops = rz_vector_len(bb_ops);
	for (size_t i = 0; i < n_ops; i++) {
		if (rz_interrupt_is_breaked(analysis->intr)) {
			goto beach;
		}
		const CfgRepairLiftedInsn *li = rz_vector_index_ptr((RzVector *)bb_ops, i);
		if (!li || !cfg_repair_eval_lifted_op_into_state_ex(analysis, fcn, inv, &st, li, pc_bits, preserve_cs, allow_rw_rdata_tbl)) {
			goto beach;
		}
		if (li->valid && li->op.il_op) {
			record_effect_small_domains(analysis, st, li->op.il_op, i, cands, &n_cands, 0);
		}
	}
	rz_il_abs_state_free(st);
	st = NULL;

	for (size_t ci = n_cands; ci > 0 && !resolved; ci--) {
		const CfgRepairSmallDomainCand *cand = &cands[ci - 1];
		ut64 wmask = cand->width == 64 ? UT64_MAX : ((1ULL << cand->width) - 1ULL);
		ut64 unk = (~(cand->zeros | cand->ones)) & wmask;
		ut32 bit_pos[CFG_REPAIR_MAX_DOMAIN_UNK_BITS];
		ut32 nb = 0;
		for (ut32 b = 0; b < cand->width && nb < CFG_REPAIR_MAX_DOMAIN_UNK_BITS; b++) {
			if ((unk >> b) & 1ULL) {
				bit_pos[nb++] = b;
			}
		}
		if (nb == 0 || nb != cand->unk_bits) {
			continue;
		}
		RzILAbsState *base = rz_il_abs_state_clone(entry_st);
		if (!base) {
			continue;
		}
		bool ok_base = cfg_repair_eval_ops_range_into_state_ex(analysis, fcn, inv, &base, bb_ops,
			0, cand->op_idx + 1, pc_bits, preserve_cs, allow_rw_rdata_tbl);
		if (!ok_base) {
			rz_il_abs_state_free(base);
			continue;
		}

		ut32 n_vals = 1U << nb;
		rz_vector_clear(&found);
		bool all_ok = true;
		for (ut32 m = 0; all_ok && m < n_vals; m++) {
			if (rz_interrupt_is_breaked(analysis->intr)) {
				all_ok = false;
				break;
			}
			ut64 concrete = cand->ones;
			for (ut32 j = 0; j < nb; j++) {
				if ((m >> j) & 1U) {
					concrete |= (1ULL << bit_pos[j]);
				}
			}
			RzILAbsState *cur = rz_il_abs_state_clone(base);
			if (!cur) {
				all_ok = false;
				break;
			}
			RzILAbsVal cv;
			rz_il_abs_val_init_const(&cv, cand->width, concrete);
			bool step_ok = rz_il_abs_state_set_global(cur, cand->reg, &cv);
			if (step_ok) {
				step_ok = cfg_repair_eval_ops_range_into_state_ex(analysis, fcn, inv, &cur, bb_ops,
					cand->op_idx + 1, n_ops, pc_bits, preserve_cs, allow_rw_rdata_tbl);
			}
			RzILAbsStepResult step = { 0 };
			if (step_ok) {
				step_ok = cfg_repair_eval_term_op_in_state(analysis, cur, eval_term, &step);
			}
			rz_il_abs_state_free(cur);
			if (!step_ok || step.unmodeled || !step.has_jmp || !step.jmp_is_const ||
				step.jmp_target == eval_term->addr ||
				!rz_analysis_cfg_repair_is_valid_target(analysis, step.jmp_target)) {
				all_ok = false;
				break;
			}
			if (!vec_add_unique_u64_capped(&found, step.jmp_target, CFG_REPAIR_MAX_ENUM_CASES)) {
				all_ok = false;
				break;
			}
		}
		rz_il_abs_state_free(base);
		size_t min_targets = allow_rw_rdata_tbl ? 2 : 1;
		if (all_ok && rz_vector_len(&found) >= min_targets) {
			ut64 *t;
			resolved = true;
			rz_vector_foreach (&found, t) {
				if (!rz_vector_push(targets_out, t)) {
					resolved = false;
					break;
				}
			}
		}
	}

beach:
	rz_il_abs_state_free(st);
	rz_il_abs_state_free(entry_st);
	rz_vector_fini(&found);
	return resolved;
}

static bool try_strategy1_pred_slicing(RzAnalysis *analysis,
	const RzVector /*<CfgRepairLiftedInsn>*/ *bb_ops, const RzAnalysisOp *eval_term,
	const RzAnalysisBlock *const *preds, size_t n_preds,
	ut32 pc_bits, ut32 max_win, RzVector /*<ut64>*/ *targets_out) {
	RzVector /*<ut64>*/ found;
	rz_vector_init(&found, sizeof(ut64), NULL, NULL);
	size_t n_bb_ops = rz_vector_len(bb_ops);
	bool all_proven = true;
	for (size_t i = 0; all_proven && i < n_preds; i++) {
		if (rz_interrupt_is_breaked(analysis->intr)) {
			all_proven = false;
			break;
		}
		RzILAbsState *st = cfg_repair_new_seeded_state(analysis, pc_bits, false);
		if (!st) {
			all_proven = false;
			break;
		}
		bool ok = cfg_repair_eval_bb_prefix_into_state_ex(analysis, NULL, NULL, &st, preds[i],
			UT64_MAX, pc_bits, max_win, false, false);
		if (ok) {
			ok = cfg_repair_eval_ops_range_into_state_ex(analysis, NULL, NULL, &st, bb_ops,
				0, n_bb_ops, pc_bits, false, false);
		}
		RzILAbsStepResult step = { 0 };
		if (ok) {
			ok = cfg_repair_eval_term_op_in_state(analysis, st, eval_term, &step);
		}
		rz_il_abs_state_free(st);
		if (!ok || step.unmodeled || !step.has_jmp || !step.jmp_is_const ||
			step.jmp_target == eval_term->addr ||
			!rz_analysis_cfg_repair_is_valid_target(analysis, step.jmp_target)) {
			all_proven = false;
			break;
		}
		if (!vec_add_unique_u64_capped(&found, step.jmp_target, CFG_REPAIR_MAX_TARGETS)) {
			all_proven = false;
			break;
		}
	}
	bool res = false;
	if (all_proven && rz_vector_len(&found) > 0) {
		ut64 *t;
		res = true;
		rz_vector_foreach (&found, t) {
			if (!rz_vector_push(targets_out, t)) {
				res = false;
				break;
			}
		}
	}
	rz_vector_fini(&found);
	return res;
}

static bool resolve_intrablock_with_ops(RzAnalysis *analysis, const RzAnalysisFunction *fcn,
	const RzVector /*<CfgRepairLiftedInsn>*/ *bb_ops, const RzAnalysisOp *eval_term,
	ut32 pc_bits, ut32 eval_win, bool allow_rw_rdata_tbl, RzVector /*<ut64>*/ *targets_out) {
	if (try_resolve_binary_select_indirect(analysis, fcn, NULL, bb_ops, eval_term,
		    NULL, 0, NULL, pc_bits, eval_win, allow_rw_rdata_tbl, targets_out)) {
		return true;
	}
	return try_resolve_small_domain_indirect(analysis, fcn, NULL, bb_ops, eval_term,
		NULL, NULL, pc_bits, eval_win, allow_rw_rdata_tbl, targets_out);
}

/**
 * \brief Resolve an indirect jump strictly from open-world intra-block semantics
 * (no predecessor slicing and no whole-function invariants).
 */
RZ_IPI bool cfg_repair_resolve_indirect_intrablock(RZ_NONNULL RzAnalysis *analysis,
	RZ_NONNULL const RzAnalysisFunction *fcn, RZ_NONNULL const RzAnalysisBlock *bb,
	RZ_NONNULL const RzAnalysisOp *term_op, RZ_OUT RZ_NONNULL RzVector /*<ut64>*/ *targets_out) {
	rz_return_val_if_fail(analysis && fcn && bb && term_op && targets_out, false);
	if (!analysis->cur || !analysis->cur->il_config || !analysis->iob.io) {
		return false;
	}
	ut32 pc_bits = analysis->bits > 0 ? (ut32)analysis->bits : 64;
	ut32 max_win = analysis->opt.deobf_max_window ? analysis->opt.deobf_max_window : CFG_REPAIR_DEFAULT_WINDOW;
	if (max_win > CFG_REPAIR_MAX_WINDOW) {
		max_win = CFG_REPAIR_MAX_WINDOW;
	}
	ut32 eval_win = bb->addr == fcn->addr ? CFG_REPAIR_MAX_WINDOW : max_win;

	RzVector /*<CfgRepairLiftedInsn>*/ bb_ops;
	rz_vector_init(&bb_ops, sizeof(CfgRepairLiftedInsn), cfg_repair_lifted_insn_fini, NULL);
	RzAnalysisOp term_lifted = { 0 };
	const RzAnalysisOp *eval_term = term_op;
	bool ok = false;

	if (!cfg_repair_lift_bb_prefix_ops(analysis, bb, term_op->addr, eval_win, &bb_ops)) {
		goto out;
	}
	if (!term_op->il_op) {
		if (!cfg_repair_lift_insn_at(analysis, term_op->addr, &term_lifted) || !term_lifted.il_op) {
			goto out;
		}
		eval_term = &term_lifted;
	}

	if (resolve_intrablock_with_ops(analysis, fcn, &bb_ops, eval_term, pc_bits, eval_win, false, targets_out)) {
		ok = true;
		goto out;
	}
	if (cfg_repair_has_writable_pe_rdata(analysis) &&
		resolve_intrablock_with_ops(analysis, fcn, &bb_ops, eval_term, pc_bits, eval_win, true, targets_out)) {
		ok = true;
	}

out:
	rz_analysis_op_fini(&term_lifted);
	rz_vector_fini(&bb_ops);
	return ok;
}

static const CfgRepairFcnInvariants *get_or_collect_invariants(RzAnalysis *analysis,
	const RzAnalysisFunction *fcn, ut32 pc_bits, ut32 max_win,
	RZ_NULLABLE CfgRepairFcnInvariants *cache, CfgRepairFcnInvariants *local_buf) {
	if (cache) {
		cfg_repair_collect_fcn_invariants(analysis, fcn, pc_bits, max_win, cache);
		return cache;
	}
	cfg_repair_collect_fcn_invariants(analysis, fcn, pc_bits, max_win, local_buf);
	return local_buf;
}

static bool resolve_multiblock_strategies(RzAnalysis *analysis, const RzAnalysisFunction *fcn,
	const RzAnalysisBlock *bb, RZ_NULLABLE HtUP /*<CfgRepairPredList *>*/ *pred_map,
	const RzVector /*<CfgRepairLiftedInsn>*/ *bb_ops, const RzAnalysisOp *eval_term,
	const RzAnalysisBlock *const *preds, size_t n_preds,
	bool has_self_loop, bool too_many_preds, bool has_switch_pred,
	RZ_INOUT RZ_NULLABLE CfgRepairFcnInvariants *inv_cache, ut32 pc_bits, ut32 max_win,
	bool allow_rw_rdata_tbl, RzVector /*<ut64>*/ *targets_out,
	RZ_NULLABLE RZ_OUT CfgRepairResolveProv *prov_out) {
	bool preds_usable = !has_self_loop && !too_many_preds && n_preds > 0;

	/* Strategy 1: Every immediate predecessor path proves a concrete target (strict RO only) */
	if (!allow_rw_rdata_tbl && preds_usable && !has_switch_pred) {
		if (try_strategy1_pred_slicing(analysis, bb_ops, eval_term, preds, n_preds,
			    pc_bits, max_win, targets_out)) {
			if (prov_out) {
				prov_out->used_preds = true;
			}
			return true;
		}
	}

	/* Strategy 2: Single immediate dominating unsigned bounds check */
	if (preds_usable && n_preds == 1 && !has_switch_pred) {
		char cmpreg_buf[32] = { 0 };
		ut64 max_idx = UT64_MAX;
		if (extract_pred_unsigned_bound(analysis, preds[0], bb, pc_bits,
			    cmpreg_buf, sizeof(cmpreg_buf), &max_idx)) {
			if (try_enumerate_bounded_table(analysis, preds[0], bb_ops, eval_term, cmpreg_buf,
				    max_idx, pc_bits, max_win, allow_rw_rdata_tbl, targets_out)) {
				if (prov_out) {
					prov_out->used_preds = true;
				}
				return true;
			}
		}
	}

	/* Strategy 3 (pred-assisted, no invariants) */
	if (preds_usable &&
		try_resolve_binary_select_indirect(analysis, fcn, pred_map, bb_ops, eval_term,
			preds, n_preds, NULL, pc_bits, max_win, allow_rw_rdata_tbl, targets_out)) {
		if (prov_out) {
			prov_out->used_preds = true;
		}
		return true;
	}

	/* Strategy 4 (single-pred-assisted, no invariants) */
	if (preds_usable && n_preds == 1 &&
		try_resolve_small_domain_indirect(analysis, fcn, pred_map, bb_ops, eval_term,
			preds[0], NULL, pc_bits, max_win, allow_rw_rdata_tbl, targets_out)) {
		if (prov_out) {
			prov_out->used_preds = true;
		}
		return true;
	}

	/* Lazy fallback with proven function-invariant callee-saved entry constants and
	 * fixed-frame stack-spill constants (surviving multi-predecessor merges and calls). */
	CfgRepairFcnInvariants local_inv = { 0 };
	const CfgRepairFcnInvariants *inv = get_or_collect_invariants(analysis, fcn, pc_bits, max_win,
		inv_cache, &local_inv);
	if (!inv || (inv->count == 0 && inv->slot_count == 0)) {
		return false;
	}

	if (try_resolve_binary_select_indirect(analysis, fcn, pred_map, bb_ops, eval_term,
		    NULL, 0, inv, pc_bits, max_win, allow_rw_rdata_tbl, targets_out)) {
		if (prov_out) {
			prov_out->used_invariants = true;
		}
		return true;
	}
	if (preds_usable &&
		try_resolve_binary_select_indirect(analysis, fcn, pred_map, bb_ops, eval_term,
			preds, n_preds, inv, pc_bits, max_win, allow_rw_rdata_tbl, targets_out)) {
		if (prov_out) {
			prov_out->used_preds = true;
			prov_out->used_invariants = true;
		}
		return true;
	}
	if (try_resolve_small_domain_indirect(analysis, fcn, pred_map, bb_ops, eval_term,
		    (preds_usable && n_preds == 1) ? preds[0] : NULL, inv, pc_bits, max_win,
		    allow_rw_rdata_tbl, targets_out)) {
		if (prov_out) {
			prov_out->used_preds = (preds_usable && n_preds == 1);
			prov_out->used_invariants = true;
		}
		return true;
	}
	return false;
}

/**
 * \brief Resolve an indirect jump terminator using optional cached predecessor map and function invariants.
 */
RZ_IPI bool cfg_repair_resolve_indirect_cached(RZ_NONNULL RzAnalysis *analysis,
	RZ_NONNULL const RzAnalysisFunction *fcn, RZ_NONNULL const RzAnalysisBlock *bb,
	RZ_NONNULL const RzAnalysisOp *term_op, RZ_NULLABLE HtUP /*<CfgRepairPredList *>*/ *pred_map,
	RZ_INOUT RZ_NULLABLE CfgRepairFcnInvariants *inv_cache,
	RZ_OUT RZ_NONNULL RzVector /*<ut64>*/ *targets_out,
	RZ_NULLABLE RZ_OUT CfgRepairResolveProv *prov_out) {
	rz_return_val_if_fail(analysis && fcn && bb && term_op && targets_out, false);
	if (prov_out) {
		memset(prov_out, 0, sizeof(*prov_out));
	}
	if (!analysis->cur || !analysis->cur->il_config || !analysis->iob.io || !fcn->bbs) {
		return false;
	}
	ut32 pc_bits = analysis->bits > 0 ? (ut32)analysis->bits : 64;
	ut32 max_win = analysis->opt.deobf_max_window ? analysis->opt.deobf_max_window : CFG_REPAIR_DEFAULT_WINDOW;
	if (max_win > CFG_REPAIR_MAX_WINDOW) {
		max_win = CFG_REPAIR_MAX_WINDOW;
	}

	bool entry_or_shared = (bb->addr == fcn->addr || (bb->fcns && rz_list_length(bb->fcns) > 1));
	ut32 eval_win = bb->addr == fcn->addr ? CFG_REPAIR_MAX_WINDOW : max_win;

	/* Lift bb_ops and term_op ONCE across all strategies */
	RzVector /*<CfgRepairLiftedInsn>*/ bb_ops;
	rz_vector_init(&bb_ops, sizeof(CfgRepairLiftedInsn), cfg_repair_lifted_insn_fini, NULL);
	RzAnalysisOp term_lifted = { 0 };
	const RzAnalysisOp *eval_term = term_op;
	HtUP *local_pred_map = NULL;
	bool resolved = false;

	if (!cfg_repair_lift_bb_prefix_ops(analysis, bb, term_op->addr, eval_win, &bb_ops)) {
		goto beach;
	}
	if (!term_op->il_op) {
		if (!cfg_repair_lift_insn_at(analysis, term_op->addr, &term_lifted) || !term_lifted.il_op) {
			goto beach;
		}
		eval_term = &term_lifted;
	}

	/* Try open-world intra-block binary-select / small-domain first (no preds, no invariants) */
	if (resolve_intrablock_with_ops(analysis, fcn, &bb_ops, eval_term, pc_bits, eval_win, false, targets_out)) {
		resolved = true;
		goto beach;
	}
	if (entry_or_shared) {
		if (cfg_repair_has_writable_pe_rdata(analysis) &&
			resolve_intrablock_with_ops(analysis, fcn, &bb_ops, eval_term, pc_bits, eval_win, true, targets_out)) {
			resolved = true;
		}
		goto beach;
	}

	if (!pred_map) {
		local_pred_map = cfg_repair_pred_map_build(fcn);
		pred_map = local_pred_map;
	}

	const RzAnalysisBlock *preds[CFG_REPAIR_MAX_PREDS];
	size_t n_preds = 0;
	bool too_many_preds = false;
	bool has_self_loop = (bb->jump == bb->addr || bb->fail == bb->addr);
	bool has_switch_pred = false;
	CfgRepairPredList *pl = pred_map ? ht_up_find(pred_map, bb->addr, NULL) : NULL;
	if (pl) {
		if (pl->has_self_loop) {
			has_self_loop = true;
		}
		has_switch_pred = pl->has_switch_pred;
		size_t pl_len = rz_pvector_len(&pl->preds);
		if (pl_len > CFG_REPAIR_MAX_PREDS) {
			too_many_preds = true;
		} else {
			for (size_t i = 0; i < pl_len; i++) {
				preds[n_preds++] = rz_pvector_at(&pl->preds, i);
			}
		}
	}

	if (resolve_multiblock_strategies(analysis, fcn, bb, pred_map, &bb_ops, eval_term,
		    preds, n_preds, has_self_loop, too_many_preds, has_switch_pred,
		    inv_cache, pc_bits, max_win, false, targets_out, prov_out)) {
		resolved = true;
		goto beach;
	}

	if (cfg_repair_has_writable_pe_rdata(analysis)) {
		if (resolve_intrablock_with_ops(analysis, fcn, &bb_ops, eval_term, pc_bits, eval_win, true, targets_out)) {
			resolved = true;
			goto beach;
		}
		if (resolve_multiblock_strategies(analysis, fcn, bb, pred_map, &bb_ops, eval_term,
			    preds, n_preds, has_self_loop, too_many_preds, has_switch_pred,
			    inv_cache, pc_bits, max_win, true, targets_out, prov_out)) {
			resolved = true;
		}
	}

beach:
	cfg_repair_pred_map_free(local_pred_map);
	rz_analysis_op_fini(&term_lifted);
	rz_vector_fini(&bb_ops);
	return resolved;
}

/**
 * \brief Resolve an indirect jump terminator by analyzing immediate predecessor paths, a
 * single dominating unsigned bounds check, binary-select chains, or small-domain masks.
 *
 * Returns true if a non-empty, completely proven set of valid executable targets was written
 * to \p targets_out (an initialized RzVector of ut64).
 */
RZ_API bool rz_analysis_cfg_repair_resolve_indirect(RZ_NONNULL RzAnalysis *analysis,
	RZ_NONNULL const RzAnalysisFunction *fcn, RZ_NONNULL const RzAnalysisBlock *bb,
	RZ_NONNULL const RzAnalysisOp *term_op, RZ_OUT RZ_NONNULL RzVector /*<ut64>*/ *targets_out) {
	return cfg_repair_resolve_indirect_cached(analysis, fcn, bb, term_op, NULL, NULL, targets_out, NULL);
}
