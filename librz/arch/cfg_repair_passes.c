// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file
 * \brief Function-level CFG repair passes (open-world fixpoint, closed-world multiblock, opaque folding, deferred delta fallback)
 */

#include "cfg_repair_private.h"
#include <string.h>

typedef struct {
	ut64 bb_addr;
	ut64 term_addr;
	bool used_preds;
	bool used_invariants;
	size_t pred_count;
	ut64 pred_addrs[CFG_REPAIR_MAX_PREDS];
	RzVector /*<ut64>*/ targets;
} CfgRepairClosedWorldRec;

static void cw_rec_fini(void *e, void *user) {
	(void)user;
	CfgRepairClosedWorldRec *rec = e;
	rz_vector_fini(&rec->targets);
}

static bool cfg_repair_prune_unreachable_bbs(RzAnalysis *analysis, RzAnalysisFunction *fcn) {
	if (!fcn || !fcn->bbs || rz_pvector_empty(fcn->bbs)) {
		return false;
	}
	HtUP *fcn_bbs = ht_up_new(NULL, NULL);
	if (!fcn_bbs) {
		return false;
	}
	void **it;
	rz_pvector_foreach (fcn->bbs, it) {
		RzAnalysisBlock *bb = *it;
		if (bb) {
			ht_up_insert(fcn_bbs, bb->addr, bb);
		}
	}
	RzAnalysisBlock *entry = ht_up_find(fcn_bbs, fcn->addr, NULL);
	if (!entry) {
		ht_up_free(fcn_bbs);
		return false;
	}
	HtUP *visited = ht_up_new(NULL, NULL);
	if (!visited) {
		ht_up_free(fcn_bbs);
		return false;
	}
	RzPVector queue;
	rz_pvector_init(&queue, NULL);
	ht_up_insert(visited, entry->addr, entry);
	rz_pvector_push(&queue, entry);

	/* Keep exception/SEH catch handler roots belonging to this function alive */
	if (analysis && analysis->opt.trycatch && analysis->binb.get_trycatch && analysis->binb.bin) {
		RzPVector *tcs = analysis->binb.get_trycatch(analysis->binb.bin);
		if (tcs) {
			void **tc_it;
			rz_pvector_foreach (tcs, tc_it) {
				RzBinTrycatch *tc = *tc_it;
				if (!tc || !tc->handler || ht_up_find(visited, tc->handler, NULL)) {
					continue;
				}
				RzAnalysisBlock *hb = ht_up_find(fcn_bbs, tc->handler, NULL);
				if (hb) {
					ht_up_insert(visited, hb->addr, hb);
					rz_pvector_push(&queue, hb);
				}
			}
		}
	}

	size_t head = 0;
	while (head < rz_pvector_len(&queue)) {
		RzAnalysisBlock *cur = rz_pvector_at(&queue, head++);
		ut64 nexts[2] = { cur->jump, cur->fail };
		for (int k = 0; k < 2; k++) {
			if (nexts[k] != UT64_MAX && !ht_up_find(visited, nexts[k], NULL)) {
				RzAnalysisBlock *nb = ht_up_find(fcn_bbs, nexts[k], NULL);
				if (nb) {
					ht_up_insert(visited, nb->addr, nb);
					rz_pvector_push(&queue, nb);
				}
			}
		}
		if (cur->switch_op && cur->switch_op->cases) {
			void **cit;
			rz_pvector_foreach (cur->switch_op->cases, cit) {
				RzAnalysisCaseOp *cop = *cit;
				if (cop && cop->jump != UT64_MAX && !ht_up_find(visited, cop->jump, NULL)) {
					RzAnalysisBlock *nb = ht_up_find(fcn_bbs, cop->jump, NULL);
					if (nb) {
						ht_up_insert(visited, nb->addr, nb);
						rz_pvector_push(&queue, nb);
					}
				}
			}
		}
	}

	RzPVector to_remove;
	rz_pvector_init(&to_remove, NULL);
	rz_pvector_foreach (fcn->bbs, it) {
		RzAnalysisBlock *bb = *it;
		if (bb && !ht_up_find(visited, bb->addr, NULL)) {
			rz_pvector_push(&to_remove, bb);
		}
	}
	bool removed_any = !rz_pvector_empty(&to_remove);
	rz_pvector_foreach (&to_remove, it) {
		RzAnalysisBlock *dead = *it;
		rz_analysis_function_remove_block(fcn, dead);
	}
	rz_pvector_fini(&to_remove);
	rz_pvector_fini(&queue);
	ht_up_free(visited);
	ht_up_free(fcn_bbs);
	return removed_any;
}

static ut64 cfg_repair_resolve_trampoline(HtUP /*<RzAnalysisBlock *>*/ *tramp_bbs, ut64 start) {
	ut64 cur = start;
	ut64 seen[64];
	for (size_t hops = 0; hops < RZ_ARRAY_SIZE(seen); hops++) {
		RzAnalysisBlock *tbb = ht_up_find(tramp_bbs, cur, NULL);
		if (!tbb) {
			return cur;
		}
		for (size_t k = 0; k < hops; k++) {
			if (seen[k] == cur) {
				return start;
			}
		}
		seen[hops] = cur;
		cur = tbb->jump;
	}
	return start;
}

/**
 * \brief Collapse chains of pure 1-instruction unconditional JMP trampoline blocks inside \p fcn.
 */
static bool cfg_repair_fcn_trampoline_pass(RzAnalysis *analysis, RzAnalysisFunction *fcn) {
	if (!analysis || !fcn || !fcn->bbs || rz_pvector_len(fcn->bbs) < 2 || !analysis->iob.io) {
		return false;
	}
	HtUP *fcn_bbs = ht_up_new(NULL, NULL);
	HtUP *tramp_bbs = ht_up_new(NULL, NULL);
	HtUP *tc_handlers = NULL;
	if (!fcn_bbs || !tramp_bbs) {
		ht_up_free(fcn_bbs);
		ht_up_free(tramp_bbs);
		return false;
	}
	void **it;
	rz_pvector_foreach (fcn->bbs, it) {
		RzAnalysisBlock *bb = *it;
		if (bb) {
			ht_up_insert(fcn_bbs, bb->addr, bb);
		}
	}
	if (analysis->opt.trycatch && analysis->binb.get_trycatch && analysis->binb.bin) {
		RzPVector *tcs = analysis->binb.get_trycatch(analysis->binb.bin);
		if (tcs && !rz_pvector_empty(tcs)) {
			tc_handlers = ht_up_new(NULL, NULL);
			if (tc_handlers) {
				void **tc_it;
				rz_pvector_foreach (tcs, tc_it) {
					RzBinTrycatch *tc = *tc_it;
					if (tc && tc->handler) {
						ht_up_insert(tc_handlers, tc->handler, tc);
					}
				}
			}
		}
	}
	bool breaked = false;
	rz_pvector_foreach (fcn->bbs, it) {
		if (rz_interrupt_is_breaked(analysis->intr)) {
			breaked = true;
			break;
		}
		RzAnalysisBlock *bb = *it;
		if (!bb || bb->addr == fcn->addr || bb->ninstr != 1 || bb->switch_op ||
			bb->fail != UT64_MAX || bb->jump == UT64_MAX || bb->jump == bb->addr ||
			!ht_up_find(fcn_bbs, bb->jump, NULL) ||
			(tc_handlers && ht_up_find(tc_handlers, bb->addr, NULL))) {
			continue;
		}
		RzAnalysisOp op = { 0 };
		if (cfg_repair_lift_op_at(analysis, bb->addr, RZ_ANALYSIS_OP_MASK_BASIC, &op)) {
			if (op.type == RZ_ANALYSIS_OP_TYPE_JMP && !op.delay) {
				ht_up_insert(tramp_bbs, bb->addr, bb);
			}
			rz_analysis_op_fini(&op);
		}
	}
	bool changed = false;
	if (!breaked && ht_up_size(tramp_bbs) > 0) {
		rz_pvector_foreach (fcn->bbs, it) {
			if (rz_interrupt_is_breaked(analysis->intr)) {
				break;
			}
			RzAnalysisBlock *bb = *it;
			if (!bb || ht_up_find(tramp_bbs, bb->addr, NULL)) {
				continue;
			}
			if (bb->jump != UT64_MAX) {
				ut64 dest = cfg_repair_resolve_trampoline(tramp_bbs, bb->jump);
				if (dest != bb->jump) {
					bb->jump = dest;
					changed = true;
				}
			}
			if (bb->fail != UT64_MAX) {
				ut64 dest = cfg_repair_resolve_trampoline(tramp_bbs, bb->fail);
				if (dest != bb->fail) {
					bb->fail = dest;
					changed = true;
				}
			}
			if (bb->jump != UT64_MAX && bb->jump == bb->fail) {
				bb->fail = UT64_MAX;
				changed = true;
			}
			if (bb->switch_op && bb->switch_op->cases) {
				void **cit;
				rz_pvector_foreach (bb->switch_op->cases, cit) {
					RzAnalysisCaseOp *cop = *cit;
					if (cop && cop->jump != UT64_MAX) {
						ut64 dest = cfg_repair_resolve_trampoline(tramp_bbs, cop->jump);
						if (dest != cop->jump) {
							cop->jump = dest;
							changed = true;
						}
					}
				}
			}
		}
	}
	ht_up_free(tc_handlers);
	ht_up_free(tramp_bbs);
	ht_up_free(fcn_bbs);
	return changed;
}

static void cfg_repair_fold_cjmp_edge(RzAnalysis *analysis, RzAnalysisBlock *bb, const RzAnalysisOp *op,
	ut64 live_target, ut64 dead_target) {
	if (dead_target != UT64_MAX && dead_target != live_target) {
		rz_analysis_xrefs_deln(analysis, op->addr, dead_target, RZ_ANALYSIS_XREF_TYPE_CODE);
	}
	if (op->jump != UT64_MAX && op->jump != live_target && op->jump != dead_target) {
		rz_analysis_xrefs_deln(analysis, op->addr, op->jump, RZ_ANALYSIS_XREF_TYPE_CODE);
	}
	if (op->fail != UT64_MAX && op->fail != live_target && op->fail != dead_target) {
		rz_analysis_xrefs_deln(analysis, op->addr, op->fail, RZ_ANALYSIS_XREF_TYPE_CODE);
	}
	bb->jump = live_target;
	bb->fail = UT64_MAX;
	rz_analysis_hint_set_jump(analysis, op->addr, live_target);
	rz_analysis_hint_set_fail(analysis, op->addr, UT64_MAX);
	rz_analysis_xrefs_set(analysis, op->addr, live_target, RZ_ANALYSIS_XREF_TYPE_CODE);
}

/**
 * \brief Post-split opaque CJMP, complementary jcc/jncc, and trampoline folding pass.
 *
 * Returns true if any block was removed during pruning.
 */
static bool cfg_repair_fcn_opaque_pass(RzAnalysis *analysis, RzAnalysisFunction *fcn) {
	if (!analysis || !analysis->opt.deobf_cfg || !fcn || !fcn->bbs || !analysis->iob.io) {
		return false;
	}
	bool pruned = false;
	if (!rz_interrupt_is_breaked(analysis->intr) && cfg_repair_fcn_trampoline_pass(analysis, fcn)) {
		pruned = true;
	}
	HtUP *fcn_bbs = ht_up_new(NULL, NULL);
	void **it;
	if (fcn_bbs) {
		rz_pvector_foreach (fcn->bbs, it) {
			RzAnalysisBlock *bb = *it;
			if (bb) {
				ht_up_insert(fcn_bbs, bb->addr, bb);
			}
		}
	}
	rz_pvector_foreach (fcn->bbs, it) {
		if (rz_interrupt_is_breaked(analysis->intr)) {
			break;
		}
		RzAnalysisBlock *bb = *it;
		if (!bb || !bb->ninstr || bb->switch_op ||
			bb->jump == UT64_MAX || bb->fail == UT64_MAX || bb->jump == bb->addr) {
			continue;
		}
		RzAnalysisOp op = { 0 };
		if (!cfg_repair_get_bb_term_op(analysis, bb, &op)) {
			continue;
		}
		bool folded = false;
		if ((op.type & RZ_ANALYSIS_OP_TYPE_MASK) == RZ_ANALYSIS_OP_TYPE_CJMP) {
			if (bb->jump == bb->fail && rz_analysis_cfg_repair_is_valid_target(analysis, bb->jump)) {
				cfg_repair_fold_cjmp_edge(analysis, bb, &op, bb->jump, UT64_MAX);
				folded = true;
			}
			RzILAbsStepResult step = { 0 };
			if (!folded && rz_analysis_cfg_repair_eval_bb(analysis, bb, &op, &step) &&
				!step.unmodeled && step.has_branch && step.branch_known) {
				ut64 live_target = UT64_MAX;
				ut64 dead_target = UT64_MAX;
				if (step.has_jmp) {
					if (step.jmp_is_const && step.jmp_target == op.jump) {
						live_target = bb->jump;
						dead_target = bb->fail;
					}
				} else {
					live_target = bb->fail;
					dead_target = bb->jump;
				}
				if (live_target != UT64_MAX && rz_analysis_cfg_repair_is_valid_target(analysis, live_target)) {
					cfg_repair_fold_cjmp_edge(analysis, bb, &op, live_target, dead_target);
					folded = true;
					pruned = true;
				}
			}
			/* Fold complementary consecutive branches (e.g. jz T; jnz T) via RzIL condition inversion */
			if (!folded && !op.delay && fcn_bbs) {
				RzAnalysisBlock *bb2 = ht_up_find(fcn_bbs, bb->fail, NULL);
				if (bb2 && bb2 != bb && bb2->addr != fcn->addr && bb2->ninstr == 1 &&
					!bb2->switch_op && bb2->jump == bb->jump && bb2->jump != bb2->addr) {
					RzAnalysisOp op2 = { 0 };
					if (cfg_repair_lift_insn_at(analysis, bb2->addr, &op2)) {
						if ((op2.type & RZ_ANALYSIS_OP_TYPE_MASK) == RZ_ANALYSIS_OP_TYPE_CJMP &&
							!op2.delay &&
							(bb2->fail != UT64_MAX || bb2->jump == op2.jump) &&
							rz_analysis_cfg_repair_are_complementary_branches(op.il_op, op2.il_op) &&
							rz_analysis_cfg_repair_is_valid_target(analysis, bb->jump)) {
							cfg_repair_fold_cjmp_edge(analysis, bb, &op, bb->jump, bb->fail);
							pruned = true;
						}
						rz_analysis_op_fini(&op2);
					}
				}
			}
		}
		rz_analysis_op_fini(&op);
	}
	ht_up_free(fcn_bbs);
	if (pruned) {
		return cfg_repair_prune_unreachable_bbs(analysis, fcn);
	}
	return false;
}

static bool cfg_repair_is_arm32(const RzAnalysis *analysis) {
	return analysis && analysis->cur && analysis->cur->arch &&
		RZ_STR_EQ(analysis->cur->arch, "arm") &&
		(analysis->bits == 16 || analysis->bits == 32);
}

/**
 * \brief Bidirectional unique-target set equality check between \p sw and \p targets.
 *
 * Preserves legitimate multi-case switches with duplicate targets (e.g. {0:A, 1:B, 2:A, 3:B}
 * vs {A, B}) while rejecting asymmetric mismatches (e.g. {0:A, 1:B} vs {A, A}).
 */
static bool cfg_repair_switch_matches_targets(const RzAnalysisSwitchOp *sw, const RzVector /*<ut64>*/ *targets) {
	if (!sw || !sw->cases || !targets) {
		return false;
	}
	size_t n_cases = rz_pvector_len(sw->cases);
	size_t n_targets = rz_vector_len(targets);
	if (n_cases == 0 || n_targets == 0) {
		return false;
	}
	/* Direction 1: every target in targets appears in sw->cases */
	for (size_t i = 0; i < n_targets; i++) {
		ut64 t = *(const ut64 *)rz_vector_index_ptr((RzVector *)targets, i);
		bool found = false;
		void **cit;
		rz_pvector_foreach (sw->cases, cit) {
			const RzAnalysisCaseOp *cop = *cit;
			if (cop && cop->jump == t) {
				found = true;
				break;
			}
		}
		if (!found) {
			return false;
		}
	}
	/* Direction 2: every valid case jump in sw->cases appears in targets */
	size_t valid_cases = 0;
	void **cit;
	rz_pvector_foreach (sw->cases, cit) {
		const RzAnalysisCaseOp *cop = *cit;
		if (!cop || cop->jump == UT64_MAX) {
			continue;
		}
		valid_cases++;
		bool found = false;
		for (size_t i = 0; i < n_targets; i++) {
			ut64 t = *(const ut64 *)rz_vector_index_ptr((RzVector *)targets, i);
			if (cop->jump == t) {
				found = true;
				break;
			}
		}
		if (!found) {
			return false;
		}
	}
	return valid_cases > 0;
}

static bool cfg_repair_target_sets_equal(const RzVector /*<ut64>*/ *a, const RzVector /*<ut64>*/ *b) {
	size_t na = rz_vector_len(a);
	size_t nb = rz_vector_len(b);
	if (na == 0 || nb == 0) {
		return na == nb;
	}
	for (size_t i = 0; i < na; i++) {
		ut64 va = *(const ut64 *)rz_vector_index_ptr((RzVector *)a, i);
		bool found = false;
		for (size_t j = 0; j < nb; j++) {
			if (*(const ut64 *)rz_vector_index_ptr((RzVector *)b, j) == va) {
				found = true;
				break;
			}
		}
		if (!found) {
			return false;
		}
	}
	for (size_t j = 0; j < nb; j++) {
		ut64 vb = *(const ut64 *)rz_vector_index_ptr((RzVector *)b, j);
		bool found = false;
		for (size_t i = 0; i < na; i++) {
			if (*(const ut64 *)rz_vector_index_ptr((RzVector *)a, i) == vb) {
				found = true;
				break;
			}
		}
		if (!found) {
			return false;
		}
	}
	return true;
}

static void cfg_repair_clear_bb_indirect_edges(RzAnalysis *analysis, RzAnalysisBlock *bb, ut64 term_addr) {
	if (bb->switch_op) {
		if (bb->switch_op->cases) {
			void **cit;
			rz_pvector_foreach (bb->switch_op->cases, cit) {
				const RzAnalysisCaseOp *cop = *cit;
				if (cop && cop->jump != UT64_MAX) {
					rz_analysis_xrefs_deln(analysis, term_addr, cop->jump, RZ_ANALYSIS_XREF_TYPE_CODE);
				}
			}
		}
		rz_analysis_switch_op_free(bb->switch_op);
		bb->switch_op = NULL;
	}
	if (bb->jump != UT64_MAX) {
		rz_analysis_xrefs_deln(analysis, term_addr, bb->jump, RZ_ANALYSIS_XREF_TYPE_CODE);
	}
	bb->jump = UT64_MAX;
	bb->fail = UT64_MAX;
	rz_analysis_hint_unset_jump(analysis, term_addr);
	const char *cmt = rz_meta_get_string(analysis, RZ_META_TYPE_COMMENT, term_addr);
	if (cmt && rz_str_startswith(cmt, "switch table (")) {
		rz_meta_del(analysis, RZ_META_TYPE_COMMENT, term_addr, 1);
	}
}

static bool cfg_repair_apply_indirect_targets(RzAnalysis *analysis, RzAnalysisFunction *fcn,
	RzAnalysisBlock *bb, ut64 term_addr, RzVector /*<RzAnalysisTaskItem>*/ *tasks,
	const RzVector /*<ut64>*/ *resolved) {
	size_t n_targets = rz_vector_len(resolved);
	if (n_targets == 0) {
		return false;
	}
	bool is_arm32 = cfg_repair_is_arm32(analysis);
	RzStackAddr sp_end = rz_analysis_block_get_sp_at_end(bb);
	if (sp_end == RZ_STACK_ADDR_INVALID) {
		sp_end = bb->sp_entry;
	}
	if (n_targets == 1) {
		ut64 target = *(const ut64 *)rz_vector_index_ptr((RzVector *)resolved, 0);
		if (is_arm32 && (target & 1ULL)) {
			target &= ~1ULL;
			rz_analysis_hint_set_bits(analysis, target, 16);
		}
		bb->jump = target;
		bb->fail = UT64_MAX;
		rz_analysis_hint_set_jump(analysis, term_addr, target);
		rz_analysis_xrefs_set(analysis, term_addr, target, RZ_ANALYSIS_XREF_TYPE_CODE);
		rz_analysis_task_item_new(analysis, tasks, fcn, NULL, target, sp_end);
		return true;
	}
	for (size_t ti = 0; ti < n_targets; ti++) {
		ut64 target = *(const ut64 *)rz_vector_index_ptr((RzVector *)resolved, ti);
		if (is_arm32 && (target & 1ULL)) {
			target &= ~1ULL;
			rz_analysis_hint_set_bits(analysis, target, 16);
		}
		rz_analysis_block_add_switch_case(bb, term_addr, ti, target);
		rz_analysis_xrefs_set(analysis, term_addr, target, RZ_ANALYSIS_XREF_TYPE_CODE);
		rz_analysis_task_item_new(analysis, tasks, fcn, NULL, target, sp_end);
	}
	return true;
}

/**
 * \brief Post-split single-block indirect jump and push+ret resolution pass.
 */
static bool cfg_repair_fcn_indirect_pass(RzAnalysis *analysis, RzAnalysisFunction *fcn,
	RzVector /*<RzAnalysisTaskItem>*/ *tasks) {
	if (!analysis || !analysis->opt.deobf_cfg || !fcn || !fcn->bbs || !analysis->iob.io) {
		return false;
	}
	bool is_arm32 = cfg_repair_is_arm32(analysis);
	bool added = false;
	size_t n_bbs = rz_pvector_len(fcn->bbs);
	for (size_t i = 0; i < n_bbs; i++) {
		if (rz_interrupt_is_breaked(analysis->intr)) {
			break;
		}
		RzAnalysisBlock *bb = rz_pvector_at(fcn->bbs, i);
		if (!bb || !bb->ninstr || bb->switch_op || bb->jump != UT64_MAX || bb->fail != UT64_MAX) {
			continue;
		}
		RzAnalysisOp op = { 0 };
		if (!cfg_repair_get_bb_term_op(analysis, bb, &op)) {
			continue;
		}
		ut32 op_type = op.type & RZ_ANALYSIS_OP_TYPE_MASK;
		bool is_candidate =
			(op_type == RZ_ANALYSIS_OP_TYPE_UJMP || op.type == RZ_ANALYSIS_OP_TYPE_MJMP ||
				(op_type == RZ_ANALYSIS_OP_TYPE_RET && op.cond == RZ_TYPE_COND_AL));
		if (is_candidate) {
			RzILAbsStepResult step = { 0 };
			if (rz_analysis_cfg_repair_eval_bb(analysis, bb, &op, &step) &&
				!step.unmodeled && step.has_jmp && step.jmp_is_const) {
				ut64 target = step.jmp_target;
				bool set_thumb_hint = false;
				if (is_arm32 && (target & 1ULL)) {
					target &= ~1ULL;
					set_thumb_hint = true;
				}
				if (target != op.addr && rz_analysis_cfg_repair_is_valid_target(analysis, target)) {
					if (set_thumb_hint) {
						rz_analysis_hint_set_bits(analysis, target, 16);
					}
					bb->jump = target;
					bb->fail = UT64_MAX;
					rz_analysis_hint_set_jump(analysis, op.addr, target);
					rz_analysis_xrefs_set(analysis, op.addr, target, RZ_ANALYSIS_XREF_TYPE_CODE);
					RzStackAddr next_sp = rz_analysis_block_get_sp_at_end(bb);
					if (next_sp == RZ_STACK_ADDR_INVALID) {
						next_sp = bb->sp_entry;
					}
					rz_analysis_task_item_new(analysis, tasks, fcn, NULL, target, next_sp);
					added = true;
				}
			}
		}
		rz_analysis_op_fini(&op);
	}
	return added;
}

/**
 * \brief Open-world-safe intra-block multi-target indirect jump pass (zero predecessor or invariant assumptions).
 */
static bool cfg_repair_fcn_intrablock_pass(RzAnalysis *analysis, RzAnalysisFunction *fcn,
	RzVector /*<RzAnalysisTaskItem>*/ *tasks, RZ_NULLABLE RzSetU *repaired_switches,
	bool *pruned_out) {
	bool added = false;
	bool replaced_switch = false;
	size_t n_bbs = rz_pvector_len(fcn->bbs);
	for (size_t i = 0; i < n_bbs; i++) {
		if (rz_interrupt_is_breaked(analysis->intr)) {
			break;
		}
		RzAnalysisBlock *bb = rz_pvector_at(fcn->bbs, i);
		if (!bb || !bb->ninstr) {
			continue;
		}
		bool has_existing_switch = bb->switch_op != NULL;
		if (!has_existing_switch && (bb->jump != UT64_MAX || bb->fail != UT64_MAX)) {
			continue;
		}
		RzAnalysisOp op = { 0 };
		if (!cfg_repair_get_bb_term_op(analysis, bb, &op)) {
			continue;
		}
		if (has_existing_switch && repaired_switches && rz_set_u_contains(repaired_switches, op.addr)) {
			rz_analysis_op_fini(&op);
			continue;
		}
		ut32 op_type = op.type & RZ_ANALYSIS_OP_TYPE_MASK;
		bool is_indirect = (op_type == RZ_ANALYSIS_OP_TYPE_UJMP || op.type == RZ_ANALYSIS_OP_TYPE_MJMP);
		if (is_indirect) {
			RzVector /*<ut64>*/ resolved;
			rz_vector_init(&resolved, sizeof(ut64), NULL, NULL);
			if (cfg_repair_resolve_indirect_intrablock(analysis, fcn, bb, &op, &resolved)) {
				if (repaired_switches) {
					rz_set_u_add(repaired_switches, op.addr);
				}
				if (has_existing_switch && cfg_repair_switch_matches_targets(bb->switch_op, &resolved)) {
					rz_vector_fini(&resolved);
					rz_analysis_op_fini(&op);
					continue;
				}
				if (has_existing_switch) {
					cfg_repair_clear_bb_indirect_edges(analysis, bb, op.addr);
					replaced_switch = true;
				}
				if (cfg_repair_apply_indirect_targets(analysis, fcn, bb, op.addr, tasks, &resolved)) {
					added = true;
				}
			}
			rz_vector_fini(&resolved);
		}
		rz_analysis_op_fini(&op);
	}
	if (replaced_switch && !rz_interrupt_is_breaked(analysis->intr)) {
		if (cfg_repair_prune_unreachable_bbs(analysis, fcn) && pruned_out) {
			*pruned_out = true;
		}
	}
	return added;
}

static void snapshot_sorted_preds(HtUP /*<CfgRepairPredList *>*/ *pred_map, ut64 bb_addr,
	ut64 out[CFG_REPAIR_MAX_PREDS], size_t *count_out) {
	*count_out = 0;
	if (!pred_map) {
		return;
	}
	CfgRepairPredList *pl = ht_up_find(pred_map, bb_addr, NULL);
	if (!pl) {
		return;
	}
	size_t n = rz_pvector_len(&pl->preds);
	if (n > CFG_REPAIR_MAX_PREDS) {
		n = CFG_REPAIR_MAX_PREDS;
	}
	for (size_t i = 0; i < n; i++) {
		const RzAnalysisBlock *p = rz_pvector_at(&pl->preds, i);
		out[i] = p ? p->addr : UT64_MAX;
	}
	/* Insertion sort (n <= 8) for deterministic comparison */
	for (size_t i = 1; i < n; i++) {
		ut64 key = out[i];
		size_t j = i;
		while (j > 0 && out[j - 1] > key) {
			out[j] = out[j - 1];
			j--;
		}
		out[j] = key;
	}
	*count_out = n;
}

static bool preds_snapshot_changed(HtUP /*<CfgRepairPredList *>*/ *pred_map, const CfgRepairClosedWorldRec *rec) {
	ut64 cur[CFG_REPAIR_MAX_PREDS];
	size_t cur_n = 0;
	snapshot_sorted_preds(pred_map, rec->bb_addr, cur, &cur_n);
	if (cur_n != rec->pred_count) {
		return true;
	}
	for (size_t i = 0; i < cur_n; i++) {
		if (cur[i] != rec->pred_addrs[i]) {
			return true;
		}
	}
	return false;
}

static ut64 compute_cfg_signature(const RzAnalysisFunction *fcn) {
	ut64 sig = 14695981039346656037ULL;
	void **it;
	rz_pvector_foreach (fcn->bbs, it) {
		const RzAnalysisBlock *bb = *it;
		if (!bb) {
			continue;
		}
		ut64 sw_cnt = (bb->switch_op && bb->switch_op->cases) ? (ut64)rz_pvector_len(bb->switch_op->cases) : 0;
		ut64 vals[4] = { bb->addr, bb->jump, bb->fail, (ut64)bb->ninstr ^ (sw_cnt << 32) };
		for (size_t k = 0; k < RZ_ARRAY_SIZE(vals); k++) {
			sig ^= vals[k];
			sig *= 1099511628211ULL;
		}
	}
	return sig;
}

static bool cw_recs_contains_bb(const RzVector /*<CfgRepairClosedWorldRec>*/ *cw_recs, ut64 bb_addr) {
	const CfgRepairClosedWorldRec *rec;
	rz_vector_foreach (cw_recs, rec) {
		if (rec->bb_addr == bb_addr) {
			return true;
		}
	}
	return false;
}

static bool cw_rec_copy_targets(CfgRepairClosedWorldRec *rec, const RzVector /*<ut64>*/ *targets) {
	rz_vector_clear(&rec->targets);
	ut64 *t;
	rz_vector_foreach ((RzVector *)targets, t) {
		if (!rz_vector_push(&rec->targets, t)) {
			return false;
		}
	}
	return true;
}

static bool cfg_repair_fcn_multiblock_pass(RzAnalysis *analysis, RzAnalysisFunction *fcn,
	RzVector /*<RzAnalysisTaskItem>*/ *tasks, CfgRepairFcnInvariants *inv_cache,
	RzVector /*<CfgRepairClosedWorldRec>*/ *cw_recs, RzSetU *repaired_switches,
	bool cfg_changed_since_last, bool *pruned_out) {
	if (!analysis || !analysis->opt.deobf_cfg || !fcn || !fcn->bbs || !analysis->iob.io) {
		return false;
	}
	HtUP *pred_map = cfg_repair_pred_map_build(fcn);
	HtUP *fcn_bbs = ht_up_new(NULL, NULL);
	RzSetU *reverted_this_round = rz_set_u_new();
	if (!pred_map || !fcn_bbs || !reverted_this_round) {
		cfg_repair_pred_map_free(pred_map);
		ht_up_free(fcn_bbs);
		rz_set_u_free(reverted_this_round);
		return false;
	}
	void **it;
	rz_pvector_foreach (fcn->bbs, it) {
		RzAnalysisBlock *bb = *it;
		if (bb) {
			ht_up_insert(fcn_bbs, bb->addr, bb);
		}
	}

	bool added = false;
	bool need_prune = false;

	/* Step 1: Re-verify previously repaired closed-world blocks if the CFG grew or changed */
	for (size_t ri = 0; ri < rz_vector_len(cw_recs);) {
		if (rz_interrupt_is_breaked(analysis->intr)) {
			break;
		}
		CfgRepairClosedWorldRec *rec = rz_vector_index_ptr(cw_recs, ri);
		RzAnalysisBlock *bb = ht_up_find(fcn_bbs, rec->bb_addr, NULL);
		if (!bb || !bb->ninstr) {
			CfgRepairClosedWorldRec removed = { 0 };
			rz_vector_remove_at(cw_recs, ri, &removed);
			cw_rec_fini(&removed, NULL);
			continue;
		}
		bool preds_changed = rec->used_preds && preds_snapshot_changed(pred_map, rec);
		bool inv_recheck = rec->used_invariants && cfg_changed_since_last;
		if (!preds_changed && !inv_recheck) {
			ri++;
			continue;
		}
		RzAnalysisOp op = { 0 };
		if (!cfg_repair_get_bb_term_op(analysis, bb, &op)) {
			ri++;
			continue;
		}
		RzVector /*<ut64>*/ new_targets;
		rz_vector_init(&new_targets, sizeof(ut64), NULL, NULL);
		CfgRepairResolveProv new_prov = { 0 };
		bool ok = cfg_repair_resolve_indirect_cached(analysis, fcn, bb, &op, pred_map, inv_cache,
			&new_targets, &new_prov);
		if (ok && cfg_repair_target_sets_equal(&rec->targets, &new_targets)) {
			rec->used_preds = new_prov.used_preds;
			rec->used_invariants = new_prov.used_invariants;
			snapshot_sorted_preds(pred_map, bb->addr, rec->pred_addrs, &rec->pred_count);
			ri++;
		} else if (ok) {
			cfg_repair_clear_bb_indirect_edges(analysis, bb, op.addr);
			cfg_repair_apply_indirect_targets(analysis, fcn, bb, op.addr, tasks, &new_targets);
			rec->term_addr = op.addr;
			rec->used_preds = new_prov.used_preds;
			rec->used_invariants = new_prov.used_invariants;
			snapshot_sorted_preds(pred_map, bb->addr, rec->pred_addrs, &rec->pred_count);
			cw_rec_copy_targets(rec, &new_targets);
			added = true;
			need_prune = true;
			ri++;
		} else {
			/* Closed-world assumption was invalidated by newly discovered blocks: revert fail-closed */
			cfg_repair_clear_bb_indirect_edges(analysis, bb, op.addr);
			rz_set_u_add(reverted_this_round, bb->addr);
			CfgRepairClosedWorldRec removed = { 0 };
			rz_vector_remove_at(cw_recs, ri, &removed);
			cw_rec_fini(&removed, NULL);
			need_prune = true;
		}
		rz_vector_fini(&new_targets);
		rz_analysis_op_fini(&op);
	}

	/* Step 2: Resolve unresolved indirect BBs and mismatched heuristic switches */
	size_t n_bbs = rz_pvector_len(fcn->bbs);
	for (size_t i = 0; i < n_bbs; i++) {
		if (rz_interrupt_is_breaked(analysis->intr)) {
			break;
		}
		RzAnalysisBlock *bb = rz_pvector_at(fcn->bbs, i);
		if (!bb || !bb->ninstr) {
			continue;
		}
		if (cw_recs_contains_bb(cw_recs, bb->addr) || rz_set_u_contains(reverted_this_round, bb->addr)) {
			continue;
		}
		bool has_existing_switch = bb->switch_op != NULL;
		if (!has_existing_switch && (bb->jump != UT64_MAX || bb->fail != UT64_MAX)) {
			continue;
		}
		RzAnalysisOp op = { 0 };
		if (!cfg_repair_get_bb_term_op(analysis, bb, &op)) {
			continue;
		}
		if (has_existing_switch && repaired_switches && rz_set_u_contains(repaired_switches, op.addr)) {
			rz_analysis_op_fini(&op);
			continue;
		}
		ut32 op_type = op.type & RZ_ANALYSIS_OP_TYPE_MASK;
		bool is_indirect = (op_type == RZ_ANALYSIS_OP_TYPE_UJMP || op.type == RZ_ANALYSIS_OP_TYPE_MJMP);
		if (is_indirect) {
			RzVector /*<ut64>*/ resolved;
			rz_vector_init(&resolved, sizeof(ut64), NULL, NULL);
			CfgRepairResolveProv prov = { 0 };
			if (cfg_repair_resolve_indirect_cached(analysis, fcn, bb, &op, pred_map, inv_cache,
				    &resolved, &prov)) {
				if (has_existing_switch && cfg_repair_switch_matches_targets(bb->switch_op, &resolved)) {
					if (!prov.used_preds && !prov.used_invariants && repaired_switches) {
						rz_set_u_add(repaired_switches, op.addr);
					}
					rz_vector_fini(&resolved);
					rz_analysis_op_fini(&op);
					continue;
				}
				if (has_existing_switch) {
					cfg_repair_clear_bb_indirect_edges(analysis, bb, op.addr);
					need_prune = true;
				}
				if (cfg_repair_apply_indirect_targets(analysis, fcn, bb, op.addr, tasks, &resolved)) {
					added = true;
					if (prov.used_preds || prov.used_invariants) {
						CfgRepairClosedWorldRec rec = { 0 };
						rec.bb_addr = bb->addr;
						rec.term_addr = op.addr;
						rec.used_preds = prov.used_preds;
						rec.used_invariants = prov.used_invariants;
						snapshot_sorted_preds(pred_map, bb->addr, rec.pred_addrs, &rec.pred_count);
						rz_vector_init(&rec.targets, sizeof(ut64), NULL, NULL);
						if (!cw_rec_copy_targets(&rec, &resolved) || !rz_vector_push(cw_recs, &rec)) {
							rz_vector_fini(&rec.targets);
						}
					} else if (repaired_switches) {
						rz_set_u_add(repaired_switches, op.addr);
					}
				}
			}
			rz_vector_fini(&resolved);
		}
		rz_analysis_op_fini(&op);
	}

	rz_set_u_free(reverted_this_round);
	ht_up_free(fcn_bbs);
	cfg_repair_pred_map_free(pred_map);

	if (need_prune && !rz_interrupt_is_breaked(analysis->intr)) {
		if (cfg_repair_prune_unreachable_bbs(analysis, fcn) && pruned_out) {
			*pruned_out = true;
		}
	}
	return added;
}

static RzAnalysisBlock *find_bb_with_term_addr(RzAnalysis *analysis, const RzAnalysisFunction *fcn, ut64 term_addr) {
	void **it;
	rz_pvector_foreach (fcn->bbs, it) {
		RzAnalysisBlock *bb = *it;
		if (!bb || !bb->ninstr) {
			continue;
		}
		if (term_addr < bb->addr || term_addr >= bb->addr + bb->size) {
			continue;
		}
		RzAnalysisOp op = { 0 };
		bool match = cfg_repair_get_bb_term_op(analysis, bb, &op) && op.addr == term_addr;
		rz_analysis_op_fini(&op);
		if (match) {
			return bb;
		}
	}
	return NULL;
}

/**
 * \brief Post-split fallback for deferred heuristic delta jump tables not resolved by cfg_repair.
 */
static bool cfg_repair_apply_deferred_deltas(RzAnalysis *analysis, RzAnalysisFunction *fcn,
	RzVector /*<RzAnalysisTaskItem>*/ *tasks,
	RZ_NULLABLE RzVector /*<CfgRepairDeferredDelta>*/ *deferred_deltas) {
	if (!deferred_deltas || rz_vector_empty(deferred_deltas) || !analysis->opt.jmptbl) {
		return false;
	}
	bool added = false;
	CfgRepairDeferredDelta *d;
	rz_vector_foreach (deferred_deltas, d) {
		if (rz_interrupt_is_breaked(analysis->intr)) {
			break;
		}
		if (d->jmp_addr == UT64_MAX) {
			continue;
		}
		RzAnalysisBlock *bb = find_bb_with_term_addr(analysis, fcn, d->jmp_addr);
		if (!bb) {
			d->jmp_addr = UT64_MAX;
			continue;
		}
		if (bb->switch_op || bb->jump != UT64_MAX || bb->fail != UT64_MAX) {
			/* Already resolved cleanly by cfg_repair */
			d->jmp_addr = UT64_MAX;
			continue;
		}
		RzStackAddr sp = rz_analysis_block_get_sp_at_end(bb);
		if (sp == RZ_STACK_ADDR_INVALID) {
			sp = d->sp;
		}
		RzAnalysisJmpTableParams dparams = {
			.jmp_address = d->jmp_addr,
			.jmptbl_loc = d->jmptbl_loc,
			.casetbl_loc = d->casetbl_loc,
			.entry_size = 4,
			.jmptbl_off = d->jmptbl_off,
			.sp = sp,
			.tasks = tasks
		};
		if (rz_analysis_get_jmptbl_info(analysis, fcn, bb, d->jmp_addr, &dparams) ||
			rz_analysis_get_delta_jmptbl_info(analysis, fcn, d->jmp_addr, d->lea_addr, &dparams)) {
			bool ok = d->casetbl_loc == d->jmptbl_off
				? rz_analysis_walkthrough_jmptbl(analysis, fcn, bb, &dparams)
				: rz_analysis_walkthrough_casetbl(analysis, fcn, bb, &dparams);
			if (ok) {
				analysis->lea_jmptbl_ip = d->jmp_addr;
				added = true;
			}
		}
		d->jmp_addr = UT64_MAX;
	}
	return added;
}

static int run_open_world_fixpoint(RzAnalysis *analysis, RzAnalysisFunction *fcn,
	RzVector /*<RzAnalysisTaskItem>*/ *tasks,
	RZ_NULLABLE RzVector /*<CfgRepairDeferredDelta>*/ *deferred_deltas,
	RzSetU *repaired_switches, int *rounds_used, bool *pruned_out, int ret) {
	while (*rounds_used < CFG_REPAIR_MAX_ROUNDS) {
		if (rz_interrupt_is_breaked(analysis->intr)) {
			break;
		}
		if (cfg_repair_fcn_opaque_pass(analysis, fcn) && pruned_out) {
			*pruned_out = true;
		}
		if (rz_interrupt_is_breaked(analysis->intr)) {
			break;
		}
		bool added = cfg_repair_fcn_indirect_pass(analysis, fcn, tasks);
		if (!rz_interrupt_is_breaked(analysis->intr) &&
			cfg_repair_fcn_intrablock_pass(analysis, fcn, tasks, repaired_switches, pruned_out)) {
			added = true;
		}
		if (!added) {
			break;
		}
		(*rounds_used)++;
		int r = rz_analysis_run_tasks_ex(tasks, false, deferred_deltas);
		if (r == RZ_ANALYSIS_RET_END || (ret != RZ_ANALYSIS_RET_END && r != RZ_ANALYSIS_RET_ERROR)) {
			ret = r;
		}
	}
	return ret;
}

/**
 * \brief Run phased open-world then closed-world CFG repair passes on \p fcn.
 */
RZ_IPI int rz_analysis_cfg_repair_fcn_run(RZ_NONNULL RzAnalysis *analysis, RZ_NONNULL RzAnalysisFunction *fcn,
	RZ_NONNULL RzVector /*<RzAnalysisTaskItem>*/ *tasks,
	RZ_NULLABLE RzVector /*<CfgRepairDeferredDelta>*/ *deferred_deltas, int ret) {
	if (!analysis || !analysis->opt.deobf_cfg || !fcn || !fcn->bbs || !analysis->iob.io) {
		return ret;
	}
	RzSetU *repaired_switches = rz_set_u_new();
	CfgRepairFcnInvariants *inv_cache = cfg_repair_invariants_new();
	RzVector /*<CfgRepairClosedWorldRec>*/ cw_recs;
	rz_vector_init(&cw_recs, sizeof(CfgRepairClosedWorldRec), cw_rec_fini, NULL);
	if (!repaired_switches || !inv_cache) {
		rz_set_u_free(repaired_switches);
		cfg_repair_invariants_free(inv_cache);
		rz_vector_fini(&cw_recs);
		return ret;
	}

	int rounds_used = 0;
	bool pruned_since_inv = false;

	/* Phase A: Run all open-world-safe single-block / intra-block passes to fixpoint
	 * BEFORE any closed-world predecessor slicing or whole-function invariant inference. */
	ret = run_open_world_fixpoint(analysis, fcn, tasks, deferred_deltas, repaired_switches,
		&rounds_used, &pruned_since_inv, ret);

	/* Phase B: Closed-world multiblock passes with re-verification whenever the CFG grows,
	 * followed by deferred heuristic delta-table fallback for still-unresolved jumps. */
	ut64 prev_sig = 0;
	bool have_prev_sig = false;
	while (rounds_used < CFG_REPAIR_MAX_ROUNDS) {
		if (rz_interrupt_is_breaked(analysis->intr)) {
			break;
		}
		if (pruned_since_inv) {
			cfg_repair_invariants_reset(inv_cache);
			pruned_since_inv = false;
		}
		ut64 cur_sig = compute_cfg_signature(fcn);
		bool cfg_changed = !have_prev_sig || (cur_sig != prev_sig);
		prev_sig = cur_sig;
		have_prev_sig = true;

		bool mb_pruned = false;
		bool added = cfg_repair_fcn_multiblock_pass(analysis, fcn, tasks, inv_cache, &cw_recs,
			repaired_switches, cfg_changed, &mb_pruned);
		if (mb_pruned) {
			pruned_since_inv = true;
		}
		if (!added && !rz_interrupt_is_breaked(analysis->intr)) {
			added = cfg_repair_apply_deferred_deltas(analysis, fcn, tasks, deferred_deltas);
		}
		if (!added) {
			break;
		}
		rounds_used++;
		int r = rz_analysis_run_tasks_ex(tasks, false, deferred_deltas);
		if (r == RZ_ANALYSIS_RET_END || (ret != RZ_ANALYSIS_RET_END && r != RZ_ANALYSIS_RET_ERROR)) {
			ret = r;
		}
		ret = run_open_world_fixpoint(analysis, fcn, tasks, deferred_deltas, repaired_switches,
			&rounds_used, &pruned_since_inv, ret);
	}

	if (!rz_interrupt_is_breaked(analysis->intr)) {
		cfg_repair_fcn_opaque_pass(analysis, fcn);
	}

	rz_vector_fini(&cw_recs);
	cfg_repair_invariants_free(inv_cache);
	rz_set_u_free(repaired_switches);
	return ret;
}
