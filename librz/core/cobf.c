// SPDX-FileCopyrightText: 2027 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file
 * \brief Bounded RzIL opaque-predicate detection/folding and CFF dispatcher detection.
 */

#include <rz_core.h>
#include <rz_util/ht_up.h>
#include <rz_util/ht_uu.h>
#include "core_private.h"

#define OBF_CFF_MIN_BBS        8
#define OBF_CFF_MIN_INDEG      4
#define OBF_CFF_MIN_CASES      4
#define OBF_CFF_HUB_MIN_INDEG  6
#define OBF_CFF_MIN_BACK_EDGES 2

typedef struct {
	ut64 addr;
	ut64 bb_addr;
	const char *kind;
	bool always_taken;
	ut64 target;
	bool folded;
} ObfOpaquePredicate;

typedef struct {
	ut64 addr;
	ut32 indegree;
	ut32 back_edges;
	ut32 cases;
} ObfCffDispatcher;

static bool is_indirect_jmp(ut32 type) {
	const ut32 base = type & RZ_ANALYSIS_OP_TYPE_MASK;
	return base == RZ_ANALYSIS_OP_TYPE_UJMP || base == RZ_ANALYSIS_OP_TYPE_RJMP ||
		base == RZ_ANALYSIS_OP_TYPE_IJMP || base == RZ_ANALYSIS_OP_TYPE_IRJMP ||
		type == RZ_ANALYSIS_OP_TYPE_MJMP;
}

static void obf_append_comment(RzCore *core, ut64 addr, const char *cmt) {
	const char *old = rz_meta_get_string(core->analysis, RZ_META_TYPE_COMMENT, addr);
	if (old && strstr(old, cmt)) {
		return;
	}
	rz_core_meta_append(core, cmt, RZ_META_TYPE_COMMENT, addr);
}

static bool detect_bb_opaque(RzCore *core, RzAnalysisFunction *fcn,
	HtUP /*<RzAnalysisBlock *>*/ *fcn_bbs, RzAnalysisBlock *bb, bool fold,
	RZ_OUT ObfOpaquePredicate *out) {
	if (!bb || !bb->ninstr || bb->size == 0 || bb->switch_op ||
		bb->jump == UT64_MAX || bb->fail == UT64_MAX || bb->jump == bb->addr) {
		return false;
	}

	RzAnalysisOp term_op = { 0 };
	if (!rz_analysis_cfg_repair_get_bb_term_op(core->analysis, bb, &term_op)) {
		return false;
	}
	if ((term_op.type & RZ_ANALYSIS_OP_TYPE_MASK) != RZ_ANALYSIS_OP_TYPE_CJMP) {
		rz_analysis_op_fini(&term_op);
		return false;
	}

	bool matched = false;
	const char *kind = NULL;
	bool always_taken = false;
	ut64 live_target = UT64_MAX;
	ut64 dead_target = UT64_MAX;

	if (bb->jump == bb->fail && rz_analysis_cfg_repair_is_valid_target(core->analysis, bb->jump)) {
		kind = "same_target";
		always_taken = true;
		live_target = bb->jump;
		dead_target = UT64_MAX;
		matched = true;
	}

	if (!matched) {
		RzILAbsStepResult step = { 0 };
		if (rz_analysis_cfg_repair_eval_bb(core->analysis, bb, &term_op, &step) &&
			!step.unmodeled && step.has_branch && step.branch_known) {
			if (step.has_jmp) {
				if (step.jmp_is_const && step.jmp_target == term_op.jump) {
					live_target = bb->jump;
					dead_target = bb->fail;
					always_taken = true;
				}
			} else {
				live_target = bb->fail;
				dead_target = bb->jump;
				always_taken = false;
			}
			if (live_target != UT64_MAX &&
				rz_analysis_cfg_repair_is_valid_target(core->analysis, live_target)) {
				kind = "rzil";
				matched = true;
			}
		}
	}

	if (!matched && !term_op.delay && fcn_bbs) {
		RzAnalysisBlock *bb2 = ht_up_find(fcn_bbs, bb->fail, NULL);
		if (bb2 && bb2 != bb && bb2->addr != fcn->addr && bb2->ninstr == 1 &&
			!bb2->switch_op && bb2->jump == bb->jump && bb2->jump != bb2->addr) {
			RzAnalysisOp op2 = { 0 };
			if (rz_analysis_cfg_repair_get_bb_term_op(core->analysis, bb2, &op2)) {
				if ((op2.type & RZ_ANALYSIS_OP_TYPE_MASK) == RZ_ANALYSIS_OP_TYPE_CJMP &&
					!op2.delay &&
					(bb2->fail != UT64_MAX || bb2->jump == op2.jump) &&
					rz_analysis_cfg_repair_are_complementary_branches(term_op.il_op, op2.il_op) &&
					rz_analysis_cfg_repair_is_valid_target(core->analysis, bb->jump)) {
					kind = "complementary_pair";
					always_taken = true;
					live_target = bb->jump;
					dead_target = bb->fail;
					matched = true;
				}
				rz_analysis_op_fini(&op2);
			}
		}
	}

	if (matched) {
		out->addr = term_op.addr;
		out->bb_addr = bb->addr;
		out->kind = kind;
		out->always_taken = always_taken;
		out->target = live_target;
		out->folded = false;
		if (fold) {
			rz_analysis_cfg_repair_fold_cjmp_edge(core->analysis, bb, &term_op, live_target, dead_target);
			char *cmt = rz_str_newf("opaque (%s): %s -> 0x%" PFMT64x,
				kind, always_taken ? "always taken" : "never taken", live_target);
			if (cmt) {
				obf_append_comment(core, term_op.addr, cmt);
				free(cmt);
			}
			out->folded = true;
		}
	}

	rz_analysis_op_fini(&term_op);
	return matched;
}

static void cff_add_edge(HtUU *addr_to_idx, RzVector /*<size_t>*/ *succs,
	RzVector /*<size_t>*/ *preds, size_t *last_from, size_t src_idx, ut64 dst_addr) {
	if (dst_addr == UT64_MAX) {
		return;
	}
	bool found = false;
	ut64 dst_u64 = ht_uu_find(addr_to_idx, dst_addr, &found);
	if (!found) {
		return;
	}
	size_t dst_idx = (size_t)dst_u64;
	if (dst_idx == src_idx || last_from[dst_idx] == src_idx) {
		return;
	}
	last_from[dst_idx] = src_idx;
	rz_vector_push(&succs[src_idx], &dst_idx);
	rz_vector_push(&preds[dst_idx], &src_idx);
}

static void detect_fcn_cff(RzCore *core, RzAnalysisFunction *fcn, RzVector /*<ObfCffDispatcher>*/ *out) {
	if (!fcn || !fcn->bbs) {
		return;
	}
	const size_t nbbs = rz_pvector_len(fcn->bbs);
	if (nbbs < OBF_CFF_MIN_BBS) {
		return;
	}

	HtUU *addr_to_idx = ht_uu_new();
	RzVector *succs = RZ_NEWS0(RzVector, nbbs);
	RzVector *preds = RZ_NEWS0(RzVector, nbbs);
	size_t *last_from = RZ_NEWS(size_t, nbbs);
	ut32 *visited_gen = RZ_NEWS0(ut32, nbbs);
	size_t *queue = RZ_NEWS(size_t, nbbs);
	size_t initialized = 0;

	if (!addr_to_idx || !succs || !preds || !last_from || !visited_gen || !queue) {
		goto cleanup;
	}

	for (size_t i = 0; i < nbbs; i++) {
		rz_vector_init(&succs[i], sizeof(size_t), NULL, NULL);
		rz_vector_init(&preds[i], sizeof(size_t), NULL, NULL);
		last_from[i] = SIZE_MAX;
		initialized = i + 1;
		RzAnalysisBlock *bb = rz_pvector_at(fcn->bbs, i);
		if (bb) {
			ht_uu_insert(addr_to_idx, bb->addr, (ut64)i);
		}
	}

	for (size_t u = 0; u < nbbs; u++) {
		if (rz_interrupt_is_breaked(core->intr)) {
			goto cleanup;
		}
		RzAnalysisBlock *bb = rz_pvector_at(fcn->bbs, u);
		if (!bb) {
			continue;
		}
		cff_add_edge(addr_to_idx, succs, preds, last_from, u, bb->jump);
		cff_add_edge(addr_to_idx, succs, preds, last_from, u, bb->fail);
		if (bb->switch_op && bb->switch_op->cases) {
			void **cit;
			rz_pvector_foreach (bb->switch_op->cases, cit) {
				RzAnalysisCaseOp *cop = *cit;
				if (cop) {
					cff_add_edge(addr_to_idx, succs, preds, last_from, u, cop->jump);
				}
			}
		}
	}

	ut32 gen = 0;
	for (size_t v = 0; v < nbbs; v++) {
		if (rz_interrupt_is_breaked(core->intr)) {
			break;
		}
		RzAnalysisBlock *bb = rz_pvector_at(fcn->bbs, v);
		if (!bb) {
			continue;
		}
		size_t deg = rz_vector_len(&preds[v]);
		if (deg < OBF_CFF_MIN_INDEG || deg * 3 < nbbs) {
			continue;
		}
		ut32 ncases = (bb->switch_op && bb->switch_op->cases)
			? (ut32)RZ_MIN(rz_pvector_len(bb->switch_op->cases), (size_t)UT32_MAX)
			: 0;
		bool indirect = false;
		bool is_branch = (bb->jump != UT64_MAX && bb->fail != UT64_MAX && bb->jump != bb->fail);
		if (ncases < OBF_CFF_MIN_CASES && is_branch) {
			/* Guarded switch header (`cmp state, N; ja default` -> dedicated switch BB) */
			ut64 nexts[2] = { bb->fail, bb->jump };
			for (int k = 0; k < 2; k++) {
				bool found_sw = false;
				ut64 sw_u64 = ht_uu_find(addr_to_idx, nexts[k], &found_sw);
				if (!found_sw) {
					continue;
				}
				size_t sw_idx = (size_t)sw_u64;
				if (sw_idx == v || rz_vector_len(&preds[sw_idx]) != 1) {
					continue;
				}
				RzAnalysisBlock *sw_bb = rz_pvector_at(fcn->bbs, sw_idx);
				if (sw_bb && sw_bb->switch_op && sw_bb->switch_op->cases) {
					ut32 sw_cases = (ut32)RZ_MIN(rz_pvector_len(sw_bb->switch_op->cases), (size_t)UT32_MAX);
					if (sw_cases > ncases) {
						ncases = sw_cases;
					}
				}
			}
		}
		if (bb->ninstr > 0 && ncases < OBF_CFF_MIN_CASES) {
			RzAnalysisOp op = { 0 };
			if (rz_analysis_cfg_repair_get_bb_term_op(core->analysis, bb, &op)) {
				indirect = is_indirect_jmp(op.type);
				rz_analysis_op_fini(&op);
			}
		}
		if (!(ncases >= OBF_CFF_MIN_CASES || indirect ||
			    (is_branch && deg >= OBF_CFF_HUB_MIN_INDEG && deg * 2 >= nbbs))) {
			continue;
		}
		if (rz_vector_empty(&succs[v])) {
			continue;
		}

		/* Require genuine loop/cycle participation back into candidate dispatcher */
		gen++;
		if (gen == 0) {
			memset(visited_gen, 0, nbbs * sizeof(*visited_gen));
			gen = 1;
		}
		size_t qhead = 0;
		size_t qtail = 0;
		visited_gen[v] = gen;
		size_t *sit;
		rz_vector_foreach (&succs[v], sit) {
			size_t nxt = *sit;
			if (visited_gen[nxt] != gen) {
				visited_gen[nxt] = gen;
				queue[qtail++] = nxt;
			}
		}
		while (qhead < qtail) {
			size_t cur = queue[qhead++];
			rz_vector_foreach (&succs[cur], sit) {
				size_t nxt = *sit;
				if (visited_gen[nxt] != gen) {
					visited_gen[nxt] = gen;
					queue[qtail++] = nxt;
				}
			}
		}

		size_t back_edges = 0;
		size_t *pit;
		rz_vector_foreach (&preds[v], pit) {
			if (visited_gen[*pit] == gen) {
				back_edges++;
			}
		}
		if (back_edges < OBF_CFF_MIN_BACK_EDGES) {
			continue;
		}

		ObfCffDispatcher d = {
			.addr = bb->addr,
			.indegree = (ut32)RZ_MIN(deg, (size_t)UT32_MAX),
			.back_edges = (ut32)RZ_MIN(back_edges, (size_t)UT32_MAX),
			.cases = ncases,
		};
		rz_vector_push(out, &d);
	}

cleanup:
	for (size_t i = 0; i < initialized; i++) {
		rz_vector_fini(&succs[i]);
		rz_vector_fini(&preds[i]);
	}
	free(queue);
	free(visited_gen);
	free(last_from);
	free(preds);
	free(succs);
	ht_uu_free(addr_to_idx);
}

static void analyze_fcn_obfuscation(RzCore *core, RzAnalysisFunction *fcn, bool fold,
	RzVector /*<ObfOpaquePredicate>*/ *opaques, RzVector /*<ObfCffDispatcher>*/ *dispatchers,
	RzCmdStateOutput *state) {
	if (!fcn || !fcn->bbs) {
		return;
	}
	rz_vector_clear(opaques);
	rz_vector_clear(dispatchers);

	HtUP *fcn_bbs = ht_up_new(NULL, NULL);
	void **bit;
	if (fcn_bbs) {
		rz_pvector_foreach (fcn->bbs, bit) {
			RzAnalysisBlock *bb = *bit;
			if (bb) {
				ht_up_insert(fcn_bbs, bb->addr, bb);
			}
		}
	}

	bool any_folded = false;
	rz_pvector_foreach (fcn->bbs, bit) {
		if (rz_interrupt_is_breaked(core->intr)) {
			break;
		}
		ObfOpaquePredicate hit;
		if (detect_bb_opaque(core, fcn, fcn_bbs, *bit, fold, &hit)) {
			any_folded |= hit.folded;
			rz_vector_push(opaques, &hit);
		}
	}
	ht_up_free(fcn_bbs);

	if (any_folded) {
		rz_analysis_cfg_repair_prune_unreachable_bbs(core->analysis, fcn);
	}
	detect_fcn_cff(core, fcn, dispatchers);

	if (rz_vector_empty(opaques) && rz_vector_empty(dispatchers)) {
		return;
	}

	if (state->mode == RZ_OUTPUT_MODE_JSON) {
		PJ *pj = state->d.pj;
		pj_o(pj);
		pj_kn(pj, "offset", fcn->addr);
		pj_ks(pj, "name", rz_str_get(fcn->name));
		pj_kb(pj, "obfuscated", true);
		pj_ka(pj, "opaque_predicates");
		ObfOpaquePredicate *op;
		rz_vector_foreach (opaques, op) {
			pj_o(pj);
			pj_kn(pj, "addr", op->addr);
			pj_kn(pj, "bb", op->bb_addr);
			pj_ks(pj, "kind", op->kind);
			pj_kb(pj, "always_taken", op->always_taken);
			pj_kn(pj, "target", op->target);
			pj_kb(pj, "folded", op->folded);
			pj_end(pj);
		}
		pj_end(pj);
		pj_ka(pj, "cff_dispatchers");
		ObfCffDispatcher *d;
		rz_vector_foreach (dispatchers, d) {
			pj_o(pj);
			pj_kn(pj, "addr", d->addr);
			pj_kn(pj, "indegree", d->indegree);
			pj_kn(pj, "back_edges", d->back_edges);
			pj_kn(pj, "cases", d->cases);
			pj_end(pj);
		}
		pj_end(pj);
		pj_end(pj);
	} else if (state->mode == RZ_OUTPUT_MODE_QUIET) {
		rz_cons_printf(core->cons, "0x%08" PFMT64x " %s opaque=%" PFMTSZu " cff=%" PFMTSZu "\n",
			fcn->addr, rz_str_get(fcn->name), rz_vector_len(opaques), rz_vector_len(dispatchers));
	} else {
		rz_cons_printf(core->cons, "0x%08" PFMT64x " %s (opaque: %" PFMTSZu ", cff: %" PFMTSZu ")\n",
			fcn->addr, rz_str_get(fcn->name), rz_vector_len(opaques), rz_vector_len(dispatchers));
		ObfOpaquePredicate *op;
		rz_vector_foreach (opaques, op) {
			rz_cons_printf(core->cons, "  opaque 0x%08" PFMT64x " [%s] %s -> 0x%08" PFMT64x "%s\n",
				op->addr, op->kind, op->always_taken ? "always-taken" : "never-taken",
				op->target, op->folded ? " (folded)" : "");
		}
		ObfCffDispatcher *d;
		rz_vector_foreach (dispatchers, d) {
			rz_cons_printf(core->cons, "  cff-dispatcher 0x%08" PFMT64x " indegree=%u back_edges=%u cases=%u\n",
				d->addr, d->indegree, d->back_edges, d->cases);
		}
	}
}

static RzCmdStatus analyze_obfuscation(RzCore *core, int argc, const char **argv, bool fold, RzCmdStateOutput *state) {
	RzAnalysisFunction *single_fcn = NULL;
	RzList *fcns = NULL;
	if (argc == 2) {
		ut64 addr = UT64_MAX;
		if (rz_num_math_ut64_checked(core->num, argv[1], &addr)) {
			single_fcn = rz_analysis_get_fcn_in(core->analysis, addr, 0);
		}
		if (!single_fcn) {
			single_fcn = rz_analysis_get_function_byname(core->analysis, argv[1]);
		}
		if (!single_fcn) {
			RZ_LOG_ERROR("Cannot find function '%s'\n", argv[1]);
			return RZ_CMD_STATUS_ERROR;
		}
	} else {
		fcns = rz_analysis_function_list(core->analysis);
		if (!fcns) {
			return RZ_CMD_STATUS_ERROR;
		}
	}

	rz_cmd_state_output_array_start(state);
	rz_interrupt_break_push(core->intr, NULL, NULL);

	RzVector opaques;
	RzVector dispatchers;
	rz_vector_init(&opaques, sizeof(ObfOpaquePredicate), NULL, NULL);
	rz_vector_init(&dispatchers, sizeof(ObfCffDispatcher), NULL, NULL);

	if (single_fcn) {
		analyze_fcn_obfuscation(core, single_fcn, fold, &opaques, &dispatchers, state);
	} else {
		RzListIter *fit;
		RzAnalysisFunction *fcn;
		rz_list_foreach (fcns, fit, fcn) {
			if (rz_interrupt_is_breaked(core->intr)) {
				break;
			}
			analyze_fcn_obfuscation(core, fcn, fold, &opaques, &dispatchers, state);
		}
	}

	rz_vector_fini(&dispatchers);
	rz_vector_fini(&opaques);
	rz_interrupt_break_pop(core->intr);
	rz_cmd_state_output_array_end(state);
	return RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_analyze_all_obfuscation_handler(RzCore *core, int argc, const char **argv, RzCmdStateOutput *state) {
	return analyze_obfuscation(core, argc, argv, false, state);
}

RZ_IPI RzCmdStatus rz_analyze_all_obfuscation_fold_handler(RzCore *core, int argc, const char **argv, RzCmdStateOutput *state) {
	return analyze_obfuscation(core, argc, argv, true, state);
}
