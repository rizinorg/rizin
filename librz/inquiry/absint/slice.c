// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file
 * \brief Def-use recording and backward/forward slicing over RzAbsInt results
 */

#include "absint_priv.h"

#define SLICE_VISIT_KEY_BUF_SIZE 96
#define SLICE_EDGE_KEY_BUF_SIZE  96

static bool slice_loc_eq(const RzAbsIntSliceLoc *a, const RzAbsIntSliceLoc *b) {
	if (a->kind != b->kind) {
		return false;
	}
	if (a->kind == RZ_ABSINT_SLICE_LOC_VAR) {
		return a->var.hash == b->var.hash;
	}
	return a->mem.addr == b->mem.addr && a->mem.size == b->mem.size;
}

static bool slice_loc_overlaps(const RzAbsIntSliceLoc *a, const RzAbsIntSliceLoc *b) {
	if (a->kind != b->kind) {
		return false;
	}
	if (a->kind == RZ_ABSINT_SLICE_LOC_VAR) {
		return a->var.hash == b->var.hash;
	}
	ut64 a_sz = a->mem.size ? a->mem.size : 1;
	ut64 b_sz = b->mem.size ? b->mem.size : 1;
	if (UT64_ADD_OVFCHK(a->mem.addr, a_sz) || UT64_ADD_OVFCHK(b->mem.addr, b_sz)) {
		return true;
	}
	return a->mem.addr < b->mem.addr + b_sz && b->mem.addr < a->mem.addr + a_sz;
}

static bool slice_loc_kills(const RzAbsIntSliceLoc *def_loc, const RzAbsIntSliceLoc *target_loc) {
	if (def_loc->kind != target_loc->kind) {
		return false;
	}
	if (def_loc->kind == RZ_ABSINT_SLICE_LOC_VAR) {
		return def_loc->var.hash == target_loc->var.hash;
	}
	if (def_loc->mem.size == 0) {
		return false;
	}
	ut64 d_sz = def_loc->mem.size;
	ut64 t_sz = target_loc->mem.size ? target_loc->mem.size : 1;
	if (UT64_ADD_OVFCHK(def_loc->mem.addr, d_sz) || UT64_ADD_OVFCHK(target_loc->mem.addr, t_sz)) {
		return false;
	}
	return def_loc->mem.addr <= target_loc->mem.addr &&
		def_loc->mem.addr + d_sz >= target_loc->mem.addr + t_sz;
}

static void insn_defuse_fini(void *e, void *user) {
	(void)user;
	RzAbsIntInsnDefUse *du = e;
	rz_vector_fini(&du->defs);
	rz_vector_fini(&du->uses);
}

/**
 * \brief Allocate a per-block def-use container for block \p start.
 */
RZ_IPI RZ_OWN RZ_NULLABLE RzAbsIntBlockDefUse *absint_defuse_block_new(ut64 start) {
	RzAbsIntBlockDefUse *bdu = RZ_NEW0(RzAbsIntBlockDefUse);
	if (!bdu) {
		return NULL;
	}
	bdu->start = start;
	rz_vector_init(&bdu->insns, sizeof(RzAbsIntInsnDefUse), insn_defuse_fini, NULL);
	return bdu;
}

/**
 * \brief Free a per-block def-use container (compatible with HtUP value-free callback).
 */
RZ_IPI void absint_defuse_block_free(RZ_OWN RZ_NULLABLE void *p) {
	RzAbsIntBlockDefUse *bdu = p;
	if (!bdu) {
		return;
	}
	rz_vector_fini(&bdu->insns);
	free(bdu);
}

/**
 * \brief Append a new instruction def-use record to \p bdu.
 */
RZ_IPI RZ_BORROW RZ_NULLABLE RzAbsIntInsnDefUse *absint_defuse_block_push_insn(RZ_NONNULL RzAbsIntBlockDefUse *bdu, ut64 addr, ut32 size) {
	rz_return_val_if_fail(bdu, NULL);
	RzAbsIntInsnDefUse *du = rz_vector_push(&bdu->insns, NULL);
	if (!du) {
		return NULL;
	}
	memset(du, 0, sizeof(*du));
	du->addr = addr;
	du->size = size;
	rz_vector_init(&du->defs, sizeof(RzAbsIntDefEntry), NULL, NULL);
	rz_vector_init(&du->uses, sizeof(RzAbsIntSliceLoc), NULL, NULL);
	return du;
}

/**
 * \brief Record a register or concrete-memory definition on the current instruction.
 */
RZ_IPI void absint_defuse_record_def(RZ_NONNULL RzAbsIntRunContext *ctx, const RzAbsIntSliceLoc *loc, bool is_kill) {
	rz_return_if_fail(ctx && ctx->cur_defuse && loc);
	bool effective_kill = is_kill && ctx->defuse_branch_depth == 0;
	RzAbsIntDefEntry *it;
	rz_vector_foreach (&ctx->cur_defuse->defs, it) {
		if (slice_loc_eq(&it->loc, loc)) {
			it->is_kill = it->is_kill || effective_kill;
			return;
		}
	}
	RzAbsIntDefEntry entry = {
		.loc = *loc,
		.is_kill = effective_kill
	};
	rz_vector_push(&ctx->cur_defuse->defs, &entry);
}

/**
 * \brief Record an upward-exposed register or concrete-memory use on the current instruction.
 */
RZ_IPI void absint_defuse_record_use(RZ_NONNULL RzAbsIntRunContext *ctx, const RzAbsIntSliceLoc *loc) {
	rz_return_if_fail(ctx && ctx->cur_defuse && loc);
	// If already unconditionally killed earlier in the same instruction, the use is not upward-exposed.
	RzAbsIntDefEntry *def_it;
	rz_vector_foreach (&ctx->cur_defuse->defs, def_it) {
		if (def_it->is_kill && slice_loc_kills(&def_it->loc, loc)) {
			return;
		}
	}
	RzAbsIntSliceLoc *use_it;
	rz_vector_foreach (&ctx->cur_defuse->uses, use_it) {
		if (slice_loc_eq(use_it, loc)) {
			return;
		}
	}
	rz_vector_push(&ctx->cur_defuse->uses, (void *)loc);
}

static void u64_vec_free(void *p) {
	rz_vector_free(p);
}

static void cfg_adj_add(HtUP /*<RzVector<ut64> *>*/ *adj, ut64 from, ut64 to) {
	RzVector /*<ut64>*/ *vec = ht_up_find(adj, from, NULL);
	if (!vec) {
		vec = rz_vector_new(sizeof(ut64), NULL, NULL);
		if (!vec || !ht_up_insert(adj, from, vec)) {
			rz_vector_free(vec);
			return;
		}
	}
	if (!rz_vector_contains(vec, &to)) {
		rz_vector_push(vec, &to);
	}
}

static HtUP /*<RzVector<ut64> *>*/ *cfg_build_dir(const RzAbsIntResult *res, bool reverse) {
	HtUP /*<RzVector<ut64> *>*/ *adj = ht_up_new(NULL, u64_vec_free);
	if (!adj) {
		return NULL;
	}
	RzIntervalTreeIter it;
	RzAbsIntBlock *block;
	rz_interval_tree_foreach (&res->blocks, it, block) {
		ut64 start = rz_absint_block_get_start(block);
		if (!ht_up_find(res->defuse, start, NULL)) {
			continue;
		}
		ut64 *target;
		rz_vector_foreach (&block->jump_targets, target) {
			if (ht_up_find(res->defuse, *target, NULL)) {
				cfg_adj_add(adj, reverse ? *target : start, reverse ? start : *target);
			}
		}
		if (block->is_fallthrough) {
			ut64 ft = rz_absint_block_get_end(block) + 1;
			if (ht_up_find(res->defuse, ft, NULL)) {
				cfg_adj_add(adj, reverse ? ft : start, reverse ? start : ft);
			}
		}
	}
	return adj;
}

typedef struct seed_lookup_ctx_t {
	const HtUP /*<RzAbsIntBlockDefUse *>*/ *defuse;
	ut64 seed_addr;
	const RzAbsIntBlockDefUse *found_bdu;
	size_t found_idx;
} SeedLookupCtx;

static bool seed_lookup_cb(RzIntervalNode *node, void *user) {
	SeedLookupCtx *lctx = user;
	RzAbsIntBlock *block = node->data;
	ut64 start = rz_absint_block_get_start(block);
	const RzAbsIntBlockDefUse *bdu = ht_up_find((HtUP *)lctx->defuse, start, NULL);
	if (!bdu) {
		return true;
	}
	for (size_t i = 0; i < rz_vector_len(&bdu->insns); i++) {
		const RzAbsIntInsnDefUse *du = rz_vector_index_ptr((RzVector *)&bdu->insns, i);
		if (du->addr == lctx->seed_addr) {
			lctx->found_bdu = bdu;
			lctx->found_idx = i;
			return false;
		}
	}
	return true;
}

static bool find_seed_insn(const RzAbsIntResult *res, ut64 seed_addr, const RzAbsIntBlockDefUse **bdu_out, size_t *idx_out) {
	SeedLookupCtx lctx = {
		.defuse = res->defuse,
		.seed_addr = seed_addr,
		.found_bdu = NULL,
		.found_idx = 0
	};
	rz_interval_tree_all_in((RzIntervalTree *)&res->blocks, seed_addr, true, seed_lookup_cb, &lctx);
	if (!lctx.found_bdu) {
		return false;
	}
	*bdu_out = lctx.found_bdu;
	*idx_out = lctx.found_idx;
	return true;
}

typedef struct slice_work_item_t {
	ut64 block_start;
	size_t insn_idx;
	ut64 anchor_addr; ///< use_addr (backward) or def_addr (forward)
	RzAbsIntSliceLoc loc;
} SliceWorkItem;

static void slice_work_push(RzVector /*<SliceWorkItem>*/ *queue, RzSetS *visited, ut64 block_start, size_t insn_idx, ut64 anchor_addr, const RzAbsIntSliceLoc *loc) {
	char key_buf[SLICE_VISIT_KEY_BUF_SIZE];
	ut64 id0 = loc->kind == RZ_ABSINT_SLICE_LOC_VAR ? loc->var.hash : loc->mem.addr;
	ut32 id1 = loc->kind == RZ_ABSINT_SLICE_LOC_VAR ? 0 : loc->mem.size;
	const char *key = rz_strf(key_buf, "%" PFMT64x ":%" PFMTSZx ":%" PFMT64x ":%u:%" PFMT64x ":%" PFMT32u,
		block_start, insn_idx, anchor_addr, (ut32)loc->kind, id0, id1);
	if (rz_set_s_contains(visited, key)) {
		return;
	}
	rz_set_s_add(visited, key);
	SliceWorkItem item = {
		.block_start = block_start,
		.insn_idx = insn_idx,
		.anchor_addr = anchor_addr,
		.loc = *loc
	};
	rz_vector_push(queue, &item);
}

static void slice_add_edge(RzAbsIntSlice *slice, RzSetS *edge_set, ut64 def_addr, ut64 use_addr, const RzAbsIntSliceLoc *loc) {
	char key_buf[SLICE_EDGE_KEY_BUF_SIZE];
	ut64 id0 = loc->kind == RZ_ABSINT_SLICE_LOC_VAR ? loc->var.hash : loc->mem.addr;
	ut32 id1 = loc->kind == RZ_ABSINT_SLICE_LOC_VAR ? 0 : loc->mem.size;
	const char *key = rz_strf(key_buf, "%" PFMT64x ":%" PFMT64x ":%u:%" PFMT64x ":%" PFMT32u,
		def_addr, use_addr, (ut32)loc->kind, id0, id1);
	if (rz_set_s_contains(edge_set, key)) {
		return;
	}
	rz_set_s_add(edge_set, key);
	RzAbsIntSliceEdge edge = {
		.def_addr = def_addr,
		.use_addr = use_addr,
		.loc = *loc
	};
	rz_vector_push(&slice->edges, &edge);
}

static int u64_asc_cmp(const void *a, const void *b, void *user) {
	(void)user;
	ut64 va = *(const ut64 *)a;
	ut64 vb = *(const ut64 *)b;
	return va < vb ? -1 : (va > vb ? 1 : 0);
}

static void slice_finalize_insns(RzAbsIntSlice *slice, RzSetU *insn_set) {
	RzIterator it = (RzIterator){ 0 };
	if (rz_set_u_as_iter(insn_set, &it)) {
		ut64 *addr_p;
		rz_iterator_foreach(&it, addr_p) {
			rz_vector_push(&slice->insns, addr_p);
		}
		rz_iterator_fini(&it);
	}
	rz_vector_sort(&slice->insns, u64_asc_cmp, false, NULL);
}

static RzAbsIntSlice *slice_new(ut64 seed_addr, const RzAbsIntSliceLoc *seed_loc) {
	RzAbsIntSlice *slice = RZ_NEW0(RzAbsIntSlice);
	if (!slice) {
		return NULL;
	}
	slice->seed_addr = seed_addr;
	slice->seed_loc = *seed_loc;
	rz_vector_init(&slice->insns, sizeof(ut64), NULL, NULL);
	rz_vector_init(&slice->edges, sizeof(RzAbsIntSliceEdge), NULL, NULL);
	return slice;
}

static void push_backward_before(const RzAbsIntResult *res, HtUP /*<RzVector<ut64> *>*/ *preds,
	RzVector /*<SliceWorkItem>*/ *queue, RzSetS *visited,
	const RzAbsIntBlockDefUse *bdu, size_t idx, ut64 use_addr, const RzAbsIntSliceLoc *loc) {
	if (idx > 0) {
		slice_work_push(queue, visited, bdu->start, idx - 1, use_addr, loc);
		return;
	}
	RzVector /*<ut64>*/ *pred_list = ht_up_find(preds, bdu->start, NULL);
	if (!pred_list) {
		return;
	}
	ut64 *pred_start;
	rz_vector_foreach (pred_list, pred_start) {
		const RzAbsIntBlockDefUse *pred_bdu = ht_up_find(res->defuse, *pred_start, NULL);
		if (pred_bdu && !rz_vector_empty(&pred_bdu->insns)) {
			slice_work_push(queue, visited, *pred_start, rz_vector_len(&pred_bdu->insns) - 1, use_addr, loc);
		}
	}
}

static void push_forward_after(const RzAbsIntResult *res, HtUP /*<RzVector<ut64> *>*/ *succs,
	RzVector /*<SliceWorkItem>*/ *queue, RzSetS *visited,
	const RzAbsIntBlockDefUse *bdu, size_t idx, ut64 def_addr, const RzAbsIntSliceLoc *loc) {
	if (idx + 1 < rz_vector_len(&bdu->insns)) {
		slice_work_push(queue, visited, bdu->start, idx + 1, def_addr, loc);
		return;
	}
	RzVector /*<ut64>*/ *succ_list = ht_up_find(succs, bdu->start, NULL);
	if (!succ_list) {
		return;
	}
	ut64 *succ_start;
	rz_vector_foreach (succ_list, succ_start) {
		const RzAbsIntBlockDefUse *succ_bdu = ht_up_find(res->defuse, *succ_start, NULL);
		if (succ_bdu && !rz_vector_empty(&succ_bdu->insns)) {
			slice_work_push(queue, visited, *succ_start, 0, def_addr, loc);
		}
	}
}

/**
 * \brief Compute a backward def-use slice from `(seed_addr, seed_loc)` across \p res.
 *
 * Returns all instruction addresses (sorted ascending) and def-use edges in the
 * analyzed CFG that influence \p seed_loc at \p seed_addr. Requires \p res to
 * have been produced with `RZ_ABSINT_RESULT_DIMEN_DEFUSE`.
 *
 * \return Owned RzAbsIntSlice, or NULL if \p res has no def-use data or \p seed_addr is absent.
 */
RZ_API RZ_OWN RZ_NULLABLE RzAbsIntSlice *rz_absint_slice_backward(
	RZ_NONNULL const RzAbsIntResult *res,
	ut64 seed_addr,
	RZ_NONNULL const RzAbsIntSliceLoc *seed_loc) {
	rz_return_val_if_fail(res && seed_loc, NULL);
	if (!res->defuse) {
		return NULL;
	}
	const RzAbsIntBlockDefUse *seed_bdu = NULL;
	size_t seed_idx = 0;
	if (!find_seed_insn(res, seed_addr, &seed_bdu, &seed_idx)) {
		return NULL;
	}

	HtUP /*<RzVector<ut64> *>*/ *preds = cfg_build_dir(res, true);
	RzAbsIntSlice *slice = slice_new(seed_addr, seed_loc);
	RzSetU *insn_set = rz_set_u_new();
	RzSetS *visited = rz_set_s_new(HT_STR_DUP);
	RzSetS *edge_set = rz_set_s_new(HT_STR_DUP);
	RzVector /*<SliceWorkItem>*/ queue;
	rz_vector_init(&queue, sizeof(SliceWorkItem), NULL, NULL);
	if (!preds || !slice || !insn_set || !visited || !edge_set) {
		rz_absint_slice_free(slice);
		slice = NULL;
		goto cleanup;
	}

	rz_set_u_add(insn_set, seed_addr);
	const RzAbsIntInsnDefUse *seed_insn = rz_vector_index_ptr((RzVector *)&seed_bdu->insns, seed_idx);
	bool seed_defs = false;
	bool seed_kills = false;
	RzAbsIntDefEntry *def_it;
	rz_vector_foreach ((RzVector *)&seed_insn->defs, def_it) {
		if (slice_loc_overlaps(&def_it->loc, seed_loc)) {
			seed_defs = true;
			if (def_it->is_kill && slice_loc_kills(&def_it->loc, seed_loc)) {
				seed_kills = true;
			}
		}
	}
	if (seed_defs) {
		RzAbsIntSliceLoc *use_it;
		rz_vector_foreach ((RzVector *)&seed_insn->uses, use_it) {
			push_backward_before(res, preds, &queue, visited, seed_bdu, seed_idx, seed_addr, use_it);
		}
	}
	if (!seed_kills) {
		push_backward_before(res, preds, &queue, visited, seed_bdu, seed_idx, seed_addr, seed_loc);
	}

	size_t steps = 0;
	while (!rz_vector_empty(&queue)) {
		if (steps >= RZ_ABSINT_SLICE_MAX_STEPS) {
			slice->truncated = true;
			break;
		}
		steps++;
		SliceWorkItem item;
		rz_vector_pop(&queue, &item);

		const RzAbsIntBlockDefUse *bdu = ht_up_find(res->defuse, item.block_start, NULL);
		bool killed = false;
		for (size_t i = item.insn_idx + 1; i-- > 0;) {
			const RzAbsIntInsnDefUse *insn = rz_vector_index_ptr((RzVector *)&bdu->insns, i);
			bool matched = (item.loc.kind == RZ_ABSINT_SLICE_LOC_MEM && insn->defs_unknown_mem);
			bool local_kill = false;
			RzAbsIntDefEntry *d;
			rz_vector_foreach ((RzVector *)&insn->defs, d) {
				if (slice_loc_overlaps(&d->loc, &item.loc)) {
					matched = true;
					if (d->is_kill && slice_loc_kills(&d->loc, &item.loc)) {
						local_kill = true;
					}
				}
			}
			if (matched) {
				rz_set_u_add(insn_set, insn->addr);
				slice_add_edge(slice, edge_set, insn->addr, item.anchor_addr, &item.loc);
				RzAbsIntSliceLoc *u;
				rz_vector_foreach ((RzVector *)&insn->uses, u) {
					push_backward_before(res, preds, &queue, visited, bdu, i, insn->addr, u);
				}
				if (local_kill) {
					killed = true;
					break;
				}
			}
			if (insn->is_call) {
				// Callee clobbers registers and writable memory (matches eval_call).
				killed = true;
				break;
			}
		}

		if (!killed) {
			push_backward_before(res, preds, &queue, visited, bdu, 0, item.anchor_addr, &item.loc);
		}
	}

	slice_finalize_insns(slice, insn_set);

cleanup:
	rz_vector_fini(&queue);
	rz_set_s_free(edge_set);
	rz_set_s_free(visited);
	rz_set_u_free(insn_set);
	ht_up_free(preds);
	return slice;
}

/**
 * \brief Compute a forward def-use slice from `(seed_addr, seed_loc)` across \p res.
 *
 * Returns all instruction addresses (sorted ascending) and def-use edges in the
 * analyzed CFG influenced by \p seed_loc starting at \p seed_addr. Requires \p res
 * to have been produced with `RZ_ABSINT_RESULT_DIMEN_DEFUSE`.
 *
 * \return Owned RzAbsIntSlice, or NULL if \p res has no def-use data or \p seed_addr is absent.
 */
RZ_API RZ_OWN RZ_NULLABLE RzAbsIntSlice *rz_absint_slice_forward(
	RZ_NONNULL const RzAbsIntResult *res,
	ut64 seed_addr,
	RZ_NONNULL const RzAbsIntSliceLoc *seed_loc) {
	rz_return_val_if_fail(res && seed_loc, NULL);
	if (!res->defuse) {
		return NULL;
	}
	const RzAbsIntBlockDefUse *seed_bdu = NULL;
	size_t seed_idx = 0;
	if (!find_seed_insn(res, seed_addr, &seed_bdu, &seed_idx)) {
		return NULL;
	}

	HtUP /*<RzVector<ut64> *>*/ *succs = cfg_build_dir(res, false);
	RzAbsIntSlice *slice = slice_new(seed_addr, seed_loc);
	RzSetU *insn_set = rz_set_u_new();
	RzSetS *visited = rz_set_s_new(HT_STR_DUP);
	RzSetS *edge_set = rz_set_s_new(HT_STR_DUP);
	RzVector /*<SliceWorkItem>*/ queue;
	rz_vector_init(&queue, sizeof(SliceWorkItem), NULL, NULL);
	if (!succs || !slice || !insn_set || !visited || !edge_set) {
		rz_absint_slice_free(slice);
		slice = NULL;
		goto cleanup;
	}

	rz_set_u_add(insn_set, seed_addr);
	const RzAbsIntInsnDefUse *seed_insn = rz_vector_index_ptr((RzVector *)&seed_bdu->insns, seed_idx);
	bool seed_uses = (seed_loc->kind == RZ_ABSINT_SLICE_LOC_MEM && seed_insn->uses_unknown_mem);
	RzAbsIntSliceLoc *use_it;
	rz_vector_foreach ((RzVector *)&seed_insn->uses, use_it) {
		if (slice_loc_overlaps(use_it, seed_loc)) {
			seed_uses = true;
			break;
		}
	}
	if (seed_uses) {
		RzAbsIntDefEntry *d;
		rz_vector_foreach ((RzVector *)&seed_insn->defs, d) {
			push_forward_after(res, succs, &queue, visited, seed_bdu, seed_idx, seed_addr, &d->loc);
		}
	}
	push_forward_after(res, succs, &queue, visited, seed_bdu, seed_idx, seed_addr, seed_loc);

	size_t steps = 0;
	while (!rz_vector_empty(&queue)) {
		if (steps >= RZ_ABSINT_SLICE_MAX_STEPS) {
			slice->truncated = true;
			break;
		}
		steps++;
		SliceWorkItem item;
		rz_vector_pop(&queue, &item);

		const RzAbsIntBlockDefUse *bdu = ht_up_find(res->defuse, item.block_start, NULL);
		bool killed = false;
		size_t n_insns = rz_vector_len(&bdu->insns);
		for (size_t i = item.insn_idx; i < n_insns; i++) {
			const RzAbsIntInsnDefUse *insn = rz_vector_index_ptr((RzVector *)&bdu->insns, i);
			bool uses_target = (item.loc.kind == RZ_ABSINT_SLICE_LOC_MEM && insn->uses_unknown_mem);
			RzAbsIntSliceLoc *u;
			rz_vector_foreach ((RzVector *)&insn->uses, u) {
				if (slice_loc_overlaps(u, &item.loc)) {
					uses_target = true;
					break;
				}
			}
			if (uses_target) {
				rz_set_u_add(insn_set, insn->addr);
				slice_add_edge(slice, edge_set, item.anchor_addr, insn->addr, &item.loc);
				RzAbsIntDefEntry *d;
				rz_vector_foreach ((RzVector *)&insn->defs, d) {
					push_forward_after(res, succs, &queue, visited, bdu, i, insn->addr, &d->loc);
				}
			}
			if (insn->is_call) {
				killed = true;
				break;
			}
			RzAbsIntDefEntry *d;
			rz_vector_foreach ((RzVector *)&insn->defs, d) {
				if (d->is_kill && slice_loc_kills(&d->loc, &item.loc)) {
					killed = true;
					break;
				}
			}
			if (killed) {
				break;
			}
		}

		if (!killed) {
			push_forward_after(res, succs, &queue, visited, bdu, n_insns - 1, item.anchor_addr, &item.loc);
		}
	}

	slice_finalize_insns(slice, insn_set);

cleanup:
	rz_vector_fini(&queue);
	rz_set_s_free(edge_set);
	rz_set_s_free(visited);
	rz_set_u_free(insn_set);
	ht_up_free(succs);
	return slice;
}

/**
 * \brief Free a slice returned by rz_absint_slice_backward or rz_absint_slice_forward.
 */
RZ_API void rz_absint_slice_free(RZ_OWN RZ_NULLABLE RzAbsIntSlice *slice) {
	if (!slice) {
		return;
	}
	rz_vector_fini(&slice->insns);
	rz_vector_fini(&slice->edges);
	free(slice);
}
