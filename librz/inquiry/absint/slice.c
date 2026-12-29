// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file
 * \brief Def-use recording and backward/forward slicing over RzAbsInt results
 */

#include "absint_priv.h"
#include <rz_util/ht_pp.h>

#define SLICE_LOC_KIND_ANY_MEM 2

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

typedef struct slice_block_loc_key_t {
	ut64 block_start;
	ut64 id0;
	ut32 id1;
	ut8 kind;
} SliceBlockLocKey;

typedef struct slice_edge_key_t {
	ut64 def_addr;
	ut64 use_addr;
	ut64 id0;
	ut32 id1;
	ut8 kind;
} SliceEdgeKey;

typedef struct slice_work_item_t {
	const RzAbsIntBlockDefUse *bdu;
	size_t insn_idx;
	ut64 anchor_addr; ///< use_addr (backward) or def_addr (forward)
	RzAbsIntSliceLoc loc;
	bool any_mem; ///< Forward-slice taint for unknown-address stores
} SliceWorkItem;

typedef struct slice_fwd_hit_t {
	ut64 use_addr;
	RzAbsIntSliceLoc edge_loc;
} SliceFwdHit;

static int slice_block_loc_cmp(const void *a, const void *b) {
	const SliceBlockLocKey *ka = a;
	const SliceBlockLocKey *kb = b;
	return (ka->block_start == kb->block_start && ka->id0 == kb->id0 &&
		       ka->id1 == kb->id1 && ka->kind == kb->kind)
		? 0
		: 1;
}

static ut32 slice_block_loc_hash(const void *k) {
	const SliceBlockLocKey *key = k;
	ut64 h = key->block_start ^ (key->id0 * 0x9e3779b97f4a7c15ULL);
	h ^= ((ut64)key->id1 << 8) | key->kind;
	return ht_default_hash_ut64(h);
}

static void *slice_block_loc_dup(const void *k) {
	SliceBlockLocKey *copy = RZ_NEW(SliceBlockLocKey);
	if (copy) {
		*copy = *(const SliceBlockLocKey *)k;
	}
	return copy;
}

static void slice_block_loc_fini_kv(HtPPKv *kv, void *user) {
	(void)user;
	free(kv->key);
	rz_vector_free(kv->value);
}

static HtPP /*<SliceBlockLocKey *, RzVector *>*/ *slice_boundary_cache_new(void) {
	HtPPOptions opt = {
		.cmp = slice_block_loc_cmp,
		.hashfn = slice_block_loc_hash,
		.dupkey = slice_block_loc_dup,
		.finiKV = slice_block_loc_fini_kv,
	};
	return ht_pp_new_opt(&opt);
}

static int slice_edge_cmp(const void *a, const void *b) {
	const SliceEdgeKey *ka = a;
	const SliceEdgeKey *kb = b;
	return (ka->def_addr == kb->def_addr && ka->use_addr == kb->use_addr &&
		       ka->id0 == kb->id0 && ka->id1 == kb->id1 && ka->kind == kb->kind)
		? 0
		: 1;
}

static ut32 slice_edge_hash(const void *k) {
	const SliceEdgeKey *key = k;
	ut64 h = key->def_addr ^ (key->use_addr * 0x9e3779b97f4a7c15ULL);
	h ^= key->id0 * 0xbf58476d1ce4e5b9ULL;
	h ^= ((ut64)key->id1 << 8) | key->kind;
	return ht_default_hash_ut64(h);
}

static void *slice_edge_dup(const void *k) {
	SliceEdgeKey *copy = RZ_NEW(SliceEdgeKey);
	if (copy) {
		*copy = *(const SliceEdgeKey *)k;
	}
	return copy;
}

static void slice_edge_fini_kv(HtPPKv *kv, void *user) {
	(void)user;
	free(kv->key);
}

static HtPP /*<SliceEdgeKey *, void *>*/ *slice_edge_set_new(void) {
	HtPPOptions opt = {
		.cmp = slice_edge_cmp,
		.hashfn = slice_edge_hash,
		.dupkey = slice_edge_dup,
		.finiKV = slice_edge_fini_kv,
	};
	return ht_pp_new_opt(&opt);
}

static SliceBlockLocKey slice_make_block_loc_key(ut64 block_start, const RzAbsIntSliceLoc *loc, bool any_mem) {
	SliceBlockLocKey key = {
		.block_start = block_start,
		.id0 = any_mem ? 0 : (loc->kind == RZ_ABSINT_SLICE_LOC_VAR ? loc->var.hash : loc->mem.addr),
		.id1 = any_mem ? 0 : (loc->kind == RZ_ABSINT_SLICE_LOC_VAR ? 0 : loc->mem.size),
		.kind = any_mem ? SLICE_LOC_KIND_ANY_MEM : (ut8)loc->kind,
	};
	return key;
}

static void slice_queue_push(RzVector /*<SliceWorkItem>*/ *queue,
	const RzAbsIntBlockDefUse *bdu, size_t insn_idx, ut64 anchor_addr,
	const RzAbsIntSliceLoc *loc, bool any_mem) {
	SliceWorkItem item = {
		.bdu = bdu,
		.insn_idx = insn_idx,
		.anchor_addr = anchor_addr,
		.loc = *loc,
		.any_mem = any_mem,
	};
	rz_vector_push(queue, &item);
}

static void slice_add_edge(RzAbsIntSlice *slice, HtPP /*<SliceEdgeKey *, void *>*/ *edge_set, ut64 def_addr, ut64 use_addr, const RzAbsIntSliceLoc *loc) {
	SliceEdgeKey key = {
		.def_addr = def_addr,
		.use_addr = use_addr,
		.id0 = loc->kind == RZ_ABSINT_SLICE_LOC_VAR ? loc->var.hash : loc->mem.addr,
		.id1 = loc->kind == RZ_ABSINT_SLICE_LOC_VAR ? 0 : loc->mem.size,
		.kind = (ut8)loc->kind,
	};
	bool found = false;
	ht_pp_find(edge_set, &key, &found);
	if (found) {
		return;
	}
	ht_pp_insert(edge_set, &key, (void *)1);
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

static int slice_edge_sort_cmp(const void *a, const void *b, void *user) {
	(void)user;
	const RzAbsIntSliceEdge *ea = a;
	const RzAbsIntSliceEdge *eb = b;
	if (ea->def_addr != eb->def_addr) {
		return ea->def_addr < eb->def_addr ? -1 : 1;
	}
	if (ea->use_addr != eb->use_addr) {
		return ea->use_addr < eb->use_addr ? -1 : 1;
	}
	if (ea->loc.kind != eb->loc.kind) {
		return ea->loc.kind < eb->loc.kind ? -1 : 1;
	}
	if (ea->loc.kind == RZ_ABSINT_SLICE_LOC_VAR) {
		return ea->loc.var.hash < eb->loc.var.hash ? -1 : (ea->loc.var.hash > eb->loc.var.hash ? 1 : 0);
	}
	if (ea->loc.mem.addr != eb->loc.mem.addr) {
		return ea->loc.mem.addr < eb->loc.mem.addr ? -1 : 1;
	}
	return ea->loc.mem.size < eb->loc.mem.size ? -1 : (ea->loc.mem.size > eb->loc.mem.size ? 1 : 0);
}

static void slice_finalize(RzAbsIntSlice *slice, RzSetU *insn_set) {
	RzIterator it = (RzIterator){ 0 };
	if (rz_set_u_as_iter(insn_set, &it)) {
		ut64 *addr_p;
		rz_iterator_foreach(&it, addr_p) {
			rz_vector_push(&slice->insns, addr_p);
		}
		rz_iterator_fini(&it);
	}
	rz_vector_sort(&slice->insns, u64_asc_cmp, false, NULL);
	rz_vector_sort(&slice->edges, slice_edge_sort_cmp, false, NULL);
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

static bool bwd_scan_block(
	RzAbsIntSlice *slice,
	RzSetU *insn_set,
	RzSetU *expanded_insns,
	HtPP /*<SliceEdgeKey *, void *>*/ *edge_set,
	RzVector /*<SliceWorkItem>*/ *queue,
	const RzAbsIntBlockDefUse *bdu,
	size_t scan_count,
	ut64 anchor_addr,
	const RzAbsIntSliceLoc *loc,
	RZ_NULLABLE RzVector /*<ut64>*/ *hits_out) {
	for (size_t i = scan_count; i-- > 0;) {
		const RzAbsIntInsnDefUse *insn = rz_vector_index_ptr((RzVector *)&bdu->insns, i);
		bool matched = (loc->kind == RZ_ABSINT_SLICE_LOC_MEM && insn->defs_unknown_mem);
		bool local_kill = false;
		RzAbsIntDefEntry *d;
		rz_vector_foreach ((RzVector *)&insn->defs, d) {
			if (slice_loc_overlaps(&d->loc, loc)) {
				matched = true;
				if (d->is_kill && slice_loc_kills(&d->loc, loc)) {
					local_kill = true;
				}
			}
		}
		if (matched) {
			if (hits_out) {
				ut64 def_addr = insn->addr;
				rz_vector_push(hits_out, &def_addr);
			}
			rz_set_u_add(insn_set, insn->addr);
			slice_add_edge(slice, edge_set, insn->addr, anchor_addr, loc);
			if (!rz_set_u_contains(expanded_insns, insn->addr)) {
				rz_set_u_add(expanded_insns, insn->addr);
				RzAbsIntSliceLoc *u;
				rz_vector_foreach ((RzVector *)&insn->uses, u) {
					slice_queue_push(queue, bdu, i, insn->addr, u, false);
				}
			}
			if (local_kill) {
				return true;
			}
		}
		if (insn->is_call) {
			// Callee clobbers registers and writable memory (matches eval_call).
			return true;
		}
	}
	return false;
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
	RzSetU *expanded_insns = rz_set_u_new();
	HtPP /*<SliceBlockLocKey *, RzVector *>*/ *entry_cache = slice_boundary_cache_new();
	HtPP /*<SliceEdgeKey *, void *>*/ *edge_set = slice_edge_set_new();
	RzSetU *vis_blocks = rz_set_u_new();
	RzVector /*<SliceWorkItem>*/ queue;
	RzVector /*<ut64>*/ bfs_queue;
	rz_vector_init(&queue, sizeof(SliceWorkItem), NULL, NULL);
	rz_vector_init(&bfs_queue, sizeof(ut64), NULL, NULL);
	if (!preds || !slice || !insn_set || !expanded_insns || !entry_cache || !edge_set || !vis_blocks) {
		rz_absint_slice_free(slice);
		slice = NULL;
		goto cleanup;
	}

	rz_set_u_add(insn_set, seed_addr);
	const RzAbsIntInsnDefUse *seed_insn = rz_vector_index_ptr((RzVector *)&seed_bdu->insns, seed_idx);
	bool seed_defs = (seed_loc->kind == RZ_ABSINT_SLICE_LOC_MEM && seed_insn->defs_unknown_mem);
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
		rz_set_u_add(expanded_insns, seed_addr);
		RzAbsIntSliceLoc *use_it;
		rz_vector_foreach ((RzVector *)&seed_insn->uses, use_it) {
			slice_queue_push(&queue, seed_bdu, seed_idx, seed_addr, use_it, false);
		}
	}
	if (!seed_kills) {
		slice_queue_push(&queue, seed_bdu, seed_idx, seed_addr, seed_loc, false);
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

		if (bwd_scan_block(slice, insn_set, expanded_insns, edge_set, &queue,
			    item.bdu, item.insn_idx, item.anchor_addr, &item.loc, NULL)) {
			continue;
		}

		// Reached entry of item.bdu without killing item.loc; consult (block_start, loc) cache.
		SliceBlockLocKey bkey = slice_make_block_loc_key(item.bdu->start, &item.loc, false);
		RzVector /*<ut64>*/ *cached = ht_pp_find(entry_cache, &bkey, NULL);
		if (cached) {
			ut64 *def_addr_p;
			rz_vector_foreach (cached, def_addr_p) {
				slice_add_edge(slice, edge_set, *def_addr_p, item.anchor_addr, &item.loc);
			}
			continue;
		}

		RzVector /*<ut64>*/ *pred_list = ht_up_find(preds, item.bdu->start, NULL);
		RzVector /*<ut64>*/ *hits = rz_vector_new(sizeof(ut64), NULL, NULL);
		if (!hits) {
			continue;
		}
		rz_set_u_clear(vis_blocks);
		rz_vector_purge(&bfs_queue);
		if (pred_list) {
			ut64 *pred_start;
			rz_vector_foreach (pred_list, pred_start) {
				if (!rz_set_u_contains(vis_blocks, *pred_start)) {
					rz_set_u_add(vis_blocks, *pred_start);
					rz_vector_push(&bfs_queue, pred_start);
				}
			}
		}

		bool bfs_truncated = false;
		while (!rz_vector_empty(&bfs_queue)) {
			if (steps >= RZ_ABSINT_SLICE_MAX_STEPS) {
				slice->truncated = true;
				bfs_truncated = true;
				break;
			}
			steps++;
			ut64 pstart = 0;
			rz_vector_pop(&bfs_queue, &pstart);
			const RzAbsIntBlockDefUse *pbdu = ht_up_find(res->defuse, pstart, NULL);
			if (!pbdu) {
				continue;
			}
			if (bwd_scan_block(slice, insn_set, expanded_insns, edge_set, &queue,
				    pbdu, rz_vector_len(&pbdu->insns), item.anchor_addr, &item.loc, hits)) {
				continue;
			}
			RzVector /*<ut64>*/ *ppreds = ht_up_find(preds, pstart, NULL);
			if (ppreds) {
				ut64 *pp;
				rz_vector_foreach (ppreds, pp) {
					if (!rz_set_u_contains(vis_blocks, *pp)) {
						rz_set_u_add(vis_blocks, *pp);
						rz_vector_push(&bfs_queue, pp);
					}
				}
			}
		}

		if (bfs_truncated || !ht_pp_insert(entry_cache, &bkey, hits)) {
			rz_vector_free(hits);
		}
	}

	slice_finalize(slice, insn_set);

cleanup:
	rz_vector_fini(&bfs_queue);
	rz_vector_fini(&queue);
	rz_set_u_free(vis_blocks);
	ht_pp_free(edge_set);
	ht_pp_free(entry_cache);
	rz_set_u_free(expanded_insns);
	rz_set_u_free(insn_set);
	ht_up_free(preds);
	return slice;
}

static void fwd_expand_insn_defs(
	RzSetU *expanded_insns,
	RzVector /*<SliceWorkItem>*/ *queue,
	const RzAbsIntBlockDefUse *bdu,
	size_t insn_idx,
	const RzAbsIntInsnDefUse *insn) {
	if (insn->is_call || rz_set_u_contains(expanded_insns, insn->addr)) {
		return;
	}
	rz_set_u_add(expanded_insns, insn->addr);
	RzAbsIntDefEntry *d;
	rz_vector_foreach ((RzVector *)&insn->defs, d) {
		slice_queue_push(queue, bdu, insn_idx, insn->addr, &d->loc, false);
	}
	if (insn->defs_unknown_mem) {
		RzAbsIntSliceLoc unk = rz_absint_slice_loc_mem(0, 0);
		slice_queue_push(queue, bdu, insn_idx, insn->addr, &unk, true);
	}
}

static bool fwd_scan_block(
	RzAbsIntSlice *slice,
	RzSetU *insn_set,
	RzSetU *expanded_insns,
	HtPP /*<SliceEdgeKey *, void *>*/ *edge_set,
	RzVector /*<SliceWorkItem>*/ *queue,
	const RzAbsIntBlockDefUse *bdu,
	size_t start_idx,
	ut64 anchor_addr,
	const RzAbsIntSliceLoc *loc,
	bool any_mem,
	RZ_NULLABLE RzVector /*<SliceFwdHit>*/ *hits_out) {
	size_t n_insns = rz_vector_len(&bdu->insns);
	for (size_t i = start_idx; i < n_insns; i++) {
		const RzAbsIntInsnDefUse *insn = rz_vector_index_ptr((RzVector *)&bdu->insns, i);
		bool uses_target = false;
		if (any_mem) {
			bool matched_concrete = false;
			RzAbsIntSliceLoc *u;
			rz_vector_foreach ((RzVector *)&insn->uses, u) {
				if (u->kind == RZ_ABSINT_SLICE_LOC_MEM) {
					uses_target = true;
					matched_concrete = true;
					slice_add_edge(slice, edge_set, anchor_addr, insn->addr, u);
					if (hits_out) {
						SliceFwdHit h = { .use_addr = insn->addr, .edge_loc = *u };
						rz_vector_push(hits_out, &h);
					}
				}
			}
			if (!matched_concrete && insn->uses_unknown_mem) {
				uses_target = true;
				RzAbsIntSliceLoc unk = rz_absint_slice_loc_mem(0, 0);
				slice_add_edge(slice, edge_set, anchor_addr, insn->addr, &unk);
				if (hits_out) {
					SliceFwdHit h = { .use_addr = insn->addr, .edge_loc = unk };
					rz_vector_push(hits_out, &h);
				}
			}
		} else {
			uses_target = (loc->kind == RZ_ABSINT_SLICE_LOC_MEM && insn->uses_unknown_mem);
			RzAbsIntSliceLoc *u;
			rz_vector_foreach ((RzVector *)&insn->uses, u) {
				if (slice_loc_overlaps(u, loc)) {
					uses_target = true;
					break;
				}
			}
			if (uses_target) {
				slice_add_edge(slice, edge_set, anchor_addr, insn->addr, loc);
				if (hits_out) {
					SliceFwdHit h = { .use_addr = insn->addr, .edge_loc = *loc };
					rz_vector_push(hits_out, &h);
				}
			}
		}
		if (uses_target) {
			rz_set_u_add(insn_set, insn->addr);
			fwd_expand_insn_defs(expanded_insns, queue, bdu, i, insn);
		}
		if (insn->is_call) {
			return true;
		}
		if (!any_mem) {
			RzAbsIntDefEntry *d;
			rz_vector_foreach ((RzVector *)&insn->defs, d) {
				if (d->is_kill && slice_loc_kills(&d->loc, loc)) {
					return true;
				}
			}
		}
	}
	return false;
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
	RzSetU *expanded_insns = rz_set_u_new();
	HtPP /*<SliceBlockLocKey *, RzVector *>*/ *exit_cache = slice_boundary_cache_new();
	HtPP /*<SliceEdgeKey *, void *>*/ *edge_set = slice_edge_set_new();
	RzSetU *vis_blocks = rz_set_u_new();
	RzVector /*<SliceWorkItem>*/ queue;
	RzVector /*<ut64>*/ bfs_queue;
	rz_vector_init(&queue, sizeof(SliceWorkItem), NULL, NULL);
	rz_vector_init(&bfs_queue, sizeof(ut64), NULL, NULL);
	if (!succs || !slice || !insn_set || !expanded_insns || !exit_cache || !edge_set || !vis_blocks) {
		rz_absint_slice_free(slice);
		slice = NULL;
		goto cleanup;
	}

	rz_set_u_add(insn_set, seed_addr);
	const RzAbsIntInsnDefUse *seed_insn = rz_vector_index_ptr((RzVector *)&seed_bdu->insns, seed_idx);
	if (!seed_insn->is_call) {
		bool seed_uses = (seed_loc->kind == RZ_ABSINT_SLICE_LOC_MEM && seed_insn->uses_unknown_mem);
		RzAbsIntSliceLoc *use_it;
		rz_vector_foreach ((RzVector *)&seed_insn->uses, use_it) {
			if (slice_loc_overlaps(use_it, seed_loc)) {
				seed_uses = true;
				break;
			}
		}
		if (seed_uses) {
			fwd_expand_insn_defs(expanded_insns, &queue, seed_bdu, seed_idx, seed_insn);
		}
		slice_queue_push(&queue, seed_bdu, seed_idx, seed_addr, seed_loc, false);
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

		if (fwd_scan_block(slice, insn_set, expanded_insns, edge_set, &queue,
			    item.bdu, item.insn_idx + 1, item.anchor_addr, &item.loc, item.any_mem, NULL)) {
			continue;
		}

		// Reached exit of item.bdu without killing item.loc; consult (block_start, loc) cache.
		SliceBlockLocKey bkey = slice_make_block_loc_key(item.bdu->start, &item.loc, item.any_mem);
		RzVector /*<SliceFwdHit>*/ *cached = ht_pp_find(exit_cache, &bkey, NULL);
		if (cached) {
			SliceFwdHit *h;
			rz_vector_foreach (cached, h) {
				slice_add_edge(slice, edge_set, item.anchor_addr, h->use_addr, &h->edge_loc);
			}
			continue;
		}

		RzVector /*<ut64>*/ *succ_list = ht_up_find(succs, item.bdu->start, NULL);
		RzVector /*<SliceFwdHit>*/ *hits = rz_vector_new(sizeof(SliceFwdHit), NULL, NULL);
		if (!hits) {
			continue;
		}
		rz_set_u_clear(vis_blocks);
		rz_vector_purge(&bfs_queue);
		if (succ_list) {
			ut64 *succ_start;
			rz_vector_foreach (succ_list, succ_start) {
				if (!rz_set_u_contains(vis_blocks, *succ_start)) {
					rz_set_u_add(vis_blocks, *succ_start);
					rz_vector_push(&bfs_queue, succ_start);
				}
			}
		}

		bool bfs_truncated = false;
		while (!rz_vector_empty(&bfs_queue)) {
			if (steps >= RZ_ABSINT_SLICE_MAX_STEPS) {
				slice->truncated = true;
				bfs_truncated = true;
				break;
			}
			steps++;
			ut64 sstart = 0;
			rz_vector_pop(&bfs_queue, &sstart);
			const RzAbsIntBlockDefUse *sbdu = ht_up_find(res->defuse, sstart, NULL);
			if (!sbdu) {
				continue;
			}
			if (fwd_scan_block(slice, insn_set, expanded_insns, edge_set, &queue,
				    sbdu, 0, item.anchor_addr, &item.loc, item.any_mem, hits)) {
				continue;
			}
			RzVector /*<ut64>*/ *ssuccs = ht_up_find(succs, sstart, NULL);
			if (ssuccs) {
				ut64 *ss;
				rz_vector_foreach (ssuccs, ss) {
					if (!rz_set_u_contains(vis_blocks, *ss)) {
						rz_set_u_add(vis_blocks, *ss);
						rz_vector_push(&bfs_queue, ss);
					}
				}
			}
		}

		if (bfs_truncated || !ht_pp_insert(exit_cache, &bkey, hits)) {
			rz_vector_free(hits);
		}
	}

	slice_finalize(slice, insn_set);

cleanup:
	rz_vector_fini(&bfs_queue);
	rz_vector_fini(&queue);
	rz_set_u_free(vis_blocks);
	ht_pp_free(edge_set);
	ht_pp_free(exit_cache);
	rz_set_u_free(expanded_insns);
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
