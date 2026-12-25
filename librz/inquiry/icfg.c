// SPDX-FileCopyrightText: 2026 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_inquiry/rz_icfg.h>
#include "icfg_priv.h"
#include "rz_config.h"

static int cf_node_cmp(const ConflictNode *a, const ConflictNode *b, void *user) {
	return (a->node_addr > b->node_addr) - (a->node_addr < b->node_addr);
}

static void add_conflict_node(RzVector /*<ConflictNode>*/ *node_conflicts, ut64 addr, enum conflict_reason reason) {
	rz_return_if_fail(reason != CONFLICT_REASON_INVALID);
	// printf("Add conflict 0x%lx type: %d\n", addr, reason);
	ConflictNode cf = { .node_addr = addr, .reason = reason };
	size_t idx = rz_vector_find_sorted(node_conflicts, &cf, (RzVectorComparator)cf_node_cmp, NULL);
	if (idx != SZT_MAX) {
		ConflictNode *existing = rz_vector_index_ptr(node_conflicts, idx);
		existing->reason |= reason;
		return;
	}

	cf.node_addr = addr;
	cf.reason = reason;
	rz_vector_insert_sorted(node_conflicts, &cf, (RzVectorComparator)cf_node_cmp, NULL);
	return;
}

RZ_IPI bool rz_icfg_edge_crosses_symbol(const RzVector *proc_entries, ut64 from, ut64 to) {
	if (from == to) {
		return false;
	}
	size_t n_procs = rz_vector_len(proc_entries);
	if (n_procs == 0) {
		return false;
	}

	ut64 low_addr = RZ_MIN(from, to);
	ut64 high_addr = RZ_MAX(from, to);

	// Find the index of the first procedure entry point above the lower address of the edge.
	size_t idx;
	size_t lo = 0, hi = n_procs;
	while (lo < hi) {
		idx = lo + ((hi - lo) >> 1);
		if (*(ut64 *)rz_vector_index_ptr(proc_entries, idx) <= low_addr) {
			lo = idx + 1;
		} else {
			hi = idx;
		}
	}
	if (lo == n_procs) {
		return false;
	}

	// Check if this procedure entry point is between the low and high address of the edge.
	ut64 v = *(ut64 *)rz_vector_index_ptr(proc_entries, lo);
	return v > low_addr && v < high_addr;
}

RZ_IPI char *rz_icfg_node_str(const RzICFGNode *node) {
	RzStrBuf sb = { 0 };
	rz_strbuf_init(&sb);
	rz_strbuf_appendf(&sb, "0x%08" PFMT64x " m: (", node->addr);
	if (node->memberships_n == 1) {
		rz_strbuf_appendf(&sb, "0x%08" PFMT64x, node->proc_memberships.m);
	} else {
		RzIterator it;
		rz_set_u_as_iter(node->proc_memberships.set, &it);
		size_t i = 0;
		ut64 *m;
		rz_iterator_foreach(&it, m) {
			if (i > 0) {
				rz_strbuf_append(&sb, ",");
			}
			rz_strbuf_appendf(&sb, "0x%08" PFMT64x, *m);
			i++;
		}
		rz_iterator_fini(&it);
	}
	rz_strbuf_append(&sb, ")");
	char *s = rz_strbuf_drain_nofree(&sb);
	rz_strbuf_fini(&sb);
	return s;
}

static bool icfg_proc_memberships_contains(const RzICFGNode *node, ut64 proc_membership) {
	if (node->memberships_n == 0) {
		return false;
	}
	if (node->memberships_n > 1) {
		return rz_set_u_contains(node->proc_memberships.set, proc_membership);
	}
	return node->proc_memberships.m == proc_membership;
}

/**
 * \brief Adds a procedure entry point to the memberships of \p node.
 *
 * \return True if \p proc_membership was newly added, false if it was already a member or on allocation failure.
 */
static bool icfg_proc_memberships_add(RZ_NONNULL RzICFGNode *node, ut64 proc_membership) {
	if (icfg_proc_memberships_contains(node, proc_membership)) {
		return false;
	}
	if (node->memberships_n < 1) {
		node->proc_memberships.m = proc_membership;
		node->memberships_n++;
		return true;
	}
	if (node->memberships_n == 1) {
		RzSetU *set = rz_set_u_new();
		if (!set) {
			return false;
		}
		rz_set_u_add(set, node->proc_memberships.m);
		node->proc_memberships.set = set;
		node->memberships_n++;
		rz_set_u_add(set, proc_membership);
		return true;
	}
	rz_set_u_add(node->proc_memberships.set, proc_membership);
	node->memberships_n++;
	return true;
}

static bool icfg_proc_memberships_update(RZ_NONNULL RzICFGNode *dst, const RZ_NONNULL RzICFGNode *src) {
	rz_return_val_if_fail(src->memberships_n > 0, false);
	if (src->memberships_n == 1) {
		return icfg_proc_memberships_add(dst, src->proc_memberships.m);
	}
	RzIterator iter;
	if (!rz_set_u_as_iter(src->proc_memberships.set, &iter)) {
		rz_warn_if_reached();
		return false;
	}
	bool added = false;
	ut64 *val;
	rz_iterator_foreach(&iter, val) {
		added |= icfg_proc_memberships_add(dst, *val);
	}
	rz_iterator_fini(&iter);
	return added;
}

static void icfg_proc_memberships_fini(RzICFGNode *node) {
	if (node->memberships_n > 1) {
		rz_set_u_free(node->proc_memberships.set);
	}
	node->memberships_n = 0;
}

static void rz_icfg_node_free(RZ_NULLABLE RZ_OWN RzICFGNode *node) {
	rz_return_if_fail(node);
	if (!node) {
		return;
	}
	rz_vector_fini(&node->insn_offsets);
	icfg_proc_memberships_fini(node);
	free(node);
}

ut64 node_hash(RZ_NULLABLE const void *data) {
	if (!data) {
		rz_warn_if_reached();
		return 0;
	}
	const RzICFGNode *node = data;
	return node->addr;
}

RZ_API RZ_OWN RzICFG *rz_icfg_new() {
	RzICFG *m = RZ_NEW0(RzICFG);
	if (!m) {
		return NULL;
	}
	RzGraph *icfg = rz_graph_new(RZ_GRAPH_IMPL_LIST, (RzGraphIdentifierHash)node_hash, (RzGraphNodeDataFree)rz_icfg_node_free, NULL);
	if (!icfg) {
		free(m);
		return NULL;
	}
	m->graph = icfg;
	rz_interval_tree_init(&m->itv_tree, NULL);
	m->prepared_edges = ht_up_new(NULL, (HtUPFreeValue)rz_vector_free);
	if (!m->prepared_edges) {
		rz_graph_free(icfg);
		free(m);
		return NULL;
	}
	m->unaligned = ht_up_new(NULL, (HtUPFreeValue)rz_vector_free);
	if (!m->unaligned) {
		ht_up_free(m->prepared_edges);
		rz_graph_free(icfg);
		free(m);
		return NULL;
	}
	rz_vector_init(&m->known_entries, sizeof(ut64), NULL, NULL);
	rz_vector_init(&m->node_conflicts, sizeof(ConflictNode), NULL, NULL);
	return m;
}

RZ_API void rz_icfg_free(RZ_NULLABLE RZ_OWN RzICFG *icfg) {
	if (!icfg) {
		return;
	}
	rz_interval_tree_fini(&icfg->itv_tree);
	rz_graph_free(icfg->graph);
	ht_up_free(icfg->prepared_edges);
	ht_up_free(icfg->unaligned);
	rz_vector_fini(&icfg->known_entries);
	rz_vector_fini(&icfg->node_conflicts);
	free(icfg);
}

RZ_API void rz_icfg_set_heuristics(RZ_BORROW RzICFG *icfg, RzICFGHeuristics heuristics) {
	rz_return_if_fail(icfg);
	icfg->heuristics = heuristics;
}

/**
 * \brief Creates an ICFGNode.
 *
 * \param addr The address of the node.
 * \param size The size of the node. 0 if the node is not mapped in memory.
 * \param insn_offsets The instruction offsets in the node. Can be NULL if \p size = 0.
 */
static RZ_OWN RzICFGNode *icfg_node_new(ut64 addr, size_t size, RZ_NULLABLE const RzVector *insn_offsets) {
	rz_return_val_if_fail((size == 0) ^ (insn_offsets != NULL), NULL);
	RzICFGNode *node = RZ_NEW0(RzICFGNode);
	if (!node) {
		return NULL;
	}
	node->addr = addr;
	if (size == 0) {
		node->unmapped = true;
		return node;
	}
	node->size = size;
	rz_vector_clone_into(&node->insn_offsets, insn_offsets);
	return node;
}

typedef struct {
	RzPVector /*<RzIntervalNode *>*/ *itv_node;
} CoveringNodes;

static int itv_node_cmp_desc(const RzIntervalNode *a, const RzIntervalNode *b, void *user) {
	return (a->start < b->start) - (a->start > b->start);
}

static bool itv_intersect_cb(RzIntervalNode *node, void *user) {
	RzPVector /*<RzIntervalNode *>*/ *overlaps = user;
	rz_pvector_insert_sorted(overlaps, node, (RzPVectorComparator)itv_node_cmp_desc, NULL);
	return true;
}

/**
 * \brief Adds an edge to the \ref RzICFG.prepared_edges hash map.
 *
 * \return True on success, false otherwise.
 */
static bool edges_add(RZ_NONNULL RzICFG *icfg, ut64 from, ut64 to, RzICFGEdgeType type) {
	rz_return_val_if_fail(icfg, false);
	RzVector *edges = ht_up_find(icfg->prepared_edges, from, NULL);
	if (!edges) {
		edges = rz_vector_new(sizeof(ICFGEdge), NULL, NULL);
		if (!edges ||
			!ht_up_insert(icfg->prepared_edges, from, edges)) {
			rz_vector_free(edges);
			rz_warn_if_reached();
			return false;
		}
	}
	ICFGEdge edge = { .from = from, .to = to, .type = type };
	return rz_vector_push(edges, &edge) != NULL;
}

/**
 * \brief Changes the start address of all prepared edges from \p from to \p repl.
 */
static void edges_update_from_address(HtUP /* ut64, RzVector<ICFGEdge> */ *prepared_edges, ut64 from, ut64 repl) {
	RzVector *edges = ht_up_find(prepared_edges, from, NULL);
	if (!edges || from == repl) {
		return;
	}
	ICFGEdge *e;
	rz_vector_foreach (edges, e) {
		e->from = repl;
	}
	RzVector *repl_edges = ht_up_find(prepared_edges, repl, NULL);
	if (!repl_edges) {
		if (!ht_up_update_key(prepared_edges, from, repl)) {
			rz_warn_if_reached();
		}
		return;
	}
	// There are already edges prepared from the replacement address.
	// Merge the edges of \p from into them.
	rz_vector_foreach (edges, e) {
		rz_vector_push(repl_edges, e);
	}
	ht_up_delete(prepared_edges, from);
}

static bool shrink_block(
	RzICFG *icfg,
	RzIntervalNode *itv_node,
	RzICFGNode *icfg_node,
	size_t new_size,
	RZ_NULLABLE RzVector /*ut16*/ *insn_offsets) {
	if (icfg_node->size == new_size) {
		return true;
	}
	// Nodes which only cover a single instruction cannot be shrunk.
	rz_return_val_if_fail(rz_vector_len(&icfg_node->insn_offsets) > 0, false);
	rz_return_val_if_fail(icfg_node->size > new_size, false);

	ut16 off;
	do {
		rz_vector_pop(&icfg_node->insn_offsets, &off);
		// Determine start address of new shared block.
		if (insn_offsets) {
			rz_vector_push_front(insn_offsets, &off);
		}
	} while (off > new_size && rz_vector_len(&icfg_node->insn_offsets));
	rz_return_val_if_fail(off == new_size, false);

	// Correct the offsets. The first one must be removed
	// (because don't store the first instruction offset in the vector).
	// Every other must be decremented by the first offset, to make them relative
	// to the new start address.
	if (insn_offsets) {
		rz_vector_pop_front(insn_offsets, &off);
		for (size_t i = 0; i < rz_vector_len(insn_offsets); ++i) {
			ut16 *offi = rz_vector_index_ptr(insn_offsets, i);
			*offi -= off;
		}
	}

	icfg_node->size = new_size;
	rz_interval_tree_resize(&icfg->itv_tree, itv_node, itv_node->start, itv_node->start + new_size);
	return true;
}

/**
 * Here we test these overlap alignments by simply checking if the instruction
 * offsets align between the blocks or not.
 * If they do not align, we know we have such a misaligned overlap.
 *
 * \return The number if instructions (not offsets!) which align.
 * UT64_MAX if block X and Y are perfectly aligned and block X is fully contained in block Y.
 */
static ut64 aligned_instructions(RzICFGNode *x_higher, RzICFGNode *y_lower) {
	ut64 x_addr = x_higher->addr;
	ut64 y_addr = y_lower->addr;
	if (x_addr == y_addr) {
		// Instructions have the same start address.
		// They are the same block.
		// Warn, because duplicate blocks should have been handled before.
		rz_warn_if_reached();
		return UT64_MAX;
	}
	// NOTE: The offset vectors don't contain the first instruction offset.
	// Because those ones are always 0.
	ssize_t x_offsets = rz_vector_len(&x_higher->insn_offsets);
	ssize_t y_offsets = rz_vector_len(&y_lower->insn_offsets);
	if (y_offsets == 0 || (y_offsets == 0 && x_offsets == 0)) {
		// Either Y has only a single instruction, or both.
		// And since the start addresses are different we know this way they don't align.
		return 0;
	}

	ssize_t xi = -1;
	ssize_t yi = -1;
	ut16 *xo;
	ut16 *yo;
	ut64 x_insn_addr = x_addr;
	ut64 y_insn_addr = y_addr;
	ut64 aligned_insn = 0;
	do {
		if (y_insn_addr == x_insn_addr) {
			aligned_insn++;
			xi++;
			yi++;
		} else if (y_insn_addr > x_insn_addr) {
			xi++;
		} else {
			yi++;
		}

		if (xi >= x_offsets || yi >= y_offsets) {
			break;
		}
		if (xi >= 0) {
			xo = rz_vector_index_ptr(&x_higher->insn_offsets, xi);
			x_insn_addr = x_addr + *xo;
		}
		if (yi >= 0) {
			yo = rz_vector_index_ptr(&y_lower->insn_offsets, yi);
			y_insn_addr = y_addr + *yo;
		}
	} while (true);

	// Sanity check
	// If the blocks have any aligned instruction, the last offset from
	// y and x must have been checked.
	rz_warn_if_fail((x_insn_addr == y_insn_addr) || aligned_insn == 0);

	return aligned_insn == x_offsets + 1 ? UT64_MAX : aligned_insn;
}

typedef enum overlap_solution {
	OVERLAP_FAILURE,
	OVERLAP_SHRINK, ///< Blocks were fully aligned, bigger block was shrunk.
	OVERLAP_CREATE_SHARED, ///< Some (not all) instructions were aligned, a new shared block was created from them.
	OVERLAP_KEEP_BOTH, ///< Both blocks were totally unaligned or already solved. Keep both.
} OverlapSolution;

// Block fragment of overlapping blocks.
typedef struct {
	/**
	 * \brief These block dimensions are a new block, shared by its predecessors. (see Case 3 below)
	 */
	bool is_new_shared;
	// The addresses and new sizes of the blocks sharing this fragment.
	struct {
		ut64 x_addr;
		ut64 x_size;
		ut64 y_addr;
		ut64 y_size;

	} parents;

	ut64 addr; ///< The address of the block (never changes).
	/**
	 * \brief The size of the block it should be shrunk to.
	 * Is 0 if the overlap doesn't produce a fragment.
	 */
	ut64 size;
	/**
	 * \brief If the block is shrunk but had an outgoing JUMP or CALL edge,
	 * any edge for which `edge.from == this.addr` must be updated with
	 * the address of the last (highest address) fragment.
	 */
	bool update_edge_src;
} ICFGBlockFragment;

static void comment_unaligned_overlap(HtUP *unaligned, ut64 location, ut64 overlap_block_addr) {
	RzVector *vec = NULL;
	if (!(vec = ht_up_find(unaligned, location, NULL))) {
		vec = rz_vector_new(sizeof(ut64), NULL, NULL);
		if (!vec) {
			rz_warn_if_reached();
			return;
		}
		ht_up_insert(unaligned, location, vec);
	}
	rz_vector_push(vec, &overlap_block_addr);
}

static OverlapSolution solve_intersection(RzICFG *icfg,
	RzIntervalNode *x_high_addr,
	RzIntervalNode *y_low_addr,
	RZ_OUT RzVector /* ICFGBlockFragment */ *fragments) {
	rz_return_val_if_fail(x_high_addr->start > y_low_addr->start, OVERLAP_FAILURE);
	rz_return_val_if_fail(x_high_addr->start <= y_low_addr->end, OVERLAP_FAILURE);

	RzGraphNode *graph_node_y = y_low_addr->data;
	RzICFGNode *icfg_node_y = rz_graph_node_get_data_mut(graph_node_y);
	RzGraphNode *graph_node_x = x_high_addr->data;
	RzICFGNode *icfg_node_x = rz_graph_node_get_data_mut(graph_node_x);

	ICFGBlockFragment fragment = { 0 };
	ut64 aligned_offsets = aligned_instructions(icfg_node_x, icfg_node_y);
	switch (aligned_offsets) {
	case UT64_MAX:
		// All instructions are aligned, proceed with shrinking Y.
		fragment.addr = y_low_addr->start;
		fragment.size = x_high_addr->start - y_low_addr->start;
		fragment.update_edge_src = true;
		if (!rz_vector_push(fragments, &fragment)) {
			rz_warn_if_reached();
		}
		return OVERLAP_SHRINK;
	case 0: {
		// No alignment at all. Keep both.
		// printf("X: [0x%lx, 0x%lx] Y: [0x%lx, 0x%lx] aligned: %lu\n",
		// 	x_high_addr->start, x_high_addr->end, y_low_addr->start, y_low_addr->end, aligned_offsets);
		comment_unaligned_overlap(icfg->unaligned, y_low_addr->start, x_high_addr->start);
		comment_unaligned_overlap(icfg->unaligned, x_high_addr->start, y_low_addr->start);
		return OVERLAP_KEEP_BOTH;
	}
	default:
		// printf("X: [0x%lx, 0x%lx] Y: [0x%lx, 0x%lx] aligned: %lu\n",
		// 	x_high_addr->start, x_high_addr->end, y_low_addr->start, y_low_addr->end, aligned_offsets);
		// Partial alignment. Create block from the aligned instructions
		// and add a fallthrough edge between it and the two blocks before it.
		rz_return_val_if_fail(aligned_offsets > 1, OVERLAP_FAILURE);
		ut16 off = *(ut16 *)rz_vector_index_ptr(&icfg_node_x->insn_offsets, rz_vector_len(&icfg_node_x->insn_offsets) - aligned_offsets);
		// Determine start address of new shared block.
		fragment.addr = icfg_node_x->addr + off;
		fragment.size = icfg_node_x->addr + icfg_node_x->size - fragment.addr;
		fragment.parents.x_addr = icfg_node_x->addr;
		fragment.parents.x_size = fragment.addr - icfg_node_x->addr;
		fragment.parents.y_addr = icfg_node_y->addr;
		fragment.parents.y_size = fragment.addr - icfg_node_y->addr;

		fragment.is_new_shared = true;
		fragment.update_edge_src = true;
		if (!rz_vector_push(fragments, &fragment)) {
			rz_warn_if_reached();
		}
		return OVERLAP_CREATE_SHARED;
	}
}

/**
 * \brief This function solves block overlaps whenever blocks are added.
 * There a many cases to consider.
 * Blocks overlap each other if they cover the same address ranges with their instructions.
 * But how these overlaps are solved, depends on the instruction alignment in the blocks.
 *
 * Cases covered here.
 *
 * Case 1 - Simple overlap, aligned instructions
 *
 *        X    Y
 *      -----+---
 * 0x10      | h
 * 0x11 | i  | i
 * 0x12 | j  | j
 * 0x13 | j  | j
 * 0x14 | k  | k
 *
 * Solution:
 * - Block Y is shrunk to 0x10. Then a fallthrough edge is added from.
 * - Block Y to Block X. Any other edge from Block Y, has to be updated, to
 *   originate from Block X now.
 *
 *
 * Case 2 - Instructions don't align at all.
 * This can happend, because not all architectures require instructions
 * to be aligned to a certain address bit, notably x86.
 *
 *        X    Y
 *      -----+---
 * 0x10      | h
 * 0x11 | a  | h
 * 0x12 | b  | h
 * 0x13 | b  | i
 * 0x14 | c  | i
 * 0x15      | i
 *
 * Solution:
 * - Don't change anything.
 *
 *
 * Case 3 - Some instructions align, some not.
 *
 *        X    Y
 *      -----+---
 * 0x10      | b
 * 0x11 | a  | b
 * 0x12 | j  | j
 * 0x13 | j  | j
 * 0x14 | k  | k
 *
 * Solution:
 * - Shrink Block Y and Block X by the aligned instruction.
 * - The aligned instructions (j, k) are added as new Block S to the graph.
 * - Fallthrough edges are added from Block X and Y to the newly created shared Block S.
 * - Any other edge from Block X and Y, has to be updated, to
 *   originate from Block S now.
 *
 *
 * Case 4 - Newly added Block A overlaps with up to n other blocks.
 *
 * Note how Block n0 and Block n1 were a Case 1 overlap before.
 * Also, Block n0 and Block n2 were possibly a case 3 overlap before.

 *        X    Y   A   Z
 *      -----+---+---+---
 * 0x10      |   |   | c
 * 0x10      |   | h | c
 * 0x11 |    | i | i | c
 * 0x12 |    | j | j | c
 * 0x13 |    | j | j | d
 * 0x14 | k  |   | k | d
 *
 * Solution:
 * - Iteratively solve every block again according to case 1, 2, and 3.
 * - After that process Block A should be shrunk to 0x10 and a fallthrough edge
 *   must be added to Block Y.
 * - Any other edge from Block A, has to be updated, to originate from Block X now.
 */
static bool solve_overlaps(
	RzICFG *icfg,
	RzIntervalNode *new_itv_node,
	RzPVector /*<RzIntervalNode *>*/ *overlaps,
	RZ_OUT RzVector /* ICFGBlockFragment */ *fragments) {
	bool success = true;
	for (size_t i = 0; i < rz_pvector_len(overlaps); ++i) {
		RzIntervalNode *overlapping_itv = rz_pvector_at(overlaps, i);
		rz_warn_if_fail(new_itv_node->start != overlapping_itv->start);
		RzIntervalNode *x_high_addr = new_itv_node->start > overlapping_itv->start ? new_itv_node : overlapping_itv;
		RzIntervalNode *y_low_addr = new_itv_node->start < overlapping_itv->start ? new_itv_node : overlapping_itv;
		success &= solve_intersection(icfg, x_high_addr, y_low_addr, fragments) != OVERLAP_FAILURE;
		// TODO! Add a comment that the blocks are miss-aligned!
	}
	return success;
}

static inline int frag_cmp_asc(ICFGBlockFragment *a, ICFGBlockFragment *b, void *user) {
	return (a->addr < b->addr) - (a->addr > b->addr);
}

static bool apply_fragments(
	RzICFG *icfg,
	RzIntervalNode *new_itv_node,
	RzICFGNode *new_icfg_node,
	RzPVector /*<RzIntervalNode *>*/ *overlaps,
	RzVector /* ICFGBlockFragment */ *fragments,
	ut64 *new_from_addr) {
	if (rz_vector_len(fragments) == 0) {
		return true;
	}
	rz_vector_sort(fragments, (RzVectorComparator)frag_cmp_asc, false, NULL);
	ICFGBlockFragment *frag;

	// Shink blocks or split of shared blocks.
	rz_vector_foreach (fragments, frag) {
		if (new_from_addr) {
			edges_update_from_address(icfg->prepared_edges, frag->addr, *new_from_addr);
		}
		if (frag->is_new_shared) {
			RzVector insn_offsets = { 0 };
			rz_vector_init(&insn_offsets, sizeof(ut16), NULL, NULL);
			RzIntervalNode *itv_x_node = rz_interval_tree_node_at(&icfg->itv_tree, frag->parents.x_addr);
			RzICFGNode *icfg_x_node = rz_graph_node_get_data_mut(itv_x_node->data);
			RzIntervalNode *itv_y_node = rz_interval_tree_node_at(&icfg->itv_tree, frag->parents.y_addr);
			RzICFGNode *icfg_y_node = rz_graph_node_get_data_mut(itv_y_node->data);

			shrink_block(icfg, itv_x_node, icfg_x_node, frag->parents.x_size, &insn_offsets);
			shrink_block(icfg, itv_y_node, icfg_y_node, frag->parents.y_size, NULL);

			// It should never overlap with any other node, because the interval tree was updated above.
			RzICFGNode *icfg_node_s = NULL;
			RzICFGStatus s = rz_icfg_add_node(icfg, frag->addr, frag->size, &insn_offsets, UT64_MAX, NULL, &icfg_node_s);
			if (s != RZ_ICFG_STATUS_OK || !icfg_node_s) {
				// TODO: There is a theoretical case that a shared block has >2 parents.
				// Then the addition here would fail because there is still an overlapping,
				// paritally aligned node, in the graph.
				// But that should be super rare if it exists at all.
				// And adding the node will fail and warn the user.
				// For this version I leave it like that, until we encounter the issue.
				rz_vector_fini(&insn_offsets);
				rz_warn_if_reached();
				return false;
			}
			icfg_proc_memberships_update(icfg_node_s, icfg_x_node);
			icfg_proc_memberships_update(icfg_node_s, icfg_y_node);
			if (new_from_addr) {
				edges_update_from_address(icfg->prepared_edges, icfg_x_node->addr, *new_from_addr);
				edges_update_from_address(icfg->prepared_edges, icfg_y_node->addr, *new_from_addr);
			} else {
				rz_warn_if_reached();
			}
			rz_icfg_prepare_edge(icfg, icfg_x_node->addr, icfg_x_node->addr + icfg_x_node->size, RZ_ICFG_EDGE_TYPE_FALLTHROUGH);
			rz_icfg_prepare_edge(icfg, icfg_y_node->addr, icfg_y_node->addr + icfg_y_node->size, RZ_ICFG_EDGE_TYPE_FALLTHROUGH);
			rz_vector_fini(&insn_offsets);
			if (icfg_node_s->memberships_n > 1) {
				add_conflict_node(&icfg->node_conflicts, icfg_node_s->addr, CONFLICT_REASON_MULT_MEMBERS);
			}
			continue;
		}

		if (new_icfg_node->addr != frag->addr) {
			// The newly added node is not always the node which is shrunk (the fragment).
			// In that case we have to get the node to shrink.
			new_itv_node = rz_interval_tree_node_at(&icfg->itv_tree, frag->addr);
			new_icfg_node = rz_graph_node_get_data_mut(new_itv_node->data);
		}
		shrink_block(icfg, new_itv_node, new_icfg_node, frag->size, NULL);
		rz_icfg_prepare_edge(icfg, new_icfg_node->addr, new_icfg_node->addr + new_icfg_node->size, RZ_ICFG_EDGE_TYPE_FALLTHROUGH);
	}
	return true;
}

static RzGraphNode *find_already_solved(RzPVector /*<RzIntervalNode *>*/ *overlaps, ut64 addr, ut64 size) {
	if (rz_pvector_len(overlaps) == 0) {
		return NULL;
	}
	void **it;
	rz_pvector_foreach (overlaps, it) {
		RzIntervalNode *in = *it;
		if (in->start == addr) {
			return in->data;
		}
	}
	return NULL;
}

/**
 * \brief
 * \param proc_membership UT64_MAX if invalid
 */
RZ_API RzICFGStatus rz_icfg_add_node(
	RZ_NONNULL RZ_BORROW RzICFG *icfg,
	ut64 addr,
	size_t size_bytes,
	RZ_NONNULL const RzVector /*<ut16>*/ *insn_offsets,
	ut64 proc_membership,
	RZ_NULLABLE RZ_OUT ut64 *new_from_addr,
	RZ_NULLABLE RZ_BORROW RzICFGNode **node_out) {
	rz_return_val_if_fail(icfg && insn_offsets, RZ_ICFG_STATUS_ERR);
	if (icfg->heuristics & RZ_ICFG_HEURISTIC_DROP_BLOCK_AT_0 && addr == 0) {
		return RZ_ICFG_STATUS_SKIP;
	}

	RzICFGNode *icfg_node = NULL;
	RzGraphNode *graph_node = NULL;

	// printf("Add node: 0x%lx\n", addr);
	// Search for any graph node intersection with the new one.
	RzPVector /*<RzIntervalNode *>*/ overlaps = { 0 };
	rz_pvector_init(&overlaps, NULL);
	rz_interval_tree_all_intersect(&icfg->itv_tree, addr, addr + size_bytes, false, itv_intersect_cb, &overlaps);
	bool block_overlaps = !rz_pvector_empty(&overlaps);

	RzIntervalNode *new_itv_node = NULL;
	bool was_solved = false;
	graph_node = find_already_solved(&overlaps, addr, size_bytes);
	if (!graph_node) {
		// Create a new graph node.
		icfg_node = icfg_node_new(addr, size_bytes, insn_offsets);
		if (!icfg_node) {
			rz_warn_if_reached();
			goto error;
		}
		RzGraphStatus s = rz_graph_add_node(icfg->graph, icfg_node, &graph_node);
		if (s != RZ_GRAPH_STATUS_OK) {
			rz_warn_if_reached();
			goto error;
		}
		// Add the new node to the overlaps vector.
		new_itv_node = rz_interval_tree_insert(&icfg->itv_tree, addr, addr + size_bytes, graph_node);
	} else {
		was_solved = true;
		new_itv_node = rz_interval_tree_node_at(&icfg->itv_tree, addr);
		if (RZ_UNLIKELY(new_itv_node->end > addr + size_bytes)) {
			// This happens if the interpreter reports a block it has shrank during interpretation.
			// In our itv tree this node is not shrank.
			// This state should not be reachable, because rz_icfg_add_node() is given
			// the blocks in descending order. So the new node should have been
			// shrank before.
			rz_warn_if_reached();
			return RZ_ICFG_STATUS_ERR;
		}
		icfg_node = rz_graph_node_get_data_mut(graph_node);
	}
	if (node_out) {
		*node_out = icfg_node;
	}
	if (proc_membership != UT64_MAX && !icfg_proc_memberships_add(icfg_node, proc_membership)) {
		rz_warn_if_reached();
	}
	// All edges from previous blocks have to originate now from
	// the highest address of all overlaps (the last block with a branch instruction).
	if (new_from_addr) {
		*new_from_addr = 0;
		void **it;
		rz_pvector_foreach (&overlaps, it) {
			RzIntervalNode *itvn = *it;
			if (itvn->end != addr + size_bytes) {
				// This is the case if the overlapping node is completely unaligned
				// to the node we try to add here.
				// So this unaligned block doesn't have a branch instruction
				// where the new block has one.
				continue;
			}
			*new_from_addr = RZ_MAX(*new_from_addr, (*(RzIntervalNode **)it)->start);
		}
		*new_from_addr = RZ_MAX(*new_from_addr, icfg_node->addr);
	}

	if (block_overlaps && !was_solved) {
		RzVector fragments;
		rz_vector_init(&fragments, sizeof(ICFGBlockFragment), NULL, NULL);
		if (!solve_overlaps(icfg, new_itv_node, &overlaps, &fragments)) {
			rz_warn_if_reached();
		}
		ICFGBlockFragment *frag = rz_vector_tail(&fragments);
		if (new_from_addr && frag) {
			*new_from_addr = RZ_MAX(*new_from_addr, frag->addr);
		}
		// Only apply the fragments if the block wasn't solved yet.
		if (!apply_fragments(icfg, new_itv_node, icfg_node, &overlaps, &fragments, new_from_addr)) {
			rz_warn_if_reached();
		}
		rz_vector_fini(&fragments);
	}
	if (icfg_node->memberships_n > 1) {
		add_conflict_node(&icfg->node_conflicts, icfg_node->addr, CONFLICT_REASON_MULT_MEMBERS);
	}

	if (proc_membership != UT64_MAX && rz_vector_find_sorted(&icfg->known_entries, &proc_membership, (RzVectorComparator)uint_cmp, NULL) == SZT_MAX) {
		rz_vector_insert_sorted(&icfg->known_entries, &proc_membership, (RzVectorComparator)uint_cmp, NULL);
	}
	rz_pvector_fini(&overlaps);
	return RZ_ICFG_STATUS_OK;

error:
	rz_pvector_fini(&overlaps);
	return RZ_ICFG_STATUS_OK;
}

/**
 * \brief Prepares an edge to be added to the ICFG.
 * The nodes for \p from and \p to don't have to exist.
 *
 * NOTE: After all edges were added, rz_icfg_apply() *must* be run to copy the edges to the graph.
 */
RZ_API bool rz_icfg_prepare_edge(RZ_NONNULL RZ_BORROW RzICFG *icfg, ut64 from, ut64 to, RzICFGEdgeType type) {
	rz_return_val_if_fail(icfg, false);
	if (!edges_add(icfg, from, to, type)) {
		return false;
	}

	// The edge could give a hint if the node is a conflict node.
	if (type == RZ_ICFG_EDGE_TYPE_CALL && rz_vector_find_sorted(&icfg->known_entries, &to, (RzVectorComparator)uint_cmp, NULL) == SZT_MAX) {
		// Only nodes are called but not yet a procedure entry point.
		add_conflict_node(&icfg->node_conflicts, to, CONFLICT_REASON_CALL_IN);
	}
	if (type == RZ_ICFG_EDGE_TYPE_JUMP && rz_icfg_edge_crosses_symbol(&icfg->known_entries, from, to)) {
		add_conflict_node(&icfg->node_conflicts, to, CONFLICT_REASON_CROSSES_ENTRY);
	}
	return true;
}

/**
 * \brief Applies all prepared edges to the iCFG.
 * This function will return the number of edges which miss a node.
 * Or SZT_MAX in case of error.
 *
 * \param icfg The iCFG to update.
 *
 * \return The number of errors.
 */
RZ_API size_t rz_icfg_apply(RZ_NONNULL RZ_BORROW RzICFG *icfg) {
	rz_return_val_if_fail(icfg, SZT_MAX);

	size_t errors = 0;
	RzIterator it = (RzIterator){ 0 };
	if (!ht_up_as_iter_mut(icfg->prepared_edges, &it)) {
		rz_warn_if_reached();
		return SZT_MAX;
	}
	RzVector **edges_vec;
	rz_iterator_foreach(&it, edges_vec) {
		ICFGEdge *edge;
		rz_vector_foreach (*edges_vec, edge) {
			if (icfg->heuristics & RZ_ICFG_HEURISTIC_DROP_BLOCK_AT_0 && (edge->to == 0 || edge->from == 0)) {
				continue;
			}
			RzGraphStatus status = rz_graph_add_edge_by_id(icfg->graph, edge->from, edge->to, RZ_GRAPH_INT_AS_DATA(edge->type));
			switch (status) {
			case RZ_GRAPH_STATUS_OK:
			case RZ_GRAPH_STATUS_EXISTED:
				break;
			case RZ_GRAPH_STATUS_MISSING_NODE: {
				// The to node was never interpreted and never added to the graph.
				// This means the assembly of that node is not mapped in memory.
				// And was never interpreted.
				RzGraphNode *from_node = rz_graph_find_node(icfg->graph, edge->from);
				if (!from_node) {
					errors++;
					rz_warn_if_reached();
				}
				RzICFGNode *unmapped_node = icfg_node_new(edge->to, 0, NULL);
				RzGraphNode *to_node;
				if (rz_graph_add_node(icfg->graph, unmapped_node, &to_node) != RZ_GRAPH_STATUS_OK) {
					rz_warn_if_reached();
					errors++;
				}
				if (rz_graph_add_edge(icfg->graph, from_node, to_node, RZ_GRAPH_INT_AS_DATA(edge->type)) != RZ_GRAPH_STATUS_OK) {
					rz_warn_if_reached();
					errors++;
				}
				break;
			}
			case RZ_GRAPH_STATUS_ERR:
			default:
				errors++;
				RZ_LOG_ERROR("icfg: Failed to add apply edge (0x%" PFMT64x ", 0x%" PFMT64x ", %" PFMT32d ") to iCFG.\n",
					edge->from,
					edge->to,
					edge->type);
				break;
			}
		}
	}
	rz_iterator_fini(&it);
	ht_up_clear(icfg->prepared_edges);
	return errors;
}

RZ_API bool rz_icfg_get_cfg(RZ_NONNULL RZ_BORROW RzICFG *icfg, ut64 entry_point, RZ_OUT RzCFG *cfg_out) {
	rz_return_val_if_fail(icfg, false);
	// TODO
	rz_warn_if_reached();
	return false;
}

RZ_API void rz_cfg_fini(RZ_NULLABLE RZ_BORROW RzCFG *cfg) {
	if (!cfg) {
		return;
	}
	rz_iterator_fini(cfg->cfg_nodes);
}

static void bb_add_target(RzAnalysisBlock *abb, ut64 target, RzICFGEdgeType type) {
	if (type == RZ_ICFG_EDGE_TYPE_JUMP && abb->jump != UT64_MAX && abb->fail == UT64_MAX && abb->jump != target) {
		abb->fail = abb->jump;
		abb->jump = target;
	} else if (abb->jump == UT64_MAX && abb->fail != target) {
		abb->jump = target;
	} else if (abb->fail == UT64_MAX && abb->jump != target) {
		abb->fail = target;
	} else if (abb->fail != target && abb->jump != target) {
		RZ_LOG_WARN("The basic block at 0x%" PFMT64x " has more than two outgoing edges.\n"
			    "\t\tHas jump = 0x%" PFMT64x " fail = 0x%" PFMT64x ". Will miss = 0x%" PFMT64x "\n",
			abb->addr, abb->jump, abb->fail,
			target);
	}
}

typedef struct {
	const RzICFG *icfg;
	size_t n_errors;
	RzAnalysis *analysis;
	RzAnalysisFunction *fcn;
	/**
	 * \brief Addresses of the blocks which are invalid, due to being merged with
	 * their predecessor. A block with a single fall trough edge.
	 */
	RzSetU *merged_blocks;
} ConvertBundle;

static bool handle_edge(const RzGraphEdge *e, RzGraphVisitor *vis) {
	ConvertBundle *bundle = vis->visitor_data;
	RzICFGEdgeType type = (utptr)rz_graph_edge_get_data(e);
	const RzGraphNode *from = rz_graph_edge_get_from(e);
	const RzGraphNode *to = rz_graph_edge_get_to(e);
	ut64 from_addr = rz_graph_node_get_id(from);
	const RzICFGNode *to_node = rz_graph_node_get_data(to);
	ut64 to_addr = to_node->addr;

	const RzICFGNode *from_icfg_node = rz_graph_node_get_data(from);
	ut16 *last_insn_off = rz_vector_tail((RzVector *)&from_icfg_node->insn_offsets);
	// Xrefs are from instruction to instruction.
	// Our edges here are from block to block.
	ut64 xref_from_addr = from_addr + (last_insn_off ? *last_insn_off : 0);
	switch (type) {
	case RZ_ICFG_EDGE_TYPE_FALLTHROUGH: {
		RzAnalysisBlock *ablock = rz_analysis_get_block_at(bundle->analysis, from_addr);
		if (ablock) {
			if (!rz_set_u_contains(bundle->merged_blocks, to_addr)) {
				bb_add_target(ablock, to_addr, type);
			}
		} else if (!rz_set_u_contains(bundle->merged_blocks, from_addr)) {
			bundle->n_errors++;
			rz_warn_if_reached();
		}
		return true;
	}
	case RZ_ICFG_EDGE_TYPE_JUMP:
		// Check unmapped flag here first, because jumps should never
		// go to an unmapped memory region.
		if (!to_node->unmapped && !rz_analysis_xrefs_set(bundle->analysis, xref_from_addr, to_addr, RZ_ANALYSIS_XREF_TYPE_CODE)) {
			RZ_LOG_ERROR("icfg: Failed to set xref 0x%" PFMT64x " -code-> 0x%" PFMT64x "\n", xref_from_addr, to_addr);
		}
		// The block is created when the node is discovered.
		// Because we do DFS the "from" block should have been added already,
		// when this outgoing edge is walked.
		RzAnalysisBlock *ablock = rz_analysis_get_block_at(bundle->analysis, from_addr);
		if (ablock) {
			bb_add_target(ablock, to_addr, type);
		} else if (!rz_set_u_contains(bundle->merged_blocks, from_addr)) {
			bundle->n_errors++;
			rz_warn_if_reached();
		}
		return true;
	case RZ_ICFG_EDGE_TYPE_CALL:
		// Don't follow call edges, just add them as xrefs.
		if (!rz_analysis_xrefs_set(bundle->analysis, xref_from_addr, to_addr, RZ_ANALYSIS_XREF_TYPE_CALL)) {
			RZ_LOG_ERROR("icfg: Failed to set xref 0x%" PFMT64x " -Call-> 0x%" PFMT64x "\n", xref_from_addr, to_addr);
		}
		return false;
	case RZ_ICFG_EDGE_TYPE_RETURN:
		return false;
	}
	rz_warn_if_reached();
	return false;
}

/**
 * \brief Checks if the node \p n has exactly one incoming/or outgoing fall-through edge (ignoring any call edge).
 * If \p in_edge is true, all incoming edges are checked.
 * Otherwise outgoing edges are checked.
 * It returns the node on the other side of the edge if there is only a single one.
 */
static const RzGraphNode *node_has_one_ft_edge(RzGraph *graph, RzGraphNode *node, bool in_edge) {
	RzIterator edge_iter;
	if (in_edge) {
		if (!rz_graph_in_edges(graph, node, &edge_iter)) {
			// Has no in edges.
			return false;
		}
	} else {
		if (!rz_graph_out_edges(graph, node, &edge_iter)) {
			// Has no out edges.
			return false;
		}
	}
	size_t n_falltrhu = 0;
	size_t n_calls = 0;
	size_t n_total = 0;
	const RzGraphNode *neighbor = NULL;
	RzGraphEdge *e;
	rz_iterator_foreach(&edge_iter, e) {
		n_total++;
		RzICFGEdgeType type = (utptr)rz_graph_edge_get_data(e);
		switch (type) {
		case RZ_ICFG_EDGE_TYPE_CALL:
			n_calls++;
			break;
		case RZ_ICFG_EDGE_TYPE_FALLTHROUGH:
			n_falltrhu++;
			neighbor = rz_graph_edge_get_to(e);
			break;
		default:
			break;
		}
	}
	rz_iterator_fini(&edge_iter);
	if (n_total - n_calls != 1 || n_falltrhu != 1) {
		return NULL;
	}
	return neighbor;
}

static void merge_call_fallthru_blocks(RzGraphNode *n, RzGraphVisitor *vis) {
	ConvertBundle *bundle = vis->visitor_data;
	const RzICFGNode *calling_node = rz_graph_node_get_data(n);
	const RzGraphNode *to_ft_node = node_has_one_ft_edge(bundle->icfg->graph, n, false);
	if (!to_ft_node) {
		return;
	}
	// Check the fall_through node for any other incoming edge.
	// If it has more than one it cannot be merged.
	if (rz_graph_in_degree(bundle->icfg->graph, to_ft_node) != 1) {
		return;
	}
	// const RzICFGNode *calling_node = rz_graph_node_get_data(n);
	const RzICFGNode *fallthru_node = rz_graph_node_get_data(to_ft_node);
	if (rz_set_u_contains(bundle->merged_blocks, fallthru_node->addr)) {
		// Already merged.
		return;
	}
	ut64 to_addr = fallthru_node->addr;
	if (rz_vector_find_sorted((RzVector *)&bundle->icfg->known_entries, &to_addr, (RzVectorComparator)uint_cmp, NULL) != SZT_MAX) {
		// Don't merge over entry point boundaires.
		return;
	}
	// Merge is possible.
	RzAnalysisBlock *call_ab = rz_analysis_get_block_at(bundle->analysis, calling_node->addr);
	RzAnalysisBlock *fallthru_ab = rz_analysis_get_block_at(bundle->analysis, fallthru_node->addr);
	if (!rz_analysis_block_merge(call_ab, fallthru_ab)) {
		rz_warn_if_reached();
	}
	rz_set_u_add(bundle->merged_blocks, fallthru_node->addr);
}

/**
 * \brief Creates a new block or adds an existing block to the function.
 */
static void create_add_block_to_fcn(RzGraphNode *n, RzGraphVisitor *vis) {
	ConvertBundle *bundle = vis->visitor_data;
	const RzICFGNode *cfg_node = rz_graph_node_get_data(n);

	RzAnalysisBlock *ablock = rz_analysis_get_block_at(bundle->analysis, cfg_node->addr);
	// TODO: Check block size. Resize or split if necessary.
	if (ablock) {
		// Already created.
		if (cfg_node->size < ablock->size) {
			// The block was merged before, but
			ut64 split_addr = cfg_node->addr + cfg_node->size;
			RzGraphNode *split_node = rz_graph_find_node(bundle->icfg->graph, split_addr);
			if (split_node) {
				// Block was merged, but a new function was analyzed and found
				// a JUMP edge to one of its merge points.
				// Split it again.
				if (!rz_analysis_block_split(ablock, cfg_node->addr + cfg_node->size)) {
					// Invalid state from here on.
					rz_warn_if_reached();
				}
				rz_set_u_delete(bundle->merged_blocks, ablock->addr);
			} else {
				// Block was already merged.
				rz_set_u_add(bundle->merged_blocks, ablock->addr);
			}
		}
		rz_analysis_function_add_block(bundle->fcn, ablock);
		return;
	}
	if (rz_set_u_contains(bundle->merged_blocks, cfg_node->addr)) {
		// Block had a single incoming fall through edge and was merged into its
		// predecessor. It is ignored.
		return;
	}

	ablock = rz_analysis_create_block(bundle->analysis, cfg_node->addr, cfg_node->size);
	if (!ablock) {
		RZ_LOG_ERROR("Failed to create analysis block at 0x%" PFMT64x "\n", cfg_node->addr);
		bundle->n_errors++;
		return;
	}
	// TODO: analyze_ops should eventually not be used here since
	// it does its own analysis on stack variables.
	//
	// After we have https://github.com/rizinorg/rizin/issues/6386
	// we should manually apply our analysis info to it.
	rz_analysis_block_analyze_ops(ablock);
	rz_analysis_function_add_block(bundle->fcn, ablock);
}

RZ_API bool rz_icfg_copy_to_analysis(
	const RZ_NONNULL RzICFG *icfg,
	RZ_NONNULL RzAnalysis *analysis,
	RZ_NULLABLE RzAnalysisFcnNameChooser chooser,
	void *chooser_priv,
	RzSetU *interp_entry_points) {
	rz_return_val_if_fail(icfg && analysis, false);
	size_t n_errors = 0;
	RzSetU *merged_blocks = rz_set_u_new();
	if (!merged_blocks) {
		goto error;
	}
	RzIterator iter;
	if (!rz_set_u_as_iter(interp_entry_points, &iter)) {
		goto error;
	}

	ut64 *addr_it;
	rz_iterator_foreach(&iter, addr_it) {
		ut64 addr = *addr_it;
		if (rz_vector_find_sorted((RzVector *)&icfg->known_entries, &addr, (RzVectorComparator)uint_cmp, NULL) == SZT_MAX) {
			// There was a try to interpret this entry point, but
			// the iCFG doesn't have any nodes for it.
			// => This address points to non-executable memory.
			continue;
		}
		RzAnalysisFunction *fcn = rz_analysis_get_function_at(analysis, addr);
		if (fcn) {
			// Function already converted.
			// If blocks of this function change, due to new functions, they are edited when new functions use them.
			continue;
		}
		char name_alt[32] = { 0 };
		char *fcn_name = chooser ? chooser(addr, chooser_priv) : rz_strf(name_alt, "inquiry.0x%" PFMT64x, addr);
		fcn = rz_analysis_create_function(analysis, fcn_name, addr, RZ_ANALYSIS_FCN_TYPE_FCN);
		if (chooser) {
			free(fcn_name);
		}

		if (!fcn) {
			rz_warn_if_reached();
			continue;
		}
		RzGraphNode *fcn_entry = rz_graph_find_node(icfg->graph, addr);
		if (!fcn_entry) {
			rz_warn_if_reached();
			continue;
		}
		ConvertBundle bundle = { .analysis = analysis, .fcn = fcn, .n_errors = 0, .icfg = icfg, .merged_blocks = merged_blocks };
		RzGraphVisitor visitor = { 0 };
		visitor.edge_selector = handle_edge;
		visitor.discover_node = create_add_block_to_fcn;
		visitor.finish_node = merge_call_fallthru_blocks;
		visitor.visitor_data = &bundle;
		// Walk subgraph of procedure, skipping any call edge.
		rz_graph_dfs_from_node(icfg->graph, fcn_entry, &visitor);
		n_errors += bundle.n_errors;
	}
	rz_iterator_fini(&iter);
	rz_set_u_free(merged_blocks);
	return n_errors == 0;

error:
	rz_warn_if_reached();
	return false;
}

RZ_API RzICFGHeuristics rz_icfg_get_heuristics(RzConfig *config, RzIO *io, RzBin *bin) {
	RzICFGHeuristics h = RZ_ICFG_HEURISTIC_NONE;
	RzSetS *heuristic_set = rz_config_get_set(config, "inquiry.heuristics");
	if (!heuristic_set) {
		return h;
	}
	if (rz_set_s_contains(heuristic_set, "auto")) {
		// Determine the heuristics based on the binary characteristics.
		RzIOMap *map;
		if ((map = rz_io_map_get(io, 0)) && !(map->perm & RZ_PERM_X)) {
			h |= RZ_ICFG_HEURISTIC_DROP_BLOCK_AT_0;
		}
		if (!rz_pvector_empty(rz_bin_object_get_symbols(rz_bin_cur_object(bin)))) {
			h |= RZ_ICFG_HEURISTIC_FCN_SYMB_OVERWRITE;
		}
	} else if (!rz_set_s_contains(heuristic_set, "none")) {
		// Explicitly selected heuristics, "drop0x0" and "fcn_symb" can be combined.
		if (rz_set_s_contains(heuristic_set, "drop0x0")) {
			h |= RZ_ICFG_HEURISTIC_DROP_BLOCK_AT_0;
		}
		if (rz_set_s_contains(heuristic_set, "fcn_symb")) {
			h |= RZ_ICFG_HEURISTIC_FCN_SYMB_OVERWRITE;
		}
	}
	rz_set_s_free(heuristic_set);
	return h;
}

RZ_API const HtUP /*<ut64, RzVector<ut64>>*/ *rz_icfg_get_unaligned_overlaps(const RzICFG *icfg) {
	rz_return_val_if_fail(icfg, NULL);
	return icfg->unaligned;
}
