// SPDX-FileCopyrightText: 2026 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_inquiry/rz_icfg.h>
#include "icfg_priv.h"
#include "rz_util/rz_assert.h"
#include "rz_util/rz_graph.h"
#include "rz_util/rz_set.h"
#include "rz_vector.h"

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
	rz_vector_init(&m->prepared_edges, sizeof(ICFGEdge), NULL, NULL);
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
	rz_vector_fini(&icfg->prepared_edges);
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

static inline int edge_cmp_from_desc(ICFGEdge *a, ICFGEdge *b, void *user) {
	return (a->from < b->from) - (a->from > b->from);
}

static void edges_update_from_address(RzVector /* ICFGEdge */ *prepared_edges, ut64 from, ut64 repl) {
	// TODO: Can possibly be optimized to delete the range of all edges,
	// and then add them again.
	if (from == 0x5cd0a) {
		printf("ASDASD\n");
	}
	ICFGEdge e = { 0 };
	e.from = from;
	size_t idx = rz_vector_find_sorted(prepared_edges, &e, (RzVectorComparator)edge_cmp_from_desc, NULL);
	while (idx != SZT_MAX) {
		rz_vector_remove_at(prepared_edges, idx, &e);
		e.from = repl;
		rz_vector_insert_sorted(prepared_edges, &e, (RzVectorComparator)edge_cmp_from_desc, NULL);
		e.from = from;
		idx = rz_vector_find_sorted(prepared_edges, &e, (RzVectorComparator)edge_cmp_from_desc, NULL);
	}
}

/**
 * \brief Returns the start address of the shared block.
 */
static bool solve_partially_aligned_blocks(
	RzICFG *icfg,
	RzIntervalNode *x_higher,
	RzICFGNode *icfg_node_x,
	RzIntervalNode *y_lower,
	RzICFGNode *icfg_node_y,
	ut64 aligned_insn,
	ut64 *new_shared_addr) {
	// Remove instruction offsets from X and Y which are shared.
	ut64 shared_block_addr;
	RzVector insn_offsets = { 0 };
	rz_vector_init(&insn_offsets, sizeof(ut16), NULL, NULL);
	ut16 off;
	while (aligned_insn) {
		rz_vector_pop(&icfg_node_x->insn_offsets, &off);
		rz_vector_pop(&icfg_node_y->insn_offsets, NULL);
		// Determine start address of new shared block.
		shared_block_addr = icfg_node_x->addr + off;
		rz_vector_push_front(&insn_offsets, &off);
		aligned_insn--;
	};

	// Shrink x and y
	ut64 shared_block_size = icfg_node_x->addr + icfg_node_x->size - shared_block_addr;
	icfg_node_x->size = shared_block_addr - x_higher->start;
	icfg_node_y->size = shared_block_addr - y_lower->start;
	rz_interval_tree_resize(&icfg->itv_tree, y_lower, y_lower->start, shared_block_addr);
	rz_interval_tree_resize(&icfg->itv_tree, x_higher, x_higher->start, shared_block_addr);

	if (!new_shared_addr) {
		rz_warn_if_reached();
	} else {
		*new_shared_addr = shared_block_addr;
	}

	// Correct the offsets of the shared block. The first one must be removed
	// (because don't store the first instruction offset in the vector).
	// Every other must be decremented by the first offset, to make them relative
	// to the new shared_block_addr.
	rz_vector_pop_front(&insn_offsets, &off);
	for (size_t i = 0; i < rz_vector_len(&insn_offsets); ++i) {
		ut16 *offi = rz_vector_index_ptr(&insn_offsets, i);
		*offi -= off;
	}

	// Recurse to add new node.
	// It should never overlap with any other node, because the interval tree was updated above.
	// TODO: There might be an edge case here. There might be a third or more unaligned
	// overlapping blocks still present. But I can't come up with a test case from the top of my head.
	// And frankly, it should be super rare and we will be warned.
	// So, this case should be solved when we enounter it.
	RzICFGNode *icfg_node_s = NULL;
	if (!rz_icfg_add_node(icfg, shared_block_addr, shared_block_size, &insn_offsets, UT64_MAX, NULL, &icfg_node_s) ||
		!icfg_node_s) {
		rz_warn_if_reached();
		rz_vector_fini(&insn_offsets);
		return false;
	}
	icfg_proc_memberships_update(icfg_node_s, icfg_node_x);
	icfg_proc_memberships_update(icfg_node_s, icfg_node_y);

	// Update all existing edges from the overlapping blocks to the new from address.
	edges_update_from_address(&icfg->prepared_edges, icfg_node_x->addr, shared_block_addr);
	edges_update_from_address(&icfg->prepared_edges, icfg_node_y->addr, shared_block_addr);
	rz_icfg_prepare_edge(icfg, icfg_node_x->addr, shared_block_addr, RZ_ICFG_EDGE_TYPE_FALLTHROUGH);
	rz_icfg_prepare_edge(icfg, icfg_node_y->addr, shared_block_addr, RZ_ICFG_EDGE_TYPE_FALLTHROUGH);

	rz_vector_fini(&insn_offsets);
	return true;
}

/**
 * \brief There are cases where blocks overlap but their instructions do not align.
 * Architectures which don't have any instruction alignment (e.g. x86) can
 * jump into the "middle" of a previously executed instruction.
 * This is commonly used for obfuscation or for skipping x86 prefixes.
 * To see practical examples, please check out the inquiry regression tests.
 *
 * Here we test these overlap alignments by simply checking if the instruction
 * offsets align between the blocks or not.
 * If they do not align, we know we have such a misaligned overlap.
 *
 * Example 1:
 *
 *        X    Y
 *      -----+---
 * 0x10      | h
 * 0x11 | i  | i
 * 0x12 | j  | j
 * 0x13 | j  | j
 * 0x14 | k  | k
 *
 * The most common case. X and Y are perfectly aligned to each other.
 * Block X is fully contained in block Y. Block Y is hences reduced to cover only
 * instruction `h` and a fallthrough edge to block X is added.
 * Our function returns UT64_MAX for this case.
 *
 * Example 2:
 *
 * The block X and Y share the instructions `j` and `k`, which cover [0x2, 0x4].
 * But they differ for instruction `a` and `b`, because the decoding started
 * at different offsets.
 * X and Y are miss-aligned up until address 0x12.
 * Our function will return `2`, because they align for the last two share instructions (`j` and `k`).
 *
 *        X    Y
 *      -----+---
 * 0x10      | b
 * 0x11 | a  | b
 * 0x12 | j  | j
 * 0x13 | j  | j
 * 0x14 | k  | k
 *
 * Example 3:
 *
 * The block X and Y are completely miss-aligned.
 * Our function will return `0`, because no instruction is shared between them.
 *
 *        X    Y
 *      -----+---
 * 0x10      | h
 * 0x11 | a  | h
 * 0x12 | b  | h
 * 0x13 | b  | i
 * 0x14 | c  | i
 *
 * \return The number if instructions which align.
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
	OVERLAP_SOLVED, ///< Blocks were already solved.
	OVERLAP_SHRUNK, ///< Blocks were fully aligned, bigger block was shrunk.
	OVERLAP_CREATED_SHARED, ///< Some (not all) instructions were aligned, a new shared block was created from them.
	OVERLAP_BOTH_KEPT, ///< Both blocks were totally unaligned, both were kept.
} OverlapSolution;

// Changes the size of an overlapping blocks.
//
//
// \param x_higher The block with a higher starting address.
// \param y_lower The block with a lower starting address.
//
// Case 0 - Block X and Block Y are duplicates -> warn and fail.
// Duplicates must be handled before.
//
// +-  +-
// | X | Y
// +- +-
//
// Case 1 - Block X has a lower start address than Block Y.
//          And block X has higher end address than block Y -> Shorten Block Y.
//     +-             +-
//     |              | Y
// +-  | Y  ===>  +-  +-
// | X |          | X
// +- +-          +-
//
// Or
//     +-             +-
//     |              | Y
// +-  | Y  ===>  +-  +-
// | X +-         | X
// +-             +-
//
// Case 2 - Block Y covers the full memory region of block X, but non of their
// instructions are aligned.
// See overlap_alignment() for details.
// => We keep both blocks.
//
//     +-
//     |
// +-  | Y
// | X |
// +-  |
//     +-
//
// NOTE: If you change this part, remember that the start address of every
// block must stay the same! Otherwise edges get invalidated.
static OverlapSolution solve_intersection(RzICFG *icfg, RzIntervalNode *x_higher, RzIntervalNode *y_lower, ut64 *new_shared_addr) {
	rz_return_val_if_fail(x_higher->start > y_lower->start, OVERLAP_FAILURE);
	if (x_higher->start > y_lower->end) {
		// Block was already solved in a previous iteration.
		return OVERLAP_SOLVED;
	}

	RzGraphNode *graph_node_y = y_lower->data;
	RzICFGNode *icfg_node_y = rz_graph_node_get_data_mut(graph_node_y);
	RzGraphNode *graph_node_x = x_higher->data;
	RzICFGNode *icfg_node_x = rz_graph_node_get_data_mut(graph_node_x);

	// TODO! Add a comment that the blocks are miss-aligned.
	ut64 aligned_insn = aligned_instructions(icfg_node_x, icfg_node_y);
	switch (aligned_insn) {
	case UT64_MAX:
		// All instructions are aligned, proceed with shrinking Y.
		break;
	case 0:
		// No alignment at all. Keep both.
		printf("X: [0x%lx, 0x%lx] Y: [0x%lx, 0x%lx] aligned: %lu\n",
			x_higher->start, x_higher->end, y_lower->start, y_lower->end, aligned_insn);
		return OVERLAP_BOTH_KEPT;
	default:
		printf("X: [0x%lx, 0x%lx] Y: [0x%lx, 0x%lx] aligned: %lu\n",
			x_higher->start, x_higher->end, y_lower->start, y_lower->end, aligned_insn);
		// Partial alignment. Create block from the aligned instructions
		// and add a fallthrough edge between it and the two blocks before it.
		return solve_partially_aligned_blocks(icfg, x_higher, icfg_node_x, y_lower, icfg_node_y, aligned_insn, new_shared_addr) ? OVERLAP_CREATED_SHARED : OVERLAP_FAILURE;
	}

	rz_return_val_if_fail(x_higher->end >= y_lower->end, OVERLAP_FAILURE);

	// Shrink block Y.
	// Resize in itv tree
	if (!rz_interval_tree_resize(&icfg->itv_tree, y_lower, y_lower->start, x_higher->start)) {
		rz_warn_if_reached();
		return OVERLAP_FAILURE;
	}

	// resize icfg size
	icfg_node_y->size = x_higher->start - y_lower->start;

	// update insn_offsets
	ut16 last_off = icfg_node_y->size;
	ut16 insn_off;
	do {
		rz_vector_pop(&icfg_node_y->insn_offsets, &insn_off);
	} while (insn_off > last_off && rz_vector_len(&icfg_node_y->insn_offsets));
	rz_warn_if_fail(insn_off == last_off);

	// update memberships (important if just added node is itv_x)
	icfg_proc_memberships_update(icfg_node_x, icfg_node_y);

	// add fallthru edge
	edges_update_from_address(&icfg->prepared_edges, y_lower->start, x_higher->start);
	rz_icfg_prepare_edge(icfg, y_lower->start, x_higher->start, RZ_ICFG_EDGE_TYPE_FALLTHROUGH);
	// The shared_addr has to be set, so the edges added later start at
	// block Y, not at the block X if it was added.
	if (new_shared_addr && *new_shared_addr == UT64_MAX) {
		// It can only be set once to the higher address of the overlapping blocks.
		*new_shared_addr = x_higher->start;
	}
	return OVERLAP_SHRUNK;
}

// Block dimensions an overlapping block should be changed to.
typedef struct {
	ut64 addr; ///< The address of the block (never changes).
	/**
	 * \brief The size of the block it should be shrunk to.
	 * UT64_MAX if it keeps its size as is.
	 */
	ut64 size;
	/**
	 * \brief If the block is shrunk but ended in a JUMP or CALL edge,
	 * this edge->from must be set to the fallthrough block.
	 * In that case the this value is set to something else than UT64_MAX.
	 */
	ut64 new_edge_src;
} ICFGBlockDim;

/**
 * \brief This function solves block when blocks are added.
 * There a many cases to consider.
 * Blocks overlap each other if they cover the same address ranges with their instructions.
 * But how these overlaps are solved, depends on the instruction alignment in the blocks.
 *
 * Cases covered here.
 *
 * Agenda
 * - Each column is a block.
 * - "---": Start and end of an instruction.
 * - "#":   Marks bytes which are used by a single instruction.
 * - "===": Instructions which align in muliple blocks.
 *
 * Case 1 - Simple overlap, aligned instructions
 *
 *     Block X  Block Y
 *               ---
 * 0x0            #
 *                #
 * 0x1            #
 *               ---
 * 0x2            #
 *      ---      ---
 * 0x3   #  ===   #
 *       #  ===   #
 * 0x4   #  ===   #
 *      ---      ---
 * 0x5   #  ===   #
 *      ---      ---
 *
 * Solution:
 * - Block Y is shrunk to 0x2. Then a fallthrough edge is added from
 * - Block Y to Block X. Any other edge from Block Y, has to be updated, to
 *   originate from Block X now.
 *
 *
 * Case 2 - Instructions don't align at all.
 * This can happend, because not all architectures require instructions
 * to be aligned to an address, notably x86.
 *
 *     Block X  Block Y
 *               ---
 * 0x0            #
 *               ---
 * 0x1            #
 *               ---
 * 0x2            #
 *      ---       #
 * 0x3   #        #
 *       #       ---
 * 0x4   #        #
 *      ---       #
 * 0x5            #
 *               ---
 *
 * Solution:
 * - Don't change anything.
 *
 *
 * Case 3 - Some instructions align, some not.
 *
 *     Block X  Block Y
 *               ---
 * 0x0            #
 *               ---
 * 0x1            #
 *      ---       #
 * 0x2   #        #
 *      ---      ---
 * 0x3   #  ====  #
 *      ---      ---
 *
 * Solution:
 * - Shrink Block Y and Block X by the aligned instruction.
 * - The aligned instructions are added as new Block S to the graph.
 * - Fallthrough edges are added from Block X and Y to the newly created shared Block S.
 * - Any other edge from Block X and Y, has to be updated, to
 *   originate from Block S now.
 *
 *
 * Case 3 - Newly added Block A overlaps with up to n other blocks.
 *
 * Note how Block n0 and Block n1 were a Case 1 overlap before.
 * Also, Block n0 and Block n2 were possibly a case 3 overlap before.
 *
 *     Block n0    Block n1   Block A   Block n2
 *                                        ---
 * 0x0                                     #
 *                                        ---
 * 0x1                                     #
 *                               ---       #
 * 0x2                            #        #
 *                    ---        ---       #
 * 0x3                 #   ===    #        #
 *                    ---        ---       #
 * 0x4                 #   ===    #        #
 *                     #   ===    #       ---
 * 0x4                 #   ===    #        #
 *         ---        ---        ---      ---
 * 0x5      #    =============    #
 *         ---                   ---
 * 0x6      #    =============    #
 *         ---                   ---
 *
 * Solution:
 * - Iteratively solve every block again according to case 1, 2, and 3.
 * - After that process Block A should be shrunk to 0x2 and a fallthrough edge
 *   must be added to Block n1.
 * - Any other edge from Block A, has to be updated, to
 *   originate from Block n0 now.
 */
static bool solve_overlaps(RzICFG *icfg, ut64 added_node_addr, RzPVector /*<RzIntervalNode *>*/ *overlaps, RZ_OUT RzVector /* ICFGBlockDim */ new_dimensions) {
	RzIntervalNode *itv_bigger; // The bigger block (starts at lower address).
	RzIntervalNode *itv_smaller; // The smaller block (starts at higher address).
	RzVector bounds;
	rz_vector_init(&bounds, sizeof(ICFGBlockDim), NULL, NULL);

	bool success = true;
	while (rz_pvector_len(overlaps)) {
		itv_bigger = rz_pvector_pop(overlaps);
		for (size_t i = 0; i < rz_pvector_len(overlaps); ++i) {
			itv_smaller = rz_pvector_at(overlaps, i);
			// Duplicates should have been removed before.
			rz_warn_if_fail(itv_smaller->start != itv_bigger->start);

			OverlapSolution sol = solve_intersection(icfg, itv_smaller, itv_bigger, new_shared_addr);
			success &= sol != OVERLAP_FAILURE;
		}
	}
	return success;
}

static RzGraphNode *get_already_solved(RzPVector /*<RzIntervalNode *>*/ *overlaps, ut64 addr, ut64 size) {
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

/**
 * \brief
 * \param proc_membership UT64_MAX if invalid
 */
RZ_API bool rz_icfg_add_node(
	RZ_NONNULL RZ_BORROW RzICFG *icfg,
	ut64 addr,
	size_t size_bytes,
	RZ_NONNULL const RzVector /*<ut16>*/ *insn_offsets,
	ut64 proc_membership,
	RZ_NULLABLE RZ_OUT ut64 *new_shared_addr,
	RZ_NULLABLE RZ_BORROW RzICFGNode **node_out) {
	rz_return_val_if_fail(icfg && insn_offsets, false);
	if (icfg->heuristics & RZ_ICFG_HEURISTIC_DROP_BLOCK_AT_0 && addr == 0) {
		return true;
	}

	RzICFGNode *icfg_node = NULL;
	RzGraphNode *graph_node = NULL;

	// printf("Add node: 0x%lx\n", addr);
	// Search for any graph node intersection with the new one.
	RzPVector /*<RzIntervalNode *>*/ overlaps = { 0 };
	rz_pvector_init(&overlaps, NULL);
	rz_interval_tree_all_intersect(&icfg->itv_tree, addr, addr + size_bytes, false, itv_intersect_cb, &overlaps);
	bool new_node_overlaps = !rz_pvector_empty(&overlaps);

	graph_node = get_already_solved(&overlaps, addr, size_bytes);
	bool was_solved_before = graph_node != NULL;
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
		RzIntervalNode *itv_node = rz_interval_tree_insert(&icfg->itv_tree, addr, addr + size_bytes, graph_node);
		rz_pvector_insert_sorted(&overlaps, itv_node, (RzPVectorComparator)itv_node_cmp_desc, NULL);
	} else {
		icfg_node = rz_graph_node_get_data_mut(graph_node);
	}
	if (node_out) {
		*node_out = icfg_node;
	}
	if (proc_membership != UT64_MAX && !icfg_proc_memberships_add(icfg_node, proc_membership)) {
		rz_warn_if_reached();
	}

	if (new_node_overlaps && !was_solved_before && !solve_overlaps(icfg, &overlaps, new_shared_addr)) {
		rz_warn_if_reached();
	}
	if (icfg_node->memberships_n > 1) {
		add_conflict_node(&icfg->node_conflicts, icfg_node->addr, CONFLICT_REASON_MULT_MEMBERS);
	}

	if (proc_membership != UT64_MAX && rz_vector_find_sorted(&icfg->known_entries, &proc_membership, (RzVectorComparator)uint_cmp, NULL) == SZT_MAX) {
		rz_vector_insert_sorted(&icfg->known_entries, &proc_membership, (RzVectorComparator)uint_cmp, NULL);
	}
	rz_pvector_fini(&overlaps);
	return true;

error:
	rz_pvector_fini(&overlaps);
	return false;
}

/**
 * \brief Prepares an edge to be added to the ICFG.
 * The nodes for \p from and \p to don't have to exist.
 *
 * NOTE: After all edges were added, rz_icfg_apply() *must* be run to copy the edges to the graph.
 */
RZ_API bool rz_icfg_prepare_edge(RZ_NONNULL RZ_BORROW RzICFG *icfg, ut64 from, ut64 to, RzICFGEdgeType type) {
	rz_return_val_if_fail(icfg, false);
	ICFGEdge edge = { .from = from, .to = to, .type = type };
	rz_vector_insert_sorted(&icfg->prepared_edges, &edge, (RzVectorComparator)edge_cmp_from_desc, NULL);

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
	ICFGEdge *edge;
	rz_vector_foreach (&icfg->prepared_edges, edge) {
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
	rz_vector_clear(&icfg->prepared_edges);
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

static void bb_add_target(RzAnalysisBlock *abb, ut64 target) {
	if (abb->jump == UT64_MAX && abb->fail != target) {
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
				bb_add_target(ablock, to_addr);
			}
		} else if (!rz_set_u_contains(bundle->merged_blocks, from_addr)) {
			bundle->n_errors++;
			rz_warn_if_reached();
		}
		return true;
	}
	case RZ_ICFG_EDGE_TYPE_JUMP:
		if (!to_node->unmapped && !rz_analysis_xrefs_set(bundle->analysis, xref_from_addr, to_addr, RZ_ANALYSIS_XREF_TYPE_CODE)) {
			bundle->n_errors++;
			rz_warn_if_reached();
		}
		// The block is created when the node is discovered.
		// Because we do DFS the "from" block should have been added already,
		// when this outgoing edge is walked.
		RzAnalysisBlock *ablock = rz_analysis_get_block_at(bundle->analysis, from_addr);
		if (ablock) {
			bb_add_target(ablock, to_addr);
		} else if (!rz_set_u_contains(bundle->merged_blocks, from_addr)) {
			bundle->n_errors++;
			rz_warn_if_reached();
		}
		return true;
	case RZ_ICFG_EDGE_TYPE_CALL:
		// Don't follow call edges, just add them as xrefs.
		if (!to_node->unmapped && !rz_analysis_xrefs_set(bundle->analysis, xref_from_addr, to_addr, RZ_ANALYSIS_XREF_TYPE_CALL)) {
			bundle->n_errors++;
			rz_warn_if_reached();
		}
		return false;
	case RZ_ICFG_EDGE_TYPE_RETURN:
		return false;
	}
	rz_warn_if_reached();
	return false;
}

static void merge_call_fallthru_blocks(RzGraphNode *n, RzGraphVisitor *vis) {
	ConvertBundle *bundle = vis->visitor_data;
	size_t n_falltrhu = 0;
	size_t n_calls = 0;
	size_t n_total = 0;
	const RzICFGNode *calling_node = rz_graph_node_get_data(n);
	RzIterator out_iter;
	if (!rz_graph_out_edges(bundle->icfg->graph, n, &out_iter)) {
		return;
	}
	const RzGraphNode *to_ft_node = NULL;
	RzGraphEdge *e;
	rz_iterator_foreach(&out_iter, e) {
		n_total++;
		RzICFGEdgeType type = (utptr)rz_graph_edge_get_data(e);
		switch (type) {
		case RZ_ICFG_EDGE_TYPE_CALL:
			n_calls++;
			break;
		case RZ_ICFG_EDGE_TYPE_FALLTHROUGH:
			n_falltrhu++;
			to_ft_node = rz_graph_edge_get_to(e);
			break;
		default:
			break;
		}
	}
	rz_iterator_fini(&out_iter);
	if (!to_ft_node || n_total - n_calls != 1 || n_falltrhu != 1) {
		// This node doesn't have exactly one outgoing fallthrough edge and one call edge.
		// The RzAnalysisBlocks cannot be merged together.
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
	if (rz_set_u_contains(bundle->merged_blocks, cfg_node->addr)) {
		// Block had a single incoming fall through edge and was merged into its
		// predecessor. It is ignored.
		return;
	}

	RzAnalysisBlock *ablock = rz_analysis_get_block_at(bundle->analysis, cfg_node->addr);
	if (ablock) {
		// Already created.
		rz_analysis_function_add_block(bundle->fcn, ablock);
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

RZ_API bool rz_icfg_copy_to_analysis(const RZ_NONNULL RzICFG *icfg, RZ_NONNULL RzAnalysis *analysis, RZ_NULLABLE RzAnalysisFcnNameChooser chooser, void *chooser_priv) {
	rz_return_val_if_fail(icfg && analysis, false);
	size_t n_errors = 0;
	RzSetU *merged_blocks = rz_set_u_new();
	if (!merged_blocks) {
		return false;
	}

	ut64 *addr_it;
	rz_vector_foreach (&icfg->known_entries, addr_it) {
		ut64 addr = *addr_it;
		char name_alt[32] = { 0 };
		char *fcn_name = chooser ? chooser(addr, chooser_priv) : rz_strf(name_alt, "inquiry.0x%" PFMT64x, addr);
		RzAnalysisFunction *fcn = rz_analysis_create_function(analysis, fcn_name, addr, RZ_ANALYSIS_FCN_TYPE_FCN);
		if (chooser) {
			free(fcn_name);
		}

		if (!fcn) {
			// TODO: handle better than skipping everything
			// rz_analysis_create_function() already prints the more detailed reason if there is any
			RZ_LOG_ERROR("Could not apply analysis result as function @ 0x%" PFMT64x ": func == NULL\n", addr);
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
	rz_set_u_free(merged_blocks);
	return n_errors == 0;
}

RZ_API RzICFGHeuristics rz_icfg_heuristics_from_core(RzCore *core) {
	RzICFGHeuristics h = RZ_ICFG_HEURISTIC_NONE;
	RzSetS *heuristic_set = rz_config_get_set(core->config, "inquiry.heuristics");
	if (!heuristic_set) {
		return h;
	}
	if (rz_set_s_contains(heuristic_set, "auto")) {
		// Determine the heuristics based on the binary characteristics.
		RzIOMap *map;
		if ((map = rz_io_map_get(core->io, 0)) && !(map->perm & RZ_PERM_X)) {
			h |= RZ_ICFG_HEURISTIC_DROP_BLOCK_AT_0;
		}
		if (!rz_pvector_empty(rz_bin_object_get_symbols(rz_bin_cur_object(core->bin)))) {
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
