// SPDX-FileCopyrightText: 2026 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

#include "../../librz/inquiry/absint/absint_priv.h"
#include <rz_il/rz_il_abstract.h>

#include "minunit.h"

typedef struct test_absint_t {
	RzAnalysis *analysis;
	RzIO *io;
	RzILCache *il_cache;
	RzAbsIntInstance *inst;
	size_t lift_calls;
	ut64 watched_addr;
	size_t watched_lift_calls;
	/**
	 * Served for its address in place of what the cache lifts. Every other address then fails
	 * to lift, which leaves successors uninterpreted but still records the edges to them and their entry states.
	 */
	const RzILCacheBlock *handmade;
} TestInterp;

static RzAbsIntIOReadResult io_read(RzAbsIntIOReadRequest *req, void *user) {
	return RZ_ABSINT_IO_READ_RESULT_TOP; // Currently we do not care about contents, just make the interpreter continue
}

static RzAbsIntLiftBlockResult lift_block(ut64 addr, const RzILCacheBlock **block_out, void *user) {
	TestInterp *interp = user;
	interp->lift_calls++;
	if (interp->watched_addr && addr == interp->watched_addr) {
		interp->watched_lift_calls++;
	}
	if (interp->handmade) {
		if (addr != interp->handmade->addr) {
			return RZ_ABSINT_LIFT_BLOCK_RESULT_FAILED;
		}
		*block_out = interp->handmade;
		return RZ_ABSINT_LIFT_BLOCK_RESULT_OK;
	}
	const RzILCacheBlock *block = rz_il_cache_lift_il_block(interp->il_cache, addr);
	if (block) {
		*block_out = block;
		return RZ_ABSINT_LIFT_BLOCK_RESULT_OK;
	}
	return RZ_ABSINT_LIFT_BLOCK_RESULT_FAILED;
}

static TestInterp *interp_new(const char *arch, int bits, ut64 baddr, const char *url) {
	// for debugging, uncomment:
	// eprintf("rz -a %s -b %d -m 0x%" PFMT64x " %s\n", arch, bits, baddr, url);
	TestInterp *interp = RZ_NEW0(TestInterp);
	interp->analysis = rz_analysis_new(NULL);
	rz_analysis_use(interp->analysis, arch);
	rz_analysis_set_bits(interp->analysis, bits);
	interp->io = rz_io_new();
	interp->io->va = 1;
	interp->il_cache = rz_il_cache_new(interp->analysis, interp->io, RZ_IL_CACHE_CONFIG_NOP_UNLIFTED);
	RzAbsIntConfig config = {
		.val_domain = rz_absint_builtin_value_domain(RZ_ABSINT_VALUE_DOMAIN_CONST),
		.cb_user = interp,
		.io_read = io_read,
		.lift_block = lift_block
	};
	interp->inst = rz_absint_instance_new(interp->analysis, &config);
	RzIODesc *desc = rz_io_open_at(interp->io, url, RZ_PERM_RX, 0644, baddr, NULL);
	if (!desc) {
		mu_perror("load code");
		return NULL;
	}
	return interp;
}

static void interp_free(TestInterp *interp) {
	rz_absint_instance_free(interp->inst);
	rz_il_cache_free(interp->il_cache);
	rz_io_free(interp->io);
	rz_analysis_free(interp->analysis);
	free(interp);
}

static size_t do_extract_blocks(RzAbsIntResult *res, RzAbsIntBlock *blocks[], size_t count) {
	size_t r = 0;
	RzIntervalTreeIter it;
	RzAbsIntBlock *block;
	rz_interval_tree_foreach (&res->blocks, it, block) {
		if (r < count) {
			blocks[r] = block;
		}
		r++;
	}
	return r;
}

static ut64 block_start(RzAbsIntBlock *block) {
	return block->entry_state->pc;
}

static ut64 block_end(RzAbsIntBlock *block) {
	return block->node->end + 1;
}

#define STR_HELPER(x) #x
#define STR(x)        STR_HELPER(x)

/** Extract single result from interp as well as its blocks into local vars for easy assertion */
#define EXTRACT_RESULT(code, res, blocks_count) \
	mu_assert_eq(code, RZ_ABSINT_RESULT_OK, "result code"); \
	mu_assert_notnull(res, "result"); \
	RzAbsIntBlock *blocks[blocks_count] = { 0 }; \
	mu_assert_eq(do_extract_blocks(res, blocks, blocks_count), blocks_count, "blocks count")

#define ASSERT_BLOCK(i, start, end, is_fallthru, jump) \
	do { \
		mu_assert_eq(block_start(blocks[i]), start, "block " STR(i) " start"); \
		mu_assert_eq(block_end(blocks[i]), end, "block " STR(i) " end"); \
		mu_assert_eq(blocks[i]->is_fallthrough, (is_fallthru), "fallthrough"); \
		if ((jump) != UT64_MAX) { \
			mu_assert_eq(rz_vector_len(&blocks[i]->jump_targets), 1, "jump targets count"); \
			mu_assert_eq(*(ut64 *)rz_vector_index_ptr(&blocks[i]->jump_targets, 0), (jump), "jump"); \
		} else { \
			mu_assert_eq(rz_vector_len(&blocks[i]->jump_targets), 0, "jump targets count"); \
		} \
	} while (0)

#define ASSERT_XREF(i, from_v, to_v, type_v) \
	do { \
		RzAnalysisXRef *xref = rz_vector_index_ptr(&res->xrefs, i); \
		mu_assert_eq(xref->from, from_v, "xref " STR(i) " from"); \
		mu_assert_eq(xref->to, to_v, "xref " STR(i) " to"); \
		mu_assert_eq(xref->type, type_v, "xref " STR(i) " type"); \
	} while (0)

#define ASSERT_ANALYSIS_BLOCK(block, start, end, jumpv, failv) \
	do { \
		mu_assert_eq(((RzAnalysisBlock *)block)->addr, (start), "analysis block start"); \
		mu_assert_eq(((RzAnalysisBlock *)block)->size, (end) - (start), "analysis block size"); \
		mu_assert_eq(((RzAnalysisBlock *)block)->jump, jumpv, "analysis block jump"); \
		mu_assert_eq(((RzAnalysisBlock *)block)->fail, failv, "analysis block fail"); \
	} while (0)

static size_t blocks_count(RzAbsIntRunContext *ctx) {
	size_t r = 0;
	RzIntervalTreeIter it;
	RzAbsIntBlock *block;
	rz_interval_tree_foreach (&ctx->blocks, it, block) {
		r++;
	}
	return r;
}

typedef bool (*SingleEffectCheck)(RzAbsIntInstance *inst, RzAbsIntResult *res, void *user);

/**
 * Run the interpreter on a program consisting of a single instruction whose IL
 * is \p effect, then run \p check on the result.
 *
 * The globals are the AArch64 registers, all top when \p effect is evaluated.
 *
 * \return true iff the interpreter succeeded and \p check returned true
 */
static bool run_single_effect_check(RZ_OWN RzILOpEffect *effect, SingleEffectCheck check, void *user) {
	bool ret = false;
	TestInterp *interp = interp_new("arm", 64, 0, "hex://1f2003d5");
	if (!interp) {
		rz_il_op_effect_free(effect);
		return false;
	}
	RzILCacheInsnPkt pkt = { .effect = effect, .insn_pkt_size = 4 };
	RzILCacheBlock block = { .il_ops = rz_pvector_new(NULL), .size = 4, .addr = 0 };
	rz_pvector_push(block.il_ops, &pkt);
	interp->handmade = &block;

	RzAbsIntResult *res = NULL;
	if (rz_absint_run(interp->inst, 0, RZ_ABSINT_RESULT_DIMEN_BASE, &res) == RZ_ABSINT_RESULT_OK && res) {
		ret = check(interp->inst, res, user);
	}
	rz_absint_result_free(interp->inst, res);
	rz_pvector_free(block.il_ops);
	rz_il_op_effect_free(effect);
	interp_free(interp);
	return ret;
}

typedef struct {
	const char *name; ///< name of the global variable (register) to inspect
	bool top; ///< expect the variable to be top, value is ignored
	ut64 value; ///< expect the variable to be exactly this constant
} GlobalExpectation;

static bool check_global(RzAbsIntInstance *inst, RzAbsIntResult *res, void *user) {
	const GlobalExpectation *expect = user;
	// The state after the effect is the entry state of the block it falls through to.
	RzAbsIntBlock *entry = rz_interval_tree_at(&res->blocks, res->entry);
	RzAbsIntBlock *next = entry ? rz_interval_tree_at(&res->blocks, block_end(entry)) : NULL;
	if (!next) {
		return false;
	}
	RzAbsIntVal *val = ht_up_find(next->entry_state->globals, rz_il_var_name_hash(expect->name), NULL);
	if (!val) {
		return false;
	}
	if (expect->top) {
		return val_domain(inst)->is_top(val);
	}
	RzBitVector bv;
	rz_bv_init(&bv, 64);
	bool ret = val_domain(inst)->to_concrete_const(val, &bv) && rz_bv_len(&bv) <= 64 && rz_bv_to_ut64(&bv) == expect->value;
	rz_bv_fini(&bv);
	return ret;
}

/**
 * Evaluate \p effect and check that the global variable \p name is exactly the constant \p value afterwards.
 * \p effect must fall through, i.e. not jump.
 */
static bool single_effect_sets_global(RZ_OWN RzILOpEffect *effect, const char *name, ut64 value) {
	return run_single_effect_check(effect, check_global, &(GlobalExpectation){ .name = name, .value = value });
}

/**
 * Evaluate \p effect and check that the global variable \p name is top afterwards.
 * \p effect must fall through, i.e. not jump.
 */
static bool single_effect_sets_global_top(RZ_OWN RzILOpEffect *effect, const char *name) {
	return run_single_effect_check(effect, check_global, &(GlobalExpectation){ .name = name, .top = true });
}

bool check_jump_target(RzAbsIntInstance *inst, RzAbsIntResult *res, void *user) {
	ut64 target = *(ut64 *)user;
	RzAbsIntBlock *entry = rz_interval_tree_at(&res->blocks, res->entry);
	return entry && !entry->is_fallthrough && rz_vector_len(&entry->jump_targets) == 1 &&
		*(ut64 *)rz_vector_index_ptr(&entry->jump_targets, 0) == target;
}

/**
 * Evaluate \p effect and check that the only control flow edge recorded for it is a jump to \p target.
 */
bool single_effect_jumps_to(RZ_OWN RzILOpEffect *effect, ut64 target) {
	return run_single_effect_check(effect, check_jump_target, &target);
}

bool test_absint_block_resolve_bounds_single(void) {
	TestInterp *interp = interp_new("arm", 64, 0x10000, "hex://" // clang-format off
		"000080d2"  // 0x00  mov   x0, 0
					// ---
		"200080d2"  // 0x04  mov   x0, 1 <- entry
		"400080d2"  // 0x08  mov   x0, 2
		"600080d2"  // 0x0c  mov   x0, 3
		"800080d2"  // 0x10  mov   x0, 4
		"a00080d2"  // 0x14  mov   x0, 5
		"c0035fd6"  // 0x18  ret
					// ---
		// clang-format on
	);

	RzAbsIntRunContext ctx;
	mu_assert_true(rz_absint_run_context_init(&ctx, interp->inst), "init run context");

	RzAbsIntState *as = rz_absint_state_new(interp->inst);
	rz_absint_state_set_pc_const(as, 0x10008);
	rz_absint_run_push(&ctx, as, false);
	rz_absint_state_free(interp->inst, as);

	mu_assert_eq(blocks_count(&ctx), 1, "blocks count");
	RzAbsIntBlock *block = rz_absint_block_at(&ctx, 0x10008);
	mu_assert_notnull(block, "block");

	const RzILCacheBlock *il_block = rz_il_cache_lift_il_block(interp->il_cache, 0x10008);
	rz_absint_block_resolve_bounds(&ctx, block, il_block);
	mu_assert_true(block->bounds_resolved, "bounds resolved");
	mu_assert_eq(rz_absint_block_get_start(block), 0x10008, "block start");
	mu_assert_eq(rz_absint_block_get_end(block), 0x1001b, "block end");
	mu_assert_eq(rz_vector_len(&block->insn_offsets), 4, "insn count");
	mu_assert_eq(*(ut16 *)rz_vector_index_ptr(&block->insn_offsets, 0), 0x04, "insn offset");
	mu_assert_eq(*(ut16 *)rz_vector_index_ptr(&block->insn_offsets, 1), 0x08, "insn offset");
	mu_assert_eq(*(ut16 *)rz_vector_index_ptr(&block->insn_offsets, 2), 0x0c, "insn offset");
	mu_assert_eq(*(ut16 *)rz_vector_index_ptr(&block->insn_offsets, 3), 0x10, "insn offset");

	rz_absint_run_context_fini(&ctx);
	interp_free(interp);
	mu_end;
}

bool test_absint_block_resolve_bounds_prepend(bool single_op_existing_block, bool single_op_prepend) {
	// single_op_existing_block and single_op_prepend are for testing for potential bugs in insn offset handling

	TestInterp *interp = interp_new("arm", 64, 0x10000, "hex://" // clang-format off
		            // --- blocks for single_op_existing_block == false
		"000080d2"  // 0x00  mov   x0, 0 <- prepended block
		"200080d2"  // 0x04  mov   x0, 1 <- alternative entry if single_op_prepend
					// ---
		"400080d2"  // 0x08  mov   x0, 2 <- existing block
		"600080d2"  // 0x0c  mov   x0, 3
		"800080d2"  // 0x10  mov   x0, 4
		"a00080d2"  // 0x14  mov   x0, 5
		"c0035fd6"  // 0x18  ret
					// ---

		//             --- blocks for single_op_existing_block == true
		//             0x10  mov   x0, 4 <- prepended block
		//             0x14  mov   x0, 5 <- alternative entry if single_op_prepend
		//             ---
		//             0x18  ret         <- existing block
		//             ---
		// clang-format on
	);

	RzAbsIntRunContext ctx;
	mu_assert_true(rz_absint_run_context_init(&ctx, interp->inst), "init run context");

	ut64 existing_block_start = single_op_existing_block ? 0x10018 : 0x10008;
	ut64 prepended_block_start = existing_block_start - (single_op_prepend ? 4 : 8);

	RzAbsIntState *as = rz_absint_state_new(interp->inst);
	rz_absint_state_set_pc_const(as, existing_block_start);
	rz_absint_run_push(&ctx, as, false);
	rz_absint_state_free(interp->inst, as);

	as = rz_absint_state_new(interp->inst);
	rz_absint_state_set_pc_const(as, prepended_block_start);
	rz_absint_run_push(&ctx, as, false);
	rz_absint_state_free(interp->inst, as);

	mu_assert_eq(blocks_count(&ctx), 2, "blocks count");
	RzAbsIntBlock *block = rz_absint_block_at(&ctx, prepended_block_start);
	mu_assert_notnull(block, "block");

	const RzILCacheBlock *il_block = rz_il_cache_lift_il_block(interp->il_cache, prepended_block_start);
	rz_absint_block_resolve_bounds(&ctx, block, il_block);

	mu_assert_true(block->bounds_resolved, "bounds resolved");
	mu_assert_eq(rz_absint_block_get_start(block), prepended_block_start, "block start");
	mu_assert_eq(rz_absint_block_get_end(block), existing_block_start - 1, "block end");
	mu_assert_eq(rz_vector_len(&block->insn_offsets), single_op_prepend ? 0 : 1, "insn count");
	if (!single_op_prepend) {
		mu_assert_eq(*(ut16 *)rz_vector_index_ptr(&block->insn_offsets, 0), 0x04, "insn offset");
	}

	rz_absint_run_context_fini(&ctx);
	interp_free(interp);
	mu_end;
}

bool test_absint_block_resolve_bounds_split(bool single_op_existing_block, bool single_op_split) {
	// single_op_existing_block and single_op_prepend are for testing for potential bugs in insn offset handling

	TestInterp *interp = interp_new("arm", 64, 0x10000, "hex://" // clang-format off
		            // --- blocks for single_op_split == false
		"000080d2"  // 0x00  mov   x0, 0 <- existing block
		"200080d2"  // 0x04  mov   x0, 1 <- alternative entry if single_op_existing_block
					// ---
		"400080d2"  // 0x08  mov   x0, 2 <- splitting block
		"c0035fd6"  // 0x0c  ret
					// ---

		//             --- blocks for single_op_split == false
		//             0x00  mov   x0, 0
		//             0x04  mov   x0, 1 <- existing block
		//             0x08  mov   x0, 2 <- alternative entry if single_op_existing_block
		//             ---
		//             0x0c  ret         <- splitting block
		//             ---
		// clang-format on
	);

	RzAbsIntRunContext ctx;
	mu_assert_true(rz_absint_run_context_init(&ctx, interp->inst), "init run context");

	ut64 splitting_block_start = single_op_split ? 0x1000c : 0x10008;
	ut64 existing_block_start = splitting_block_start - (single_op_existing_block ? 4 : 8);

	RzAbsIntState *as = rz_absint_state_new(interp->inst);
	rz_absint_state_set_pc_const(as, existing_block_start);
	rz_absint_run_push(&ctx, as, false);
	rz_absint_state_free(interp->inst, as);
	RzAbsIntBlock *existing_block = rz_absint_block_at(&ctx, existing_block_start);
	mu_assert_notnull(existing_block, "block");

	const RzILCacheBlock *il_block = rz_il_cache_lift_il_block(interp->il_cache, existing_block_start);
	rz_absint_block_resolve_bounds(&ctx, existing_block, il_block);
	mu_assert_true(existing_block->bounds_resolved, "bounds resolved");
	mu_assert_eq(rz_absint_block_get_start(existing_block), existing_block_start, "block start");
	mu_assert_eq(rz_absint_block_get_end(existing_block), splitting_block_start + (single_op_split ? 3 : 7), "block end");
	size_t off_count_expect = (single_op_existing_block ? 0 : 1) + (single_op_split ? 1 : 2);
	mu_assert_eq(rz_vector_len(&existing_block->insn_offsets), off_count_expect, "insn count");
	for (size_t i = 0; i < off_count_expect; i++) {
		mu_assert_eq(*(ut16 *)rz_vector_index_ptr(&existing_block->insn_offsets, i), 4 + 4 * i, "insn offset");
	}
	existing_block->is_fallthrough = false;
	ut64 target = 0x12345;
	rz_vector_push(&existing_block->jump_targets, &target);

	as = rz_absint_state_new(interp->inst);
	rz_absint_state_set_pc_const(as, splitting_block_start);
	rz_absint_run_push(&ctx, as, false);
	rz_absint_state_free(interp->inst, as);

	mu_assert_eq(blocks_count(&ctx), 2, "blocks count");
	RzAbsIntBlock *splitting_block = rz_absint_block_at(&ctx, splitting_block_start);
	mu_assert_notnull(splitting_block, "block");

	il_block = rz_il_cache_lift_il_block(interp->il_cache, splitting_block_start);
	rz_absint_block_resolve_bounds(&ctx, splitting_block, il_block);

	mu_assert_true(splitting_block->bounds_resolved, "bounds resolved");
	mu_assert_eq(rz_absint_block_get_start(splitting_block), splitting_block_start, "block start");
	mu_assert_eq(rz_absint_block_get_end(splitting_block), splitting_block_start + (single_op_split ? 3 : 7), "block end");
	mu_assert_eq(rz_vector_len(&splitting_block->insn_offsets), single_op_split ? 0 : 1, "insn count");
	if (!single_op_split) {
		mu_assert_eq(*(ut16 *)rz_vector_index_ptr(&splitting_block->insn_offsets, 0), 0x04, "insn offset");
	}

	// existing has been modified to go only until the splitting block
	mu_assert_true(existing_block->bounds_resolved, "bounds resolved");
	mu_assert_eq(rz_absint_block_get_start(existing_block), existing_block_start, "block start");
	mu_assert_eq(rz_absint_block_get_end(existing_block), splitting_block_start - 1, "block end");
	mu_assert_eq(rz_vector_len(&existing_block->insn_offsets), single_op_existing_block ? 0 : 1, "insn count");
	if (!single_op_existing_block) {
		mu_assert_eq(*(ut16 *)rz_vector_index_ptr(&existing_block->insn_offsets, 0), 0x04, "insn offset");
	}
	mu_assert_true(existing_block->is_fallthrough, "existing fallthrough");
	mu_assert_eq(rz_vector_len(&existing_block->jump_targets), 0, "existing jump targets");

	rz_absint_run_context_fini(&ctx);
	interp_free(interp);
	mu_end;
}

bool test_absint_cfg_single_block(void) {
	TestInterp *interp = interp_new("arm", 64, 0x10000, "hex://" // clang-format off
		"600880d2"  // 0x00  mov   x0, 0x43
		"c0035fd6"  // 0x04  ret
		// clang-format on
	);
	mu_assert_notnull(interp, "init");
	RzAbsIntResult *res;
	RzAbsIntResultCode code = rz_absint_run(interp->inst, 0x10000, RZ_ABSINT_RESULT_DIMEN_BASE, &res);

	EXTRACT_RESULT(code, res, 1);
	mu_assert_eq(res->entry, 0x10000, "result entry");
	ASSERT_BLOCK(0, 0x10000, 0x10008, false, UT64_MAX);

	rz_absint_result_apply_to_analysis(res, interp->analysis, NULL);
	rz_absint_result_free(interp->inst, res);
	RzAnalysisFunction *fcn = rz_analysis_get_function_at(interp->analysis, 0x10000);
	mu_assert_notnull(fcn, "analysis function");
	mu_assert_eq(rz_pvector_len(fcn->bbs), 1, "analysis block count");
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 0), 0x10000, 0x10008, UT64_MAX, UT64_MAX);

	interp_free(interp);
	mu_end;
}

bool test_absint_cfg_direct_jmp(void) {
	TestInterp *interp = interp_new("arm", 64, 0x10000, "hex://" // clang-format off
		"600880d2"  // 0x00  mov   x0, 0x43
		"03000014"  // 0x04  b     0x10      ---
		"1f2003d5"  // 0x08  nop                |
		"1f2003d5"  // 0x0c  nop                |
		"400880d2"  // 0x10  mov   x0, 0x42  <--
		"c0035fd6"  // 0x14  ret
		// clang-format on
	);
	mu_assert_notnull(interp, "init");
	RzAbsIntResult *res;
	RzAbsIntResultCode code = rz_absint_run(interp->inst, 0x10000, RZ_ABSINT_RESULT_DIMEN_BASE, &res);

	EXTRACT_RESULT(code, res, 2);
	mu_assert_eq(res->entry, 0x10000, "result entry");
	ASSERT_BLOCK(0, 0x10000, 0x10008, false, 0x10010);
	ASSERT_BLOCK(1, 0x10010, 0x10018, false, UT64_MAX);

	rz_absint_result_apply_to_analysis(res, interp->analysis, NULL);
	rz_absint_result_free(interp->inst, res);
	RzAnalysisFunction *fcn = rz_analysis_get_function_at(interp->analysis, 0x10000);
	mu_assert_notnull(fcn, "analysis function");
	mu_assert_eq(rz_pvector_len(fcn->bbs), 2, "analysis block count");
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 0), 0x10000, 0x10008, 0x10010, UT64_MAX);
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 1), 0x10010, 0x10018, UT64_MAX, UT64_MAX);

	interp_free(interp);
	mu_end;
}

bool test_absint_cfg_branch(void) {
	TestInterp *interp = interp_new("arm", 64, 0x10000, "hex://" // clang-format off
		"600880d2"  // 0x00  mov   x0, 0x43
		"69000054"  // 0x04  b.ls  0x10      ---
		"1f2003d5"  // 0x08  nop                |
		"c0035fd6"  // 0x0c  ret                |
		"400880d2"  // 0x10  mov   x0, 0x42  <--
		"c0035fd6"  // 0x14  ret
		// clang-format on
	);
	mu_assert_notnull(interp, "init");
	RzAbsIntResult *res;
	RzAbsIntResultCode code = rz_absint_run(interp->inst, 0x10000, RZ_ABSINT_RESULT_DIMEN_BASE, &res);

	EXTRACT_RESULT(code, res, 3);
	mu_assert_eq(res->entry, 0x10000, "result entry");
	ASSERT_BLOCK(0, 0x10000, 0x10008, true, 0x10010);
	ASSERT_BLOCK(1, 0x10008, 0x10010, false, UT64_MAX);
	ASSERT_BLOCK(2, 0x10010, 0x10018, false, UT64_MAX);

	rz_absint_result_apply_to_analysis(res, interp->analysis, NULL);
	rz_absint_result_free(interp->inst, res);
	RzAnalysisFunction *fcn = rz_analysis_get_function_at(interp->analysis, 0x10000);
	mu_assert_notnull(fcn, "analysis function");
	mu_assert_eq(rz_pvector_len(fcn->bbs), 3, "analysis block count");
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 0), 0x10000, 0x10008, 0x10010, 0x10008);
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 1), 0x10008, 0x10010, UT64_MAX, UT64_MAX);
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 2), 0x10010, 0x10018, UT64_MAX, UT64_MAX);

	interp_free(interp);
	mu_end;
}

bool test_absint_cfg_branch_join(void) {
	TestInterp *interp = interp_new("arm", 64, 0x10000, "hex://" // clang-format off
		"1f8c04f1"  // 0x00  cmp   x0, 0x123
		"69000054"  // 0x04  b.ls  0x10      ---
					//                          |
		"600880d2"  // 0x08  mov   x0, 0x43     |
		"02000014"  // 0x0c  b     0x14      -- | --
					//                          |   |
		"400880d2"  // 0x10  mov   x0, 0x42  <--    |
					//                              |
		"c0035fd6"  // 0x14  ret             <------
		// clang-format on
	);
	mu_assert_notnull(interp, "init");
	RzAbsIntResult *res;
	RzAbsIntResultCode code = rz_absint_run(interp->inst, 0x10000, RZ_ABSINT_RESULT_DIMEN_BASE, &res);

	EXTRACT_RESULT(code, res, 4);
	mu_assert_eq(res->entry, 0x10000, "result entry");
	ASSERT_BLOCK(0, 0x10000, 0x10008, true, 0x10010);
	ASSERT_BLOCK(1, 0x10008, 0x10010, false, 0x10014);
	ASSERT_BLOCK(2, 0x10010, 0x10014, true, UT64_MAX);
	ASSERT_BLOCK(3, 0x10014, 0x10018, false, UT64_MAX);

	rz_absint_result_apply_to_analysis(res, interp->analysis, NULL);
	rz_absint_result_free(interp->inst, res);
	RzAnalysisFunction *fcn = rz_analysis_get_function_at(interp->analysis, 0x10000);
	mu_assert_notnull(fcn, "analysis function");
	mu_assert_eq(rz_pvector_len(fcn->bbs), 4, "analysis block count");
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 0), 0x10000, 0x10008, 0x10010, 0x10008);
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 1), 0x10008, 0x10010, 0x10014, UT64_MAX);
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 2), 0x10010, 0x10014, 0x10014, UT64_MAX);
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 3), 0x10014, 0x10018, UT64_MAX, UT64_MAX);

	interp_free(interp);
	mu_end;
}

bool test_absint_cfg_multi_entry_fallthrough_jmp(bool swap) {
	// This is about a sequence of instructions that ends with some control flow instruction,
	// but has two entrypoints into it, where one entrypoint falls through into the other.
	// The swapping of the branches is there because potential bugs in the interpreter may
	// depend on the order of block addresses added.
	TestInterp *interp = interp_new("arm", 64, 0x10000, // clang-format off
		!swap ? "hex://"
			"a9000054"  // 0x00  b.ls  0x14      ------
			"02000014"  // 0x04  b     0xc       ---   |
			"1f2003d5"  // 0x08  nop                |  |
			"400880d2"  // 0x0c  mov   x0, 0x42  <--   |
			"1f2003d5"  // 0x10  nop                   |
			"610880d2"  // 0x14  mov   x1, 0x43  <-----
			"c0035fd6"  // 0x18  ret
		: "hex://"
			"69000054"  // 0x00  b.ls  0xc       ---
			"04000014"  // 0x04  b     0x14      -- | --
			"1f2003d5"  // 0x08  nop                |   |
			"400880d2"  // 0x0c  mov   x0, 0x42  <--    |
			"1f2003d5"  // 0x10  nop                    |
			"610880d2"  // 0x14  mov   x1, 0x43  <------
			"c0035fd6"  // 0x18  ret
		// clang-format on
	);
	mu_assert_notnull(interp, "init");
	RzAbsIntResult *res;
	RzAbsIntResultCode code = rz_absint_run(interp->inst, 0x10000, RZ_ABSINT_RESULT_DIMEN_BASE, &res);

	EXTRACT_RESULT(code, res, 4);
	mu_assert_eq(res->entry, 0x10000, "result entry");
	ASSERT_BLOCK(0, 0x10000, 0x10004, true, !swap ? 0x10014 : 0x1000c);
	ASSERT_BLOCK(1, 0x10004, 0x10008, false, !swap ? 0x1000c : 0x10014);
	ASSERT_BLOCK(2, 0x1000c, 0x10014, true, UT64_MAX);
	ASSERT_BLOCK(3, 0x10014, 0x1001c, false, UT64_MAX);

	rz_absint_result_apply_to_analysis(res, interp->analysis, NULL);
	rz_absint_result_free(interp->inst, res);
	RzAnalysisFunction *fcn = rz_analysis_get_function_at(interp->analysis, 0x10000);
	mu_assert_notnull(fcn, "analysis function");
	mu_assert_eq(rz_pvector_len(fcn->bbs), 4, "analysis block count");
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 0), 0x10000, 0x10004, !swap ? 0x10014 : 0x1000c, 0x10004);
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 1), 0x10004, 0x10008, !swap ? 0x1000c : 0x10014, UT64_MAX);
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 2), 0x1000c, 0x10014, 0x10014, UT64_MAX);
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 3), 0x10014, 0x1001c, UT64_MAX, UT64_MAX);

	interp_free(interp);
	mu_end;
}

bool test_absint_cfg_multi_entry_fallthrough_jmp_before() {
	TestInterp *interp = interp_new("arm", 64, 0x10000, "hex://" // clang-format off
		"400880d2"  // 0x00  mov   x0, 0x42   <--
		"1f8c04f1"  // 0x04  cmp   x0, 0x123     |
		"c9ffff54"  // 0x08  b.ls  0          ---
		"c0035fd6"  // 0x0c  ret
		// clang-format on
	);
	mu_assert_notnull(interp, "init");
	RzAbsIntResult *res;
	RzAbsIntResultCode code = rz_absint_run(interp->inst, 0x10008, RZ_ABSINT_RESULT_DIMEN_BASE, &res);

	EXTRACT_RESULT(code, res, 3);
	mu_assert_eq(res->entry, 0x10008, "result entry");
	ASSERT_BLOCK(0, 0x10000, 0x10008, true, UT64_MAX);
	ASSERT_BLOCK(1, 0x10008, 0x1000c, true, 0x10000);
	ASSERT_BLOCK(2, 0x1000c, 0x10010, false, UT64_MAX);

	rz_absint_result_apply_to_analysis(res, interp->analysis, NULL);
	rz_absint_result_free(interp->inst, res);
	RzAnalysisFunction *fcn = rz_analysis_get_function_at(interp->analysis, 0x10008);
	mu_assert_notnull(fcn, "analysis function");
	mu_assert_eq(rz_pvector_len(fcn->bbs), 3, "analysis block count");
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 0), 0x10000, 0x10008, 0x10008, UT64_MAX);
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 1), 0x10008, 0x1000c, 0x10000, 0x1000c);
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 2), 0x1000c, 0x10010, UT64_MAX, UT64_MAX);

	interp_free(interp);
	mu_end;
}

bool test_absint_cfg_multi_entry_fallthrough_jmp_inside_self() {
	TestInterp *interp = interp_new("arm", 64, 0x10000, "hex://" // clang-format off
		"600080d2"  // 0x00  mov   x0, 3
		"000400d1"  // 0x04  sub   x0, x0, 1 <--
		"e1ffff54"  // 0x08  b.ne  4         ---
		"c0035fd6"  // 0x0c  ret
		// clang-format on
	);
	mu_assert_notnull(interp, "init");
	RzAbsIntResult *res;
	RzAbsIntResultCode code = rz_absint_run(interp->inst, 0x10000, RZ_ABSINT_RESULT_DIMEN_BASE, &res);

	EXTRACT_RESULT(code, res, 3);
	mu_assert_eq(res->entry, 0x10000, "result entry");
	ASSERT_BLOCK(0, 0x10000, 0x10004, true, UT64_MAX);
	ASSERT_BLOCK(1, 0x10004, 0x1000c, true, 0X10004);
	ASSERT_BLOCK(2, 0x1000c, 0x10010, false, UT64_MAX);

	rz_absint_result_apply_to_analysis(res, interp->analysis, NULL);
	rz_absint_result_free(interp->inst, res);
	RzAnalysisFunction *fcn = rz_analysis_get_function_at(interp->analysis, 0x10000);
	mu_assert_notnull(fcn, "analysis function");
	mu_assert_eq(rz_pvector_len(fcn->bbs), 3, "analysis block count");
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 0), 0x10000, 0x10004, 0x10004, UT64_MAX);
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 1), 0x10004, 0x1000c, 0x10004, 0x1000c);
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 2), 0x1000c, 0x10010, UT64_MAX, UT64_MAX);

	interp_free(interp);
	mu_end;
}

bool test_absint_cfg_multi_entry_fallthrough_jmp_inside_other() {
	TestInterp *interp = interp_new("arm", 64, 0x10000, "hex://" // clang-format off
		"600080d2"  // 0x00  mov   x0, 3
		"000400d1"  // 0x04  sub   x0, x0, 1 <--------
		"02000014"  // 0x08  b     0x10      ---      |
		"1f2003d5"  // 0x0c  nop                |     |
		"a1ffff54"  // 0x10  b.ne  4         <--   ---
		"c0035fd6"  // 0x14  ret
		// clang-format on
	);
	mu_assert_notnull(interp, "init");
	RzAbsIntResult *res;
	RzAbsIntResultCode code = rz_absint_run(interp->inst, 0x10000, RZ_ABSINT_RESULT_DIMEN_BASE, &res);

	EXTRACT_RESULT(code, res, 4);
	mu_assert_eq(res->entry, 0x10000, "result entry");
	ASSERT_BLOCK(0, 0x10000, 0x10004, true, UT64_MAX);
	ASSERT_BLOCK(1, 0x10004, 0x1000c, false, 0x10010);
	ASSERT_BLOCK(2, 0x10010, 0x10014, true, 0x10004);
	ASSERT_BLOCK(3, 0x10014, 0x10018, false, UT64_MAX);

	rz_absint_result_apply_to_analysis(res, interp->analysis, NULL);
	rz_absint_result_free(interp->inst, res);
	RzAnalysisFunction *fcn = rz_analysis_get_function_at(interp->analysis, 0x10000);
	mu_assert_notnull(fcn, "analysis function");
	mu_assert_eq(rz_pvector_len(fcn->bbs), 4, "analysis block count");
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 0), 0x10000, 0x10004, 0x10004, UT64_MAX);
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 1), 0x10004, 0x1000c, 0x10010, UT64_MAX);
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 2), 0x10010, 0x10014, 0x10004, 0x10014);
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 3), 0x10014, 0x10018, UT64_MAX, UT64_MAX);

	interp_free(interp);
	mu_end;
}

bool test_absint_cfg_call_link_register(void) {
	TestInterp *interp = interp_new("arm", 64, 0x10000, "hex://" // clang-format off
		"600880d2"  // 0x00  mov   x0, 0x43
		"ff430094"  // 0x04  bl    0x11000
		"c0035fd6"  // 0x08  ret
		// clang-format on
	);
	mu_assert_notnull(interp, "init");
	RzAbsIntResult *res;
	RzAbsIntResultCode code = rz_absint_run(interp->inst, 0x10000, RZ_ABSINT_RESULT_DIMEN_BASE, &res);

	EXTRACT_RESULT(code, res, 2);
	mu_assert_eq(res->entry, 0x10000, "result entry");
	ASSERT_BLOCK(0, 0x10000, 0x10008, true, UT64_MAX);
	ASSERT_BLOCK(1, 0x10008, 0x1000c, false, UT64_MAX);

	rz_absint_result_apply_to_analysis(res, interp->analysis, NULL);
	rz_absint_result_free(interp->inst, res);
	RzAnalysisFunction *fcn = rz_analysis_get_function_at(interp->analysis, 0x10000);
	mu_assert_notnull(fcn, "analysis function");
	mu_assert_eq(rz_pvector_len(fcn->bbs), 1, "analysis block count");
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 0), 0x10000, 0x1000c, UT64_MAX, UT64_MAX);

	interp_free(interp);
	mu_end;
}

bool test_absint_cfg_call_multi_insn(void) {
	TestInterp *interp = interp_new("arm", 32, 0x10000, "hex://" // clang-format off
		// this pattern is common on ARMv4 to perform an indirect call
		"110aa0e3"  // 0x00  mov   r0, 0xff000
		"0fe0a0e1"  // 0x04  mov   lr, pc
		"00f0a0e1"  // 0x08  mov   pc, r0
		"1eff2fe1"  // 0x0c  bx    lr
		// clang-format on
	);
	mu_assert_notnull(interp, "init");
	RzAbsIntResult *res;
	RzAbsIntResultCode code = rz_absint_run(interp->inst, 0x10000, RZ_ABSINT_RESULT_DIMEN_BASE, &res);

	EXTRACT_RESULT(code, res, 2);
	mu_assert_eq(res->entry, 0x10000, "result entry");
	ASSERT_BLOCK(0, 0x10000, 0x1000c, true, UT64_MAX);
	ASSERT_BLOCK(1, 0x1000c, 0x10010, false, UT64_MAX);

	rz_absint_result_apply_to_analysis(res, interp->analysis, NULL);
	rz_absint_result_free(interp->inst, res);
	RzAnalysisFunction *fcn = rz_analysis_get_function_at(interp->analysis, 0x10000);
	mu_assert_notnull(fcn, "analysis function");
	mu_assert_eq(rz_pvector_len(fcn->bbs), 1, "analysis block count");
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 0), 0x10000, 0x10010, UT64_MAX, UT64_MAX);

	interp_free(interp);
	mu_end;
}

bool test_absint_cfg_call_ret_in_memory(void) {
	TestInterp *interp = interp_new("x86", 64, 0x10000, "hex://" // clang-format off
		"89c1"            // 0x00  mov   ecx, eax
		"ff14cde0000008"  // 0x02  call  qword [rcx*8+0x80000e0]
		"c3"              // 0x09  ret
		// clang-format on
	);
	mu_assert_notnull(interp, "init");
	RzAbsIntResult *res;
	RzAbsIntResultCode code = rz_absint_run(interp->inst, 0x10000, RZ_ABSINT_RESULT_DIMEN_BASE, &res);

	EXTRACT_RESULT(code, res, 2);
	mu_assert_eq(res->entry, 0x10000, "result entry");
	ASSERT_BLOCK(0, 0x10000, 0x10009, true, UT64_MAX);
	ASSERT_BLOCK(1, 0x10009, 0x1000a, false, UT64_MAX);

	rz_absint_result_apply_to_analysis(res, interp->analysis, NULL);
	rz_absint_result_free(interp->inst, res);
	RzAnalysisFunction *fcn = rz_analysis_get_function_at(interp->analysis, 0x10000);
	mu_assert_notnull(fcn, "analysis function");
	mu_assert_eq(rz_pvector_len(fcn->bbs), 1, "analysis block count");
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 0), 0x10000, 0x1000a, UT64_MAX, UT64_MAX);

	interp_free(interp);
	mu_end;
}

bool test_absint_cfg_merge_multiple_consecutive(void) {
	// multiple consecutive interp blocks should be merged, but only until the next in-edge
	// or until there is another non-fallthrough out-edge.
	TestInterp *interp = interp_new("arm", 64, 0x10000, "hex://" // clang-format off
		"01010054"  // 0x00  b.ne  0x20     -----
		"200080d2"  // 0x04  mov   x0, 0x1       |
		"fe030094"  // 0x08  bl    0x11000       |
		"400080d2"  // 0x0c  mov   x0, 0x2       |
		"fc070094"  // 0x10  bl    0x11000       |
		"600080d2"  // 0x14  mov   x0, 0x3       |
		"40000054"  // 0x18  b.eq  0x20     ---  |
		"800080d2"  // 0x1c  mov   x0, 4       | |
		"c0035fd6"  // 0x20  ret            <-- -
		// clang-format on
	);
	mu_assert_notnull(interp, "init");
	RzAbsIntResult *res;
	RzAbsIntResultCode code = rz_absint_run(interp->inst, 0x10000, RZ_ABSINT_RESULT_DIMEN_BASE, &res);

	EXTRACT_RESULT(code, res, 6);
	mu_assert_eq(res->entry, 0x10000, "result entry");
	ASSERT_BLOCK(0, 0x10000, 0x10004, true, 0x10020);
	ASSERT_BLOCK(1, 0x10004, 0x1000c, true, UT64_MAX);
	ASSERT_BLOCK(2, 0x1000c, 0x10014, true, UT64_MAX);
	ASSERT_BLOCK(3, 0x10014, 0x1001c, true, 0x10020);
	ASSERT_BLOCK(4, 0x1001c, 0x10020, true, UT64_MAX);
	ASSERT_BLOCK(5, 0x10020, 0x10024, false, UT64_MAX);

	// Insert an unaligned block that should not be merged with when applying to analysis
	RzAbsIntState *as = rz_absint_state_new(interp->inst);
	as->pc_state = RZ_ABSINT_PC_CONST;
	as->pc = 0x10006;
	RzAbsIntBlock *b = rz_absint_block_create(interp->inst, &res->blocks, as);
	rz_absint_state_free(interp->inst, as);
	rz_interval_tree_resize(&res->blocks, b->node, 0x10006, 0x10009);
	b->bounds_resolved = true;
	b->uninterpreted = false;

	rz_absint_result_apply_to_analysis(res, interp->analysis, NULL);
	rz_absint_result_free(interp->inst, res);
	RzAnalysisFunction *fcn = rz_analysis_get_function_at(interp->analysis, 0x10000);
	mu_assert_notnull(fcn, "analysis function");
	mu_assert_eq(rz_pvector_len(fcn->bbs), 5, "analysis block count");
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 0), 0x10000, 0x10004, 0x10020, 0x10004);
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 1), 0x10004, 0x1001c, 0x10020, 0x1001c);
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 2), 0x10006, 0x1000a, UT64_MAX, UT64_MAX);
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 3), 0x1001c, 0x10020, 0x10020, UT64_MAX);
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 4), 0x10020, 0x10024, UT64_MAX, UT64_MAX);

	interp_free(interp);
	mu_end;
}

static int xref_cmp(const void *a, const void *b, void *user) {
	const RzAnalysisXRef *ax = a;
	const RzAnalysisXRef *bx = b;
	return (st64)ax->from - (st64)bx->from; // addrs in our tests are small enough that this is fine
}

bool test_absint_xrefs(void) {
	TestInterp *interp = interp_new("arm", 64, 0x10000, "hex://" // clang-format off
		"600880d2"  // 0x00  mov   x0, 0x43
		"a9000054"  // 0x04  b.ls  0x18      ------
		"81000090"  // 0x08  adrp  x1, 0x20000     |
		"230440f9"  // 0x0c  ldr   x3, [x1, 8]     |
		"200800f9"  // 0x10  str   x0, [x1, 0x10]  |
		"fb030094"  // 0x14  bl    0x1000          |
		"400880d2"  // 0x18  mov   x0, 0x42  <-----
		"c0035fd6"  // 0x1c  ret
		// clang-format on
	);
	mu_assert_notnull(interp, "init");
	RzIODesc *data_desc = rz_io_open_at(interp->io, "malloc://0x100", RZ_PERM_RW, 0644, 0x20000, NULL);
	mu_assert_notnull(data_desc, "load data");
	RzAbsIntResult *res;
	RzAbsIntResultCode code = rz_absint_run(interp->inst, 0x10000, RZ_ABSINT_RESULT_DIMEN_XREFS, &res);

	EXTRACT_RESULT(code, res, 3);
	mu_assert_eq(res->entry, 0x10000, "result entry");
	ASSERT_BLOCK(0, 0x10000, 0x10008, true, 0x10018);
	ASSERT_BLOCK(1, 0x10008, 0x10018, true, UT64_MAX);
	ASSERT_BLOCK(2, 0x10018, 0x10020, false, UT64_MAX);

	mu_assert_eq(rz_vector_len(&res->xrefs), 4, "xrefs count");
	rz_vector_sort(&res->xrefs, xref_cmp, false, NULL);
	ASSERT_XREF(0, 0x10004, 0x10018, RZ_ANALYSIS_XREF_TYPE_CODE);
	ASSERT_XREF(1, 0x1000c, 0x20008, RZ_ANALYSIS_XREF_TYPE_MEM_READ);
	ASSERT_XREF(2, 0x10010, 0x20010, RZ_ANALYSIS_XREF_TYPE_MEM_WRITE);
	ASSERT_XREF(3, 0x10014, 0x11000, RZ_ANALYSIS_XREF_TYPE_CALL);

	rz_absint_result_apply_to_analysis(res, interp->analysis, NULL);
	rz_absint_result_free(interp->inst, res);
	RzList *l = rz_analysis_xrefs_get_from(interp->analysis, 0x1000c);
	mu_assert_eq(rz_list_length(l), 1, "analysis xref");
	RzAnalysisXRef *x = rz_list_first_val(l);
	mu_assert_eq(x->from, 0x1000c, "analysis xref from");
	mu_assert_eq(x->to, 0x20008, "analysis xref to");
	mu_assert_eq(x->type, RZ_ANALYSIS_XREF_TYPE_MEM_READ, "analysis xref type");
	rz_list_free(l);

	interp_free(interp);
	mu_end;
}

#include <rz_il/rz_il_opbuilder_begin.h>

static void handmade_pkt_free(void *p) {
	RzILCacheInsnPkt *pkt = p;
	if (pkt) {
		rz_il_op_effect_free(pkt->effect);
		free(pkt);
	}
}

static bool handmade_push(RzPVector /*<RzILCacheInsnPkt *>*/ *ops, RzILOpEffect *effect) {
	RzILCacheInsnPkt *pkt = RZ_NEW0(RzILCacheInsnPkt);
	if (!pkt || !effect) {
		rz_il_op_effect_free(effect);
		free(pkt);
		return false;
	}
	pkt->effect = effect;
	pkt->insn_pkt_size = 4;
	rz_pvector_push(ops, pkt);
	return true;
}

/**
 * A repeat whose condition is unknown may run any number of times, so every
 * register its body writes is top after it, wherever in the body the write is:
 * on its own, under a branch, in a repeat of its own or in a blk. Stores through
 * such registers give no xref then, while one through a register the body
 * leaves alone does.
 */
bool test_absint_repeat_unknown(void) {
	TestInterp *interp = interp_new("arm", 64, 0x10000, "hex://" // clang-format off
		"1f2003d5"  // 0x00  nop, each standing in for the IL below
		"1f2003d5"  // 0x04
		"1f2003d5"  // 0x08
		"1f2003d5"  // 0x0c
		// clang-format on
	);
	mu_assert_notnull(interp, "init");
	RzIODesc *data_desc = rz_io_open_at(interp->io, "malloc://0x10000", RZ_PERM_RW, 0644, 0x20000, NULL);
	mu_assert_notnull(data_desc, "load data");

	RzPVector *ops = rz_pvector_new(handmade_pkt_free);
	mu_assert_notnull(ops, "ops");
	// 0x00: every register holds an address
	mu_assert_true(handmade_push(ops, SEQ5(SETG("x0", U64(0x21000)), SETG("x1", U64(0x22000)), SETG("x2", U64(0x23000)), SETG("x3", U64(0x24000)), SETG("x4", U64(0x25000)))), "op 0");
	// 0x04: the loop writes x0, x2, x3 and x4, stores through x5 and counts x6,
	// which is unknown, down
	RzILOpEffect *body = SEQ6(
		SETG("x0", ADD(VARG("x0"), U64(8))),
		BRANCH(IS_ZERO(VARG("x7")), SETG("x2", ADD(VARG("x2"), U64(8))), NOP()),
		REPEAT(IS_ZERO(VARG("x7")), SETG("x3", ADD(VARG("x3"), U64(8)))),
		rz_il_op_new_blk("l", SETG("x4", ADD(VARG("x4"), U64(8))), NOP()),
		STOREW(VARG("x5"), VARG("x6")),
		SETG("x6", SUB(VARG("x6"), U64(1))));
	mu_assert_true(handmade_push(ops, REPEAT(NON_ZERO(VARG("x6")), body)), "op 1");
	// 0x08: a store through each
	mu_assert_true(handmade_push(ops, SEQ5(STOREW(VARG("x0"), U64(0)), STOREW(VARG("x1"), U64(0)), STOREW(VARG("x2"), U64(0)), STOREW(VARG("x3"), U64(0)), STOREW(VARG("x4"), U64(0)))), "op 2");
	// 0x0c: return
	mu_assert_true(handmade_push(ops, JMP(VARG("x30"))), "op 3");
	RzILCacheBlock block = { .il_ops = ops, .size = 16, .addr = 0x10000 };
	interp->handmade = &block;

	RzAbsIntResult *res;
	RzAbsIntResultCode code = rz_absint_run(interp->inst, 0x10000, RZ_ABSINT_RESULT_DIMEN_XREFS, &res);
	EXTRACT_RESULT(code, res, 1);
	mu_assert_eq(res->entry, 0x10000, "result entry");
	ASSERT_BLOCK(0, 0x10000, 0x10010, false, UT64_MAX);
	mu_assert_eq(rz_vector_len(&res->xrefs), 1, "xrefs count");
	ASSERT_XREF(0, 0x10008, 0x22000, RZ_ANALYSIS_XREF_TYPE_MEM_WRITE);

	rz_absint_result_free(interp->inst, res);
	interp->handmade = NULL;
	rz_pvector_free(ops);
	interp_free(interp);
	mu_end;
}

/**
 * A repeat whose condition is known runs its body until the condition is
 * false, which may be at once. One whose condition stays true is given up on
 * after a while, and what its body writes is top then.
 */
bool test_absint_repeat_known(void) {
	TestInterp *interp = interp_new("arm", 64, 0x10000, "hex://" // clang-format off
		"1f2003d5"  // 0x00  nop, each standing in for the IL below
		"1f2003d5"  // 0x04
		"1f2003d5"  // 0x08
		"1f2003d5"  // 0x0c
		"1f2003d5"  // 0x10
		"1f2003d5"  // 0x14
		// clang-format on
	);
	mu_assert_notnull(interp, "init");
	RzIODesc *data_desc = rz_io_open_at(interp->io, "malloc://0x10000", RZ_PERM_RW, 0644, 0x20000, NULL);
	mu_assert_notnull(data_desc, "load data");

	RzPVector *ops = rz_pvector_new(handmade_pkt_free);
	mu_assert_notnull(ops, "ops");
	// 0x00: addresses in x0, x1 and x3, a count of 3 in x6
	mu_assert_true(handmade_push(ops, SEQ4(SETG("x0", U64(0x21000)), SETG("x1", U64(0x22000)), SETG("x3", U64(0x24000)), SETG("x6", U64(3)))), "op 0");
	// 0x04: three runs, each storing through x0 once it has moved on
	mu_assert_true(handmade_push(ops, REPEAT(NON_ZERO(VARG("x6")), SEQ3(SETG("x0", ADD(VARG("x0"), U64(8))), STOREW(VARG("x0"), VARG("x6")), SETG("x6", SUB(VARG("x6"), U64(1)))))), "op 1");
	// 0x08: no run
	mu_assert_true(handmade_push(ops, REPEAT(IS_ZERO(VARG("x1")), SETG("x1", ADD(VARG("x1"), U64(8))))), "op 2");
	// 0x0c: runs for ever
	mu_assert_true(handmade_push(ops, REPEAT(IL_TRUE, SETG("x3", ADD(VARG("x3"), U64(8))))), "op 3");
	// 0x10: a store through each
	mu_assert_true(handmade_push(ops, SEQ3(STOREW(VARG("x0"), U64(0)), STOREW(VARG("x1"), U64(0)), STOREW(VARG("x3"), U64(0)))), "op 4");
	// 0x14: return
	mu_assert_true(handmade_push(ops, JMP(VARG("x30"))), "op 5");
	RzILCacheBlock block = { .il_ops = ops, .size = 24, .addr = 0x10000 };
	interp->handmade = &block;

	RzAbsIntResult *res;
	RzAbsIntResultCode code = rz_absint_run(interp->inst, 0x10000, RZ_ABSINT_RESULT_DIMEN_XREFS, &res);
	EXTRACT_RESULT(code, res, 1);
	mu_assert_eq(res->entry, 0x10000, "result entry");
	ASSERT_BLOCK(0, 0x10000, 0x10018, false, UT64_MAX);
	mu_assert_eq(rz_vector_len(&res->xrefs), 5, "xrefs count");
	ASSERT_XREF(0, 0x10004, 0x21008, RZ_ANALYSIS_XREF_TYPE_MEM_WRITE);
	ASSERT_XREF(1, 0x10004, 0x21010, RZ_ANALYSIS_XREF_TYPE_MEM_WRITE);
	ASSERT_XREF(2, 0x10004, 0x21018, RZ_ANALYSIS_XREF_TYPE_MEM_WRITE);
	ASSERT_XREF(3, 0x10010, 0x21018, RZ_ANALYSIS_XREF_TYPE_MEM_WRITE);
	ASSERT_XREF(4, 0x10010, 0x22000, RZ_ANALYSIS_XREF_TYPE_MEM_WRITE);

	rz_absint_result_free(interp->inst, res);
	interp->handmade = NULL;
	rz_pvector_free(ops);
	interp_free(interp);
	mu_end;
}

#include <rz_il/rz_il_opbuilder_end.h>

bool test_absint_comments(void) {
	TestInterp *interp = interp_new("arm", 64, 0x10000, "hex://" // clang-format off
		"600880d2"  // 0x00  mov   x0, 0x43
		"a9000054"  // 0x04  b.ls  0x18      ------
		"81000090"  // 0x08  adrp  x1, 0x20000     |
		"230440f9"  // 0x0c  ldr   x3, [x1, 8]     |
		"200800f9"  // 0x10  str   x0, [x1, 0x10]  |
		"fb030094"  // 0x14  bl    0x1000          |
		"400880d2"  // 0x18  mov   x0, 0x42  <-----
		"c0035fd6"  // 0x1c  ret
		// clang-format on
	);
	mu_assert_notnull(interp, "init");
	RzIODesc *data_desc = rz_io_open_at(interp->io, "malloc://0x100", RZ_PERM_RW, 0644, 0x20000, NULL);
	mu_assert_notnull(data_desc, "load data");
	RzAbsIntResult *res;
	RzAbsIntResultCode code = rz_absint_run(interp->inst, 0x10000, RZ_ABSINT_RESULT_DIMEN_COMMENTS, &res);

	EXTRACT_RESULT(code, res, 3);
	mu_assert_eq(res->entry, 0x10000, "result entry");
	ASSERT_BLOCK(0, 0x10000, 0x10008, true, 0x10018);
	ASSERT_BLOCK(1, 0x10008, 0x10018, true, UT64_MAX);
	ASSERT_BLOCK(2, 0x10018, 0x10020, false, UT64_MAX);

	mu_assert_eq(ht_up_size(res->comments), 8, "comments count");
	mu_assert_streq(ht_up_find(res->comments, 0x10000, NULL), "⊤; <-", "comment");
	mu_assert_streq(ht_up_find(res->comments, 0x10004, NULL), "x0 = 0x43; ->", "comment");
	mu_assert_streq(ht_up_find(res->comments, 0x10008, NULL), "x0 = 0x43; <-", "comment");
	mu_assert_streq(ht_up_find(res->comments, 0x1000c, NULL), "x1 = 0x20000, x0 = 0x43", "comment");

	// contents from here could become different when mem is implemented
	mu_assert_streq(ht_up_find(res->comments, 0x10010, NULL), "x1 = 0x20000, x0 = 0x43", "comment");
	mu_assert_streq(ht_up_find(res->comments, 0x10014, NULL), "x1 = 0x20000, x0 = 0x43; ->", "comment");
	mu_assert_streq(ht_up_find(res->comments, 0x10018, NULL), "⊤; <-", "comment");
	mu_assert_streq(ht_up_find(res->comments, 0x10010, NULL), "x1 = 0x20000, x0 = 0x43", "comment");
	mu_assert_streq(ht_up_find(res->comments, 0x1001c, NULL), "x0 = 0x42; ->", "comment");

	rz_absint_result_apply_to_analysis(res, interp->analysis, NULL);
	rz_absint_result_free(interp->inst, res);

	const char *acmt = rz_meta_get_string(interp->analysis, RZ_META_TYPE_COMMENT, 0x10008);
	mu_assert_streq(acmt, "x0 = 0x43; <-", "analysis comment");

	interp_free(interp);
	mu_end;
}

bool test_absint_driver(size_t n_threads) {
	RzCons *cons = rz_cons_new(); // TODOe: we need this?
	RzAnalysis *analysis = rz_analysis_new(NULL);
	rz_analysis_use(analysis, "arm");
	rz_analysis_set_bits(analysis, 64);
	RzIO *io = rz_io_new();
	io->va = 1;
	RzIODesc *desc = rz_io_open_at(io, "hex://" // clang-format off
		"1f8c04f1"  // 0x00  cmp   x0, 0x123
		"69000054"  // 0x04  b.ls  0x10      ---
					//                          |
		"600880d2"  // 0x08  mov   x0, 0x43     |
		"02000014"  // 0x0c  b     0x14      -- | --
					//                          |   |
		"400880d2"  // 0x10  mov   x0, 0x42  <--    |
					//                              |
		"c0035fd6",  // 0x14  ret
		// clang-format on
		RZ_PERM_RX, 0644, 0x10000, NULL);
	mu_assert_notnull(desc, "load code");

	RzSetU *entry_points = rz_set_u_new();
	rz_set_u_add(entry_points, 0x10000);
	RzAbsIntDriverConfig config = {
		.intr = cons->intr, // TODOe: maybe change the intr and use analysis->intr?? and set intr for others aswell??
		.analysis = analysis,
		.io = io,
		.fcn_entry_points = entry_points,
		.dimens = RZ_ABSINT_RESULT_DIMEN_XREFS | RZ_ABSINT_RESULT_DIMEN_COMMENTS,
		.trace_opts = RZ_ABSINT_TRACE_NONE,
		.n_threads = n_threads
	};
	rz_absint_driver_run(&config);
	rz_set_u_free(entry_points);

	RzAnalysisFunction *fcn = rz_analysis_get_function_at(analysis, 0x10000);
	mu_assert_notnull(fcn, "analysis function");
	mu_assert_eq(rz_pvector_len(fcn->bbs), 4, "analysis block count");
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 0), 0x10000, 0x10008, 0x10010, 0x10008);
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 1), 0x10008, 0x10010, 0x10014, UT64_MAX);
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 2), 0x10010, 0x10014, 0x10014, UT64_MAX);
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 3), 0x10014, 0x10018, UT64_MAX, UT64_MAX);
	mu_assert_streq(rz_meta_get_string(analysis, RZ_META_TYPE_COMMENT, 0x1000c), "x0 = 0x43; ->", "applied comment");

	rz_analysis_free(analysis);
	rz_io_free(io);
	rz_cons_free(cons);
	mu_end;
}

#include <rz_il/rz_il_opbuilder_begin.h>

/**
 * With an unknown condition, both arms are evaluated and joined.
 * Identical arms join to the same constant:
 *   x1 := (ite (is_zero x0) 0x10 0x10)   ==> x1 = 0x10
 */
bool test_absint_ite_top_cond_identical_arms(void) {
	RzILOpEffect *eff = SETG("x1", ITE(IS_ZERO(VARG("x0")), U64(0x10), U64(0x10)));
	mu_assert_true(single_effect_sets_global(eff, "x1", 0x10), "identical arms join to their common constant");
	mu_end;
}

/**
 * Arms that differ syntactically but evaluate to the same constant also join to it:
 *   x1 := (ite (is_zero x0) 0x10 (0x8 + 0x8))   ==> x1 = 0x10
 */
bool test_absint_ite_top_cond_equal_valued_arms(void) {
	RzILOpEffect *eff = SETG("x1", ITE(IS_ZERO(VARG("x0")), U64(0x10), ADD(U64(0x8), U64(0x8))));
	mu_assert_true(single_effect_sets_global(eff, "x1", 0x10), "equal-valued arms join to their common constant");
	mu_end;
}

/**
 * Arms with different constants join to top:
 *   x1 := (ite (is_zero x0) 0x10 0x20)   ==> x1 = top
 */
bool test_absint_ite_top_cond_different_arms(void) {
	RzILOpEffect *eff = SETG("x1", ITE(IS_ZERO(VARG("x0")), U64(0x10), U64(0x20)));
	mu_assert_true(single_effect_sets_global_top(eff, "x1"), "different arms join to top");
	mu_end;
}

/**
 * A constant condition selects exactly one arm:
 *   x1 := (ite (is_zero 0) 0x10 0x20)   ==> x1 = 0x10
 */
bool test_absint_ite_const_cond(void) {
	RzILOpEffect *eff = SETG("x1", ITE(IS_ZERO(U64(0)), U64(0x10), U64(0x20)));
	mu_assert_true(single_effect_sets_global(eff, "x1", 0x10), "constant condition selects the true arm");
	mu_end;
}

/**
 * Nested LETs with distinct names do not interfere:
 *   x1 := (let a 1 (let b 2 (a + b)))   ==> x1 = 3
 */
bool test_absint_let_nested_distinct(void) {
	RzILOpEffect *eff = SETG("x1", LET("a", U64(1), LET("b", U64(2), ADD(VARLP("a"), VARLP("b")))));
	mu_assert_true(single_effect_sets_global(eff, "x1", 3), "nested LETs with distinct names");
	mu_end;
}

/**
 * An inner LET shadowing an outer one must not leak out of its body.
 * The outer variable is read after the inner LET was evaluated:
 *   x1 := (let a 1 ((let a 2 a) + a))   ==> x1 = 3
 */
bool test_absint_let_shadow_restored_after_body(void) {
	RzILOpEffect *eff = SETG("x1", LET("a", U64(1), ADD(LET("a", U64(2), VARLP("a")), VARLP("a"))));
	mu_assert_true(single_effect_sets_global(eff, "x1", 3), "outer binding is visible again after the shadowing LET");
	mu_end;
}

/**
 * Same, but the shadowing LET sits in the bound expression of another LET:
 *   x1 := (let a 1 (let b (let a 2 a) (a + b)))   ==> x1 = 3
 */
bool test_absint_let_shadow_in_bound_exp(void) {
	RzILOpEffect *eff = SETG("x1", LET("a", U64(1), LET("b", LET("a", U64(2), VARLP("a")), ADD(VARLP("a"), VARLP("b")))));
	mu_assert_true(single_effect_sets_global(eff, "x1", 3), "shadowing LET in a bound expression does not leak");
	mu_end;
}

/**
 * Three levels of the same name, each level reads its own binding after the deeper one is done:
 *   x1 := (let a 1 ((let a 2 ((let a 4 a) + a)) + a))   ==> x1 = 4 + 2 + 1 = 7
 */
bool test_absint_let_shadow_three_levels(void) {
	RzILOpEffect *eff = SETG("x1",
		LET("a", U64(1),
			ADD(LET("a", U64(2),
				    ADD(LET("a", U64(4), VARLP("a")), VARLP("a"))),
				VARLP("a"))));
	mu_assert_true(single_effect_sets_global(eff, "x1", 7), "every level sees its own binding again");
	mu_end;
}

/**
 * The shadowing LET binds a value of a different width, restoring must bring back the width too:
 *   x1 := (let a 0x1122334455667700 ((cast 64 false (let a 0xff:8 a)) + a))   ==> x1 = 0x11223344556677ff
 */
bool test_absint_let_shadow_different_width(void) {
	RzILOpEffect *eff = SETG("x1",
		LET("a", U64(0x1122334455667700ULL),
			ADD(UNSIGNED(64, LET("a", U8(0xff), VARLP("a"))), VARLP("a"))));
	mu_assert_true(single_effect_sets_global(eff, "x1", 0x11223344556677ffULL), "outer binding is restored with its width");
	mu_end;
}

/**
 * With an unknown condition both arms are evaluated one after the other.
 * A LET in the true arm must not be visible in the false arm.
 * Here a leak would make both arms 0x20 and wrongly yield a constant:
 *   x1 := (let a 0x10 (ite (is_zero x0) (let a 0x20 a) a))   ==> x1 = top (0x20 or 0x10)
 */
bool test_absint_let_ite_top_cond_no_leak_between_arms_top(void) {
	RzILOpEffect *eff = SETG("x1",
		LET("a", U64(0x10),
			ITE(IS_ZERO(VARG("x0")), LET("a", U64(0x20), VARLP("a")), VARLP("a"))));
	mu_assert_true(single_effect_sets_global_top(eff, "x1"), "arms differ, a leaked binding must not make them equal");
	mu_end;
}

/**
 * The other direction, a leak would make equal arms differ and lose the constant:
 *   x1 := (let a 0x10 (ite (is_zero x0) ((let a 0x20 a) - 0x10) a))   ==> x1 = 0x10
 */
bool test_absint_let_ite_top_cond_no_leak_between_arms_const(void) {
	RzILOpEffect *eff = SETG("x1",
		LET("a", U64(0x10),
			ITE(IS_ZERO(VARG("x0")), SUB(LET("a", U64(0x20), VARLP("a")), U64(0x10)), VARLP("a"))));
	mu_assert_true(single_effect_sets_global(eff, "x1", 0x10), "arms are equal, a leaked binding must not make them differ");
	mu_end;
}

/**
 * Independent LETs of the same name in both arms of an ITE with unknown condition:
 *   x1 := (ite (is_zero x0) (let a 0x10 a) (let a 0x8 (a + a)))   ==> x1 = 0x10
 *   x1 := (ite (is_zero x0) (let a 0x10 a) (let a 0x20 a))        ==> x1 = top
 */
bool test_absint_let_ite_top_cond_same_name_in_arms(void) {
	RzILOpEffect *eff = SETG("x1",
		ITE(IS_ZERO(VARG("x0")), LET("a", U64(0x10), VARLP("a")), LET("a", U64(0x8), ADD(VARLP("a"), VARLP("a")))));
	mu_assert_true(single_effect_sets_global(eff, "x1", 0x10), "equal-valued arms with their own LETs join to the constant");
	eff = SETG("x1",
		ITE(IS_ZERO(VARG("x0")), LET("a", U64(0x10), VARLP("a")), LET("a", U64(0x20), VARLP("a"))));
	mu_assert_true(single_effect_sets_global_top(eff, "x1"), "different-valued arms with their own LETs join to top");
	mu_end;
}

#include <rz_il/rz_il_opbuilder_end.h>

static size_t g_state_pool_new_cnt;
static size_t g_state_pool_free_cnt;
static const RzAbsIntValueDomain *g_state_pool_base_dom;

static RZ_OWN RzAbsIntVal *state_pool_test_val_new_top(void) {
	g_state_pool_new_cnt++;
	return g_state_pool_base_dom->val_new_top();
}

static void state_pool_test_val_free(RzAbsIntVal *val) {
	if (val) {
		g_state_pool_free_cnt++;
	}
	g_state_pool_base_dom->val_free(val);
}

/**
 * Verify that rz_absint_state_copy() copies globals, locals, and lets in place
 * and clears stale locals/lets from recycled states without leaking values.
 */
bool test_absint_state_copy(void) {
	TestInterp *interp = interp_new("arm", 64, 0x10000, "hex://c0035fd6");
	mu_assert_notnull(interp, "init interp");

	RzAbsIntState *src = rz_absint_state_new(interp->inst);
	RzAbsIntState *dst = rz_absint_state_new(interp->inst);
	mu_assert_notnull(src, "src state");
	mu_assert_notnull(dst, "dst state");

	rz_absint_state_set_pc_const(src, 0x10004);
	RzBitVector *bv_42 = rz_bv_new_from_ut64(64, 0x42);
	RzBitVector *bv_99 = rz_bv_new_from_ut64(64, 0x99);
	RzAbsIntVal *src_x0 = ht_up_find(src->globals, rz_il_var_name_hash("x0"), NULL);
	mu_assert_notnull(src_x0, "src x0");
	val_domain(interp->inst)->set_const_bv(src_x0, bv_42);

	// Seed a local and a let in src, plus stale entries in dst that must be cleared.
	RzAbsIntVal *src_loc = val_domain(interp->inst)->val_new_top();
	val_domain(interp->inst)->set_const_bv(src_loc, bv_99);
	ht_up_insert(src->locals, rz_il_var_name_hash("tmp_loc"), src_loc);

	RzAbsIntVal *src_let = val_domain(interp->inst)->val_new_top();
	val_domain(interp->inst)->set_const_bv(src_let, bv_42);
	ht_up_insert(src->lets, rz_il_var_name_hash("tmp_let"), src_let);

	RzAbsIntVal *stale_loc = val_domain(interp->inst)->val_new_top();
	ht_up_insert(dst->locals, rz_il_var_name_hash("stale_loc"), stale_loc);
	RzAbsIntVal *stale_let = val_domain(interp->inst)->val_new_top();
	ht_up_insert(dst->lets, rz_il_var_name_hash("stale_let"), stale_let);

	mu_assert_true(rz_absint_state_copy(interp->inst, dst, src), "state copy ok");
	mu_assert_eq(dst->pc, 0x10004, "pc copied");
	mu_assert_eq(dst->pc_state, RZ_ABSINT_PC_CONST, "pc_state copied");

	RzBitVector out_bv;
	rz_bv_init(&out_bv, 64);
	RzAbsIntVal *dst_x0 = ht_up_find(dst->globals, rz_il_var_name_hash("x0"), NULL);
	mu_assert_true(val_domain(interp->inst)->to_concrete_const(dst_x0, &out_bv), "dst x0 const");
	mu_assert_eq(rz_bv_to_ut64(&out_bv), 0x42, "dst x0 value");

	mu_assert_null(ht_up_find(dst->locals, rz_il_var_name_hash("stale_loc"), NULL), "stale local cleared");
	RzAbsIntVal *dst_loc = ht_up_find(dst->locals, rz_il_var_name_hash("tmp_loc"), NULL);
	mu_assert_notnull(dst_loc, "local copied");
	mu_assert_true(val_domain(interp->inst)->to_concrete_const(dst_loc, &out_bv), "dst local const");
	mu_assert_eq(rz_bv_to_ut64(&out_bv), 0x99, "dst local value");

	mu_assert_null(ht_up_find(dst->lets, rz_il_var_name_hash("stale_let"), NULL), "stale let cleared");
	RzAbsIntVal *dst_let = ht_up_find(dst->lets, rz_il_var_name_hash("tmp_let"), NULL);
	mu_assert_notnull(dst_let, "let copied");
	mu_assert_true(val_domain(interp->inst)->to_concrete_const(dst_let, &out_bv), "dst let const");
	mu_assert_eq(rz_bv_to_ut64(&out_bv), 0x42, "dst let value");

	// Self-copy is a no-op that preserves values
	mu_assert_true(rz_absint_state_copy(interp->inst, dst, dst), "self copy ok");
	mu_assert_eq(dst->pc, 0x10004, "self copy preserves pc");
	dst_x0 = ht_up_find(dst->globals, rz_il_var_name_hash("x0"), NULL);
	mu_assert_true(val_domain(interp->inst)->to_concrete_const(dst_x0, &out_bv), "self copy preserves x0");
	mu_assert_eq(rz_bv_to_ut64(&out_bv), 0x42, "self copy x0 value");

	// Mismatched globals keys: extra key removed, missing key inserted from src
	ut64 extra_key = rz_il_var_name_hash("__extra_global");
	ut64 x0_key = rz_il_var_name_hash("x0");
	ht_up_insert(dst->globals, extra_key, val_domain(interp->inst)->val_new_top());
	val_domain(interp->inst)->val_free(dst_x0);
	ht_up_delete(dst->globals, x0_key);
	mu_assert_true(rz_absint_state_copy(interp->inst, dst, src), "mismatched globals copy ok");
	mu_assert_null(ht_up_find(dst->globals, extra_key, NULL), "extra global key pruned");
	dst_x0 = ht_up_find(dst->globals, x0_key, NULL);
	mu_assert_notnull(dst_x0, "missing global key inserted");
	mu_assert_true(val_domain(interp->inst)->to_concrete_const(dst_x0, &out_bv), "inserted x0 const");
	mu_assert_eq(rz_bv_to_ut64(&out_bv), 0x42, "inserted x0 value");

	// Copying a clean state back into dst must clear locals/lets and reset globals to top.
	RzAbsIntState *clean = rz_absint_state_new(interp->inst);
	mu_assert_notnull(clean, "clean state");
	rz_absint_state_set_pc_const(clean, 0x20000);
	mu_assert_true(rz_absint_state_copy(interp->inst, dst, clean), "copy clean state ok");
	mu_assert_eq(dst->pc, 0x20000, "copied pc");
	mu_assert_true(val_domain(interp->inst)->is_top(dst_x0), "dst x0 reset to top");
	mu_assert_eq(ht_up_size(dst->locals), 0, "locals cleared on copy");
	mu_assert_eq(ht_up_size(dst->lets), 0, "lets cleared on copy");
	rz_absint_state_free(interp->inst, clean);

	rz_bv_fini(&out_bv);
	rz_bv_free(bv_42);
	rz_bv_free(bv_99);
	rz_absint_state_free(interp->inst, dst);
	rz_absint_state_free(interp->inst, src);
	interp_free(interp);
	mu_end;
}

/**
 * Verify that working states cloned for block evaluation and branching are
 * recycled in RzAbsIntInstance.state_pool and freed with zero leaks on cleanup.
 */
bool test_absint_state_pool_reuse(void) {
	g_state_pool_new_cnt = 0;
	g_state_pool_free_cnt = 0;
	g_state_pool_base_dom = rz_absint_builtin_value_domain(RZ_ABSINT_VALUE_DOMAIN_CONST);
	RzAbsIntValueDomain counting_dom = *g_state_pool_base_dom;
	counting_dom.val_new_top = state_pool_test_val_new_top;
	counting_dom.val_free = state_pool_test_val_free;

	TestInterp *interp = interp_new("arm", 64, 0x10000, "hex://" // clang-format off
		"600000b4" // 0x00 cbz x0, 0x1000c
		"210080d2" // 0x04 mov x1, 1
		"02000014" // 0x08 b 0x10010
		"410080d2" // 0x0c mov x1, 2
		"c0035fd6" // 0x10 ret
		// clang-format on
	);
	mu_assert_notnull(interp, "init interp");
	interp->inst->config.val_domain = &counting_dom;

	RzAbsIntResult *res = NULL;
	RzAbsIntResultCode code = rz_absint_run(interp->inst, 0x10000, RZ_ABSINT_RESULT_DIMEN_XREFS, &res);
	mu_assert_eq(code, RZ_ABSINT_RESULT_OK, "first run ok");
	rz_absint_result_free(interp->inst, res);
	size_t pool_after_first = rz_pvector_len(&interp->inst->state_pool);
	mu_assert("state pool populated (>= 2 slots for branch)", pool_after_first >= 2);

	res = NULL;
	code = rz_absint_run(interp->inst, 0x10000, RZ_ABSINT_RESULT_DIMEN_XREFS, &res);
	mu_assert_eq(code, RZ_ABSINT_RESULT_OK, "second run ok");
	rz_absint_result_free(interp->inst, res);
	mu_assert_eq(rz_pvector_len(&interp->inst->state_pool), pool_after_first, "state pool size stable on second run");

	// Build a wide multi-branch CFG (80 sequential cbz diamonds -> >64 concurrent branch worklist states)
	// and verify state_pool remains bounded by ABSINT_STATE_POOL_MAX_SIZE (64).
	RzStrBuf wide_hex;
	rz_strbuf_init(&wide_hex);
	rz_strbuf_append(&wide_hex, "hex://");
	for (size_t i = 0; i < 80; i++) {
		// cbz x0, +8; mov x1, 1; mov x2, 2
		rz_strbuf_append(&wide_hex, "400000b4210080d2420080d2");
	}
	rz_strbuf_append(&wide_hex, "c0035fd6");
	TestInterp *wide_interp = interp_new("arm", 64, 0x10000, rz_strbuf_get(&wide_hex));
	rz_strbuf_fini(&wide_hex);
	mu_assert_notnull(wide_interp, "init wide interp");
	wide_interp->inst->config.val_domain = &counting_dom;
	res = NULL;
	code = rz_absint_run(wide_interp->inst, 0x10000, RZ_ABSINT_RESULT_DIMEN_BASE, &res);
	mu_assert_eq(code, RZ_ABSINT_RESULT_OK, "wide CFG run ok");
	rz_absint_result_free(wide_interp->inst, res);
	mu_assert("state pool bounded by cap", rz_pvector_len(&wide_interp->inst->state_pool) <= 64);
	interp_free(wide_interp);

	interp_free(interp);
	mu_assert_eq(g_state_pool_new_cnt, g_state_pool_free_cnt, "no leaked RzAbsIntVal");
	mu_end;
}

static TestInterp *interp_new_with_domain(const char *arch, int bits, ut64 baddr, const char *url, RzAbsIntBuiltinValueDomain dom_id) {
	TestInterp *interp = RZ_NEW0(TestInterp);
	interp->analysis = rz_analysis_new(NULL);
	rz_analysis_use(interp->analysis, arch);
	rz_analysis_set_bits(interp->analysis, bits);
	interp->io = rz_io_new();
	interp->io->va = 1;
	interp->il_cache = rz_il_cache_new(interp->analysis, interp->io, RZ_IL_CACHE_CONFIG_NOP_UNLIFTED);
	RzAbsIntConfig config = {
		.val_domain = rz_absint_builtin_value_domain(dom_id),
		.cb_user = interp,
		.io_read = io_read,
		.lift_block = lift_block
	};
	if (!config.val_domain) {
		rz_il_cache_free(interp->il_cache);
		rz_io_free(interp->io);
		rz_analysis_free(interp->analysis);
		free(interp);
		return NULL;
	}
	interp->inst = rz_absint_instance_new(interp->analysis, &config);
	RzIODesc *desc = rz_io_open_at(interp->io, url, RZ_PERM_RX, 0644, baddr, NULL);
	if (!desc) {
		mu_perror("load code");
		return NULL;
	}
	return interp;
}

static bool test_absint_known_bits_domain(void) {
	/*
	 * x86-64:
	 * 0x1000: and eax, 1       ; 83 e0 01  -> eax has upper 31 bits known zero
	 * 0x1003: cmp eax, 2       ; 83 f8 02  -> ZF must be false
	 * 0x1006: je 0x1020        ; 74 18     -> dead branch pruned under known_bits
	 * 0x1008: xor ebx, ebx     ; 31 db     -> ebx = 0 via same-var identity
	 * 0x100a: ret              ; c3
	 */
	const char *hex = "hex://83e00183f802741831dbc3";
	TestInterp *interp = interp_new_with_domain("x86", 64, 0x1000, hex, RZ_ABSINT_VALUE_DOMAIN_KNOWN_BITS);
	mu_assert_notnull(interp, "init known_bits interp");
	mu_assert_notnull(interp->inst, "inst");

	RzAbsIntResult *res = NULL;
	RzAbsIntResultCode code = rz_absint_run(interp->inst, 0x1000, RZ_ABSINT_RESULT_DIMEN_BASE, &res);
	mu_assert_eq(code, RZ_ABSINT_RESULT_OK, "run ok");
	mu_assert_notnull(res, "res");

	/* The dead 0x1020 branch must NOT be in res->blocks */
	RzAbsIntBlock *blocks[8] = { 0 };
	size_t nblocks = do_extract_blocks(res, blocks, 8);
	mu_assert_true(nblocks >= 1, "at least 1 block");
	for (size_t i = 0; i < nblocks; i++) {
		mu_assert_neq(block_start(blocks[i]), 0x1020, "dead opaque target 0x1020 pruned");
	}
	rz_absint_result_free(interp->inst, res);
	interp_free(interp);

	/* Also verify driver runs with RZ_ABSINT_VALUE_DOMAIN_KNOWN_BITS */
	RzAnalysis *a = rz_analysis_new(NULL);
	rz_analysis_use(a, "x86");
	rz_analysis_set_bits(a, 64);
	RzIO *io = rz_io_new();
	io->va = 1;
	rz_io_open_at(io, hex, RZ_PERM_RX, 0644, 0x1000, NULL);
	RzInterrupt *intr = rz_interrupt_new();
	RzSetU *entries = rz_set_u_new();
	rz_set_u_add(entries, 0x1000);
	RzAbsIntDriverConfig dcfg = {
		.intr = intr,
		.analysis = a,
		.io = io,
		.fcn_entry_points = entries,
		.dimens = RZ_ABSINT_RESULT_DIMEN_BASE,
		.trace_opts = RZ_ABSINT_TRACE_NONE,
		.val_domain = RZ_ABSINT_VALUE_DOMAIN_KNOWN_BITS,
		.n_threads = 1
	};
	mu_assert_true(rz_absint_driver_run(&dcfg), "driver ok with known_bits");
	rz_set_u_free(entries);
	rz_interrupt_free(intr);
	rz_io_free(io);
	rz_analysis_free(a);
	mu_end;
}

static bool test_absint_known_bits_64bit_opaque_and_non_opaque(void) {
	/*
	 * 64-bit opaque branch (TOP(0) promoted to 64-bit on `and rax, 1`):
	 * 0x1000: and rax, 1       ; 48 83 e0 01  -> upper 63 bits of rax known zero
	 * 0x1004: cmp rax, 2       ; 48 83 f8 02  -> ZF must be false
	 * 0x1008: je 0x1020        ; 74 16        -> dead branch pruned under known_bits
	 * 0x100a: xor rbx, rbx     ; 48 31 db     -> rbx = 0 via same-var identity
	 * 0x100d: ret              ; c3
	 */
	const char *opaque_hex = "hex://4883e0014883f80274164831dbc3";
	TestInterp *interp = interp_new_with_domain("x86", 64, 0x1000, opaque_hex, RZ_ABSINT_VALUE_DOMAIN_KNOWN_BITS);
	mu_assert_notnull(interp, "init 64-bit opaque interp");

	RzAbsIntResult *res = NULL;
	RzAbsIntResultCode code = rz_absint_run(interp->inst, 0x1000, RZ_ABSINT_RESULT_DIMEN_BASE, &res);
	mu_assert_eq(code, RZ_ABSINT_RESULT_OK, "64-bit opaque run ok");
	mu_assert_notnull(res, "res");

	RzAbsIntBlock *blocks[8] = { 0 };
	size_t nblocks = do_extract_blocks(res, blocks, 8);
	mu_assert_true(nblocks >= 1, "at least 1 block");
	for (size_t i = 0; i < nblocks; i++) {
		mu_assert_neq(block_start(blocks[i]), 0x1020, "64-bit dead opaque target 0x1020 pruned");
	}
	rz_absint_result_free(interp->inst, res);
	interp_free(interp);

	/*
	 * Negative test: non-opaque 64-bit branch (`cmp rax, 1` after `and rax, 1`)
	 * must NOT be pruned because bit 0 of rax is unknown (0 or 1).
	 * 0x1000: and rax, 1       ; 48 83 e0 01
	 * 0x1004: cmp rax, 1       ; 48 83 f8 01
	 * 0x1008: je 0x1010        ; 74 06
	 * 0x100a: mov eax, 1       ; b8 01 00 00 00
	 * 0x100f: ret              ; c3
	 * 0x1010: mov eax, 2       ; b8 02 00 00 00
	 * 0x1015: ret              ; c3
	 */
	const char *non_opaque_hex = "hex://4883e0014883f8017406b801000000c3b802000000c3";
	interp = interp_new_with_domain("x86", 64, 0x1000, non_opaque_hex, RZ_ABSINT_VALUE_DOMAIN_KNOWN_BITS);
	mu_assert_notnull(interp, "init 64-bit non-opaque interp");

	res = NULL;
	code = rz_absint_run(interp->inst, 0x1000, RZ_ABSINT_RESULT_DIMEN_BASE, &res);
	mu_assert_eq(code, RZ_ABSINT_RESULT_OK, "64-bit non-opaque run ok");
	mu_assert_notnull(res, "res");

	nblocks = do_extract_blocks(res, blocks, 8);
	bool seen_fallthrough = false;
	bool seen_taken = false;
	for (size_t i = 0; i < nblocks; i++) {
		if (block_start(blocks[i]) == 0x100a) {
			seen_fallthrough = true;
		} else if (block_start(blocks[i]) == 0x1010) {
			seen_taken = true;
		}
	}
	mu_assert_true(seen_fallthrough, "non-opaque fallthrough 0x100a kept");
	mu_assert_true(seen_taken, "non-opaque branch target 0x1010 kept");
	rz_absint_result_free(interp->inst, res);
	interp_free(interp);
	mu_end;
}

#include <rz_il/rz_il_opbuilder_begin.h>

typedef struct {
	const char *name;
	bool expect_const;
	ut32 expect_width;
	ut64 expect_value;
} GlobalWidthExpectation;

static bool check_global_width(RzAbsIntInstance *inst, RzAbsIntResult *res, void *user) {
	const GlobalWidthExpectation *expect = user;
	RzAbsIntBlock *entry = rz_interval_tree_at(&res->blocks, res->entry);
	RzAbsIntBlock *next = entry ? rz_interval_tree_at(&res->blocks, block_end(entry)) : NULL;
	if (!next) {
		return false;
	}
	RzAbsIntVal *val = ht_up_find(next->entry_state->globals, rz_il_var_name_hash(expect->name), NULL);
	if (!val) {
		return false;
	}
	RzBitVector bv;
	rz_bv_init(&bv, 64);
	bool is_const = val_domain(inst)->to_concrete_const(val, &bv);
	bool ret;
	if (!expect->expect_const) {
		ret = !is_const;
	} else {
		bool val_ok = expect->expect_width > 64
			? (expect->expect_value == 0 && rz_bv_is_zero_vector(&bv))
			: (rz_bv_to_ut64(&bv) == expect->expect_value);
		ret = is_const && rz_bv_len(&bv) == expect->expect_width && val_ok;
	}
	rz_bv_fini(&bv);
	return ret;
}

static bool run_single_effect_check_x86_64(RZ_OWN RzILOpEffect *effect, RzAbsIntBuiltinValueDomain dom_id,
	SingleEffectCheck check, void *user) {
	bool ret = false;
	TestInterp *interp = interp_new_with_domain("x86", 64, 0, "hex://90", dom_id);
	if (!interp) {
		rz_il_op_effect_free(effect);
		return false;
	}
	RzILCacheInsnPkt pkt = { .effect = effect, .insn_pkt_size = 1 };
	RzILCacheBlock block = { .il_ops = rz_pvector_new(NULL), .size = 1, .addr = 0 };
	rz_pvector_push(block.il_ops, &pkt);
	interp->handmade = &block;

	RzAbsIntResult *res = NULL;
	if (rz_absint_run(interp->inst, 0, RZ_ABSINT_RESULT_DIMEN_BASE, &res) == RZ_ABSINT_RESULT_OK && res) {
		ret = check(interp->inst, res, user);
	}
	rz_absint_result_free(interp->inst, res);
	rz_pvector_free(block.il_ops);
	rz_il_op_effect_free(effect);
	interp_free(interp);
	return ret;
}

static bool test_absint_same_var_cast_fill_and_width(void) {
	/*
	 * Negative test: zext(eax) == sext(eax) must NOT fold to true.
	 * Use ITE so we observe whether the comparison folded to constant true (1) or stayed unknown (not const).
	 */
	RzILOpPure *eax_z1 = UNSIGNED(32, VARG("rax"));
	RzILOpPure *eax_s1 = UNSIGNED(32, VARG("rax"));
	RzILOpPure *eax_s1_fill = UNSIGNED(32, VARG("rax"));
	RzILOpEffect *eff_eq = SETG("rbx",
		ITE(EQ(CAST(64, IL_FALSE, eax_z1), CAST(64, MSB(eax_s1_fill), eax_s1)), U64(1), U64(2)));
	mu_assert_true(run_single_effect_check_x86_64(eff_eq, RZ_ABSINT_VALUE_DOMAIN_KNOWN_BITS,
			       check_global_width, &(GlobalWidthExpectation){ .name = "rbx", .expect_const = false }),
		"zext(eax) == sext(eax) must not fold to true");

	/* Negative test: zext(eax) ^ sext(eax) must NOT fold to 0 */
	RzILOpPure *eax_z2 = UNSIGNED(32, VARG("rax"));
	RzILOpPure *eax_s2 = UNSIGNED(32, VARG("rax"));
	RzILOpPure *eax_s2_fill = UNSIGNED(32, VARG("rax"));
	RzILOpEffect *eff_xor = SETG("rbx",
		LOGXOR(CAST(64, IL_FALSE, eax_z2), CAST(64, MSB(eax_s2_fill), eax_s2)));
	mu_assert_true(run_single_effect_check_x86_64(eff_xor, RZ_ABSINT_VALUE_DOMAIN_KNOWN_BITS,
			       check_global_width, &(GlobalWidthExpectation){ .name = "rbx", .expect_const = false }),
		"zext(eax) ^ sext(eax) must not fold to 0");

	/* Positive test: sext(eax) == sext(eax) folds to true, sext(eax) ^ sext(eax) folds to 64-bit 0 */
	RzILOpPure *eax_sa1 = UNSIGNED(32, VARG("rax"));
	RzILOpPure *eax_sa1_fill = UNSIGNED(32, VARG("rax"));
	RzILOpPure *eax_sb1 = UNSIGNED(32, VARG("rax"));
	RzILOpPure *eax_sb1_fill = UNSIGNED(32, VARG("rax"));
	RzILOpEffect *eff_sext_eq = SETG("rbx",
		ITE(EQ(CAST(64, MSB(eax_sa1_fill), eax_sa1), CAST(64, MSB(eax_sb1_fill), eax_sb1)), U64(1), U64(2)));
	mu_assert_true(run_single_effect_check_x86_64(eff_sext_eq, RZ_ABSINT_VALUE_DOMAIN_KNOWN_BITS,
			       check_global_width, &(GlobalWidthExpectation){ .name = "rbx", .expect_const = true, .expect_width = 64, .expect_value = 1 }),
		"sext(eax) == sext(eax) folds to true");

	RzILOpPure *eax_sa2 = UNSIGNED(32, VARG("rax"));
	RzILOpPure *eax_sa2_fill = UNSIGNED(32, VARG("rax"));
	RzILOpPure *eax_sb2 = UNSIGNED(32, VARG("rax"));
	RzILOpPure *eax_sb2_fill = UNSIGNED(32, VARG("rax"));
	RzILOpEffect *eff_sext_xor = SETG("rbx",
		LOGXOR(CAST(64, MSB(eax_sa2_fill), eax_sa2), CAST(64, MSB(eax_sb2_fill), eax_sb2)));
	mu_assert_true(run_single_effect_check_x86_64(eff_sext_xor, RZ_ABSINT_VALUE_DOMAIN_KNOWN_BITS,
			       check_global_width, &(GlobalWidthExpectation){ .name = "rbx", .expect_const = true, .expect_width = 64, .expect_value = 0 }),
		"sext(eax) ^ sext(eax) folds to 64-bit 0");

	/* Non-pc_size global register widths (16-bit cwd, 128-bit xmm0 on x86-64) must preserve exact width */
	RzILOpEffect *eff_cwd = SETG("cwd", LOGXOR(VARG("cwd"), VARG("cwd")));
	mu_assert_true(run_single_effect_check_x86_64(eff_cwd, RZ_ABSINT_VALUE_DOMAIN_KNOWN_BITS,
			       check_global_width, &(GlobalWidthExpectation){ .name = "cwd", .expect_const = true, .expect_width = 16, .expect_value = 0 }),
		"16-bit cwd ^ cwd yields 16-bit zero");

	RzILOpEffect *eff_xmm = SETG("xmm0", SUB(VARG("xmm0"), VARG("xmm0")));
	mu_assert_true(run_single_effect_check_x86_64(eff_xmm, RZ_ABSINT_VALUE_DOMAIN_KNOWN_BITS,
			       check_global_width, &(GlobalWidthExpectation){ .name = "xmm0", .expect_const = true, .expect_width = 128, .expect_value = 0 }),
		"128-bit xmm0 - xmm0 yields 128-bit zero");

	/* Sized TOP let variable under known_bits resolves exact width (64-bit rax, 16-bit cwd) */
	RzILOpEffect *eff_let_kb = SETG("rbx",
		LET("u", VARG("rax"), LOGXOR(VARLP("u"), VARLP("u"))));
	mu_assert_true(run_single_effect_check_x86_64(eff_let_kb, RZ_ABSINT_VALUE_DOMAIN_KNOWN_BITS,
			       check_global_width, &(GlobalWidthExpectation){ .name = "rbx", .expect_const = true, .expect_width = 64, .expect_value = 0 }),
		"known_bits let u = rax -> u ^ u folds to 64-bit 0");

	RzILOpEffect *eff_let_cwd = SETG("cwd",
		LET("u", VARG("cwd"), LOGXOR(VARLP("u"), VARLP("u"))));
	mu_assert_true(run_single_effect_check_x86_64(eff_let_cwd, RZ_ABSINT_VALUE_DOMAIN_KNOWN_BITS,
			       check_global_width, &(GlobalWidthExpectation){ .name = "cwd", .expect_const = true, .expect_width = 16, .expect_value = 0 }),
		"known_bits let u = cwd -> u ^ u folds to 16-bit 0");

	/* Untyped/TOP local variable under const domain must not fabricate pc_size zero */
	RzILOpEffect *eff_let_const = SETG("rbx",
		LET("u", VARG("rax"), LOGXOR(VARLP("u"), VARLP("u"))));
	mu_assert_true(run_single_effect_check_x86_64(eff_let_const, RZ_ABSINT_VALUE_DOMAIN_CONST,
			       check_global_width, &(GlobalWidthExpectation){ .name = "rbx", .expect_const = false }),
		"const-domain TOP let u ^ u does not fabricate pc_size zero");
	mu_end;
}

static bool test_absint_known_bits_loop_widening(void) {
	/*
	 * Single loop:
	 * 0x1000: xor rax, rax       ; 48 31 c0
	 * 0x1003: add rax, 8         ; 48 83 c0 08   <-- loop header
	 * 0x1007: test cl, cl        ; 84 c9
	 * 0x1009: jne 0x1003         ; 75 f8
	 * 0x100b: test rax, 7        ; 48 a9 07 00 00 00
	 * 0x1011: jne 0x1030         ; 75 1d         -> dead branch pruned (rax & 7 == 0)
	 * 0x1013: ret                ; c3
	 */
	const char *loop_hex = "hex://4831c04883c00884c975f848a907000000751dc3";
	TestInterp *interp = interp_new_with_domain("x86", 64, 0x1000, loop_hex, RZ_ABSINT_VALUE_DOMAIN_KNOWN_BITS);
	mu_assert_notnull(interp, "init loop widening interp");
	interp->watched_addr = 0x1003;

	RzAbsIntResult *res = NULL;
	RzAbsIntResultCode code = rz_absint_run(interp->inst, 0x1000, RZ_ABSINT_RESULT_DIMEN_BASE, &res);
	mu_assert_eq(code, RZ_ABSINT_RESULT_OK, "loop widening run ok");
	mu_assert_notnull(res, "res");
	mu_assert("loop header converges in <= 10 iterations", interp->watched_lift_calls > 0 && interp->watched_lift_calls <= 10);

	RzAbsIntBlock *loop_hdr = rz_interval_tree_at(&res->blocks, 0x1003);
	mu_assert_notnull(loop_hdr, "loop header block exists");
	mu_assert("loop header join_count <= 10", loop_hdr->join_count <= 10);

	/* Dead target 0x1030 must be pruned because alignment rax & 7 == 0 is preserved */
	mu_assert_null(rz_interval_tree_at(&res->blocks, 0x1030), "dead misaligned target 0x1030 pruned");

	RzAbsIntBlock *exit_blk = rz_interval_tree_at(&res->blocks, 0x100b);
	mu_assert_notnull(exit_blk, "loop exit block exists");
	RzAbsIntVal *rax_av = ht_up_find(exit_blk->entry_state->globals, rz_il_var_name_hash("rax"), NULL);
	mu_assert_notnull(rax_av, "rax in exit state");
	const RzILAbsVal *rax_kb = (const RzILAbsVal *)rz_absint_val_unpack(rax_av);
	mu_assert_eq(rax_kb->kind, RZ_IL_ABS_KNOWN_BITS, "rax stays known_bits after widening");
	mu_assert_eq(rax_kb->width, 64, "rax width 64");
	mu_assert_eq(rax_kb->data.bits.zeros & 7ULL, 7ULL, "rax low 3 bits known zero");
	mu_assert_eq(rax_kb->data.bits.ones & 7ULL, 0ULL, "rax low 3 bits not one");

	rz_absint_result_free(interp->inst, res);
	interp_free(interp);

	/*
	 * Nested loop (would take O(64^2) without widening):
	 * 0x1000: xor rax, rax       ; 48 31 c0
	 * 0x1003: xor rbx, rbx       ; 48 31 db      <-- outer loop header
	 * 0x1006: add rbx, 4         ; 48 83 c3 04   <-- inner loop header
	 * 0x100a: test dl, dl        ; 84 d2
	 * 0x100c: jne 0x1006         ; 75 f8
	 * 0x100e: add rax, 8         ; 48 83 c0 08
	 * 0x1012: test cl, cl        ; 84 c9
	 * 0x1014: jne 0x1003         ; 75 ed
	 * 0x1016: ret                ; c3
	 */
	const char *nested_hex = "hex://4831c04831db4883c30484d275f84883c00884c975edc3";
	interp = interp_new_with_domain("x86", 64, 0x1000, nested_hex, RZ_ABSINT_VALUE_DOMAIN_KNOWN_BITS);
	mu_assert_notnull(interp, "init nested loop interp");

	res = NULL;
	code = rz_absint_run(interp->inst, 0x1000, RZ_ABSINT_RESULT_DIMEN_BASE, &res);
	mu_assert_eq(code, RZ_ABSINT_RESULT_OK, "nested loop run ok");
	mu_assert_notnull(res, "nested res");
	mu_assert("nested loop converges fast (<= 40 lifts)", interp->lift_calls <= 40);

	RzAbsIntBlock *ret_blk = rz_interval_tree_at(&res->blocks, 0x1016);
	mu_assert_notnull(ret_blk, "nested loop exit block exists");
	const RzILAbsVal *n_rax = (const RzILAbsVal *)rz_absint_val_unpack(
		ht_up_find(ret_blk->entry_state->globals, rz_il_var_name_hash("rax"), NULL));
	const RzILAbsVal *n_rbx = (const RzILAbsVal *)rz_absint_val_unpack(
		ht_up_find(ret_blk->entry_state->globals, rz_il_var_name_hash("rbx"), NULL));
	mu_assert_notnull(n_rax, "nested rax");
	mu_assert_notnull(n_rbx, "nested rbx");
	mu_assert_eq(n_rax->kind, RZ_IL_ABS_KNOWN_BITS, "nested rax known_bits");
	mu_assert_eq(n_rax->data.bits.zeros & 7ULL, 7ULL, "nested rax low 3 bits known zero");
	mu_assert_eq(n_rbx->kind, RZ_IL_ABS_KNOWN_BITS, "nested rbx known_bits");
	mu_assert_eq(n_rbx->data.bits.zeros & 3ULL, 3ULL, "nested rbx low 2 bits known zero");

	rz_absint_result_free(interp->inst, res);
	interp_free(interp);

	/* Wide (>64-bit) widening drops changing 128-bit known-bits to TOP(128) in 1 step */
	const RzAbsIntValueDomain *kb_dom = rz_absint_builtin_value_domain(RZ_ABSINT_VALUE_DOMAIN_KNOWN_BITS);
	mu_assert_notnull(kb_dom, "kb_dom");
	mu_assert_notnull(kb_dom->widen, "kb_dom->widen");
	RzAbsIntVal *w1 = kb_dom->val_new_top();
	RzAbsIntVal *w2 = kb_dom->val_new_top();
	RzBitVector *bv1 = rz_bv_new_from_ut64(128, 1);
	RzBitVector *bv2 = rz_bv_new_from_ut64(128, 2);
	kb_dom->set_const_bv(w1, bv1);
	kb_dom->set_const_bv(w2, bv2);
	mu_assert_true(kb_dom->widen(w1, w2), "128-bit widen changes w1");
	mu_assert_true(kb_dom->is_top(w1), "128-bit widen reaches TOP");
	mu_assert_eq(kb_dom->val_bit_width(w1), 128, "128-bit widen preserves width");
	mu_assert_false(kb_dom->widen(w1, w2), "128-bit widen idempotent at TOP");
	rz_bv_free(bv1);
	rz_bv_free(bv2);
	kb_dom->val_free(w1);
	kb_dom->val_free(w2);
	mu_end;
}

static bool test_absint_known_bits_sized_top(void) {
	/*
	 * AArch64 uninitialized parameter x0 shifted left by 3 retains low 3 zero bits:
	 * 0x10000: lsl x1, x0, #3    ; 01 f0 7d d3
	 * 0x10004: tst x1, #7        ; 3f 08 40 f2
	 * 0x10008: b.ne 0x10018      ; 81 00 00 54  -> dead branch pruned
	 * 0x1000c: ret               ; c0 03 5f d6
	 */
	const char *shift_hex = "hex://01f07dd33f0840f281000054c0035fd6";
	TestInterp *interp = interp_new_with_domain("arm", 64, 0x10000, shift_hex, RZ_ABSINT_VALUE_DOMAIN_KNOWN_BITS);
	mu_assert_notnull(interp, "init aarch64 shift interp");

	RzAbsIntResult *res = NULL;
	RzAbsIntResultCode code = rz_absint_run(interp->inst, 0x10000, RZ_ABSINT_RESULT_DIMEN_BASE, &res);
	mu_assert_eq(code, RZ_ABSINT_RESULT_OK, "aarch64 shift run ok");
	mu_assert_notnull(res, "res");
	mu_assert_null(rz_interval_tree_at(&res->blocks, 0x10018), "dead branch after lsl #3 pruned");

	RzAbsIntBlock *ret_blk = rz_interval_tree_at(&res->blocks, 0x1000c);
	mu_assert_notnull(ret_blk, "fallthrough ret block exists");
	const RzILAbsVal *x1_kb = (const RzILAbsVal *)rz_absint_val_unpack(
		ht_up_find(ret_blk->entry_state->globals, rz_il_var_name_hash("x1"), NULL));
	mu_assert_notnull(x1_kb, "x1 in ret state");
	mu_assert_eq(x1_kb->kind, RZ_IL_ABS_KNOWN_BITS, "x1 known_bits after lsl #3 on uninit x0");
	mu_assert_eq(x1_kb->width, 64, "x1 width 64");
	mu_assert_eq(x1_kb->data.bits.zeros & 7ULL, 7ULL, "x1 low 3 bits known zero");

	rz_absint_result_free(interp->inst, res);
	interp_free(interp);

	/*
	 * Post-call registers reset via eval_call retain sized TOP(64):
	 * 0x10000: bl 0x11000        ; 00 04 00 94
	 * 0x10004: lsl x1, x0, #3    ; 01 f0 7d d3
	 * 0x10008: tst x1, #7        ; 3f 08 40 f2
	 * 0x1000c: b.ne 0x10020      ; a1 00 00 54  -> dead branch pruned post-call
	 * 0x10010: ret               ; c0 03 5f d6
	 */
	const char *post_call_hex = "hex://0004009401f07dd33f0840f2a1000054c0035fd6";
	interp = interp_new_with_domain("arm", 64, 0x10000, post_call_hex, RZ_ABSINT_VALUE_DOMAIN_KNOWN_BITS);
	mu_assert_notnull(interp, "init post-call interp");

	res = NULL;
	code = rz_absint_run(interp->inst, 0x10000, RZ_ABSINT_RESULT_DIMEN_BASE, &res);
	mu_assert_eq(code, RZ_ABSINT_RESULT_OK, "post-call run ok");
	mu_assert_notnull(res, "post-call res");
	mu_assert_null(rz_interval_tree_at(&res->blocks, 0x10020), "post-call dead branch pruned");
	rz_absint_result_free(interp->inst, res);
	interp_free(interp);

	/* Uninitialized ARM32 32-bit r0 zero-extended to 64 bits retains upper 32 zero bits */
	TestInterp *arm32 = interp_new_with_domain("arm", 32, 0, "hex://00f020e3", RZ_ABSINT_VALUE_DOMAIN_KNOWN_BITS);
	mu_assert_notnull(arm32, "init arm32 interp");
	RzILOpEffect *eff_arm32 = SETG("r1",
		ITE(EQ(LOGAND(UNSIGNED(64, VARG("r0")), U64(0xffffffff00000000ULL)), U64(0)), U32(1), U32(2)));
	RzILCacheInsnPkt pkt32 = { .effect = eff_arm32, .insn_pkt_size = 4 };
	RzILCacheBlock blk32 = { .il_ops = rz_pvector_new(NULL), .size = 4, .addr = 0 };
	rz_pvector_push(blk32.il_ops, &pkt32);
	arm32->handmade = &blk32;
	res = NULL;
	code = rz_absint_run(arm32->inst, 0, RZ_ABSINT_RESULT_DIMEN_BASE, &res);
	mu_assert_eq(code, RZ_ABSINT_RESULT_OK, "arm32 zext run ok");
	mu_assert_true(check_global_width(arm32->inst, res,
			       &(GlobalWidthExpectation){ .name = "r1", .expect_const = true, .expect_width = 32, .expect_value = 1 }),
		"UNSIGNED(64, r0) has upper 32 bits known zero");
	rz_absint_result_free(arm32->inst, res);
	rz_pvector_free(blk32.il_ops);
	rz_il_op_effect_free(eff_arm32);
	interp_free(arm32);

	/* Uninitialized 16-bit cwd zero-extended to 64 bits retains upper 48 zero bits */
	RzILOpEffect *eff_cwd_zext = SETG("rbx",
		LOGAND(UNSIGNED(64, VARG("cwd")), U64(0xffffffffffff0000ULL)));
	mu_assert_true(run_single_effect_check_x86_64(eff_cwd_zext, RZ_ABSINT_VALUE_DOMAIN_KNOWN_BITS,
			       check_global_width, &(GlobalWidthExpectation){ .name = "rbx", .expect_const = true, .expect_width = 64, .expect_value = 0 }),
		"UNSIGNED(64, cwd) has upper 48 bits known zero");

	/* REPEAT havoc (set_written_vars_to_top) preserves sized TOP(64) on rax */
	RzILOpEffect *eff_rep = SEQ2(
		REPEAT(VARG("zf"), SETG("rax", ADD(VARG("rax"), U64(1)))),
		SETG("rbx", LOGAND(SHIFTL0(VARG("rax"), U64(3)), U64(7))));
	mu_assert_true(run_single_effect_check_x86_64(eff_rep, RZ_ABSINT_VALUE_DOMAIN_KNOWN_BITS,
			       check_global_width, &(GlobalWidthExpectation){ .name = "rbx", .expect_const = true, .expect_width = 64, .expect_value = 0 }),
		"post-REPEAT rax retains TOP(64) for shift");

	/* Unknown-address LOAD(8-bit) zero-extended to 64 bits retains upper 56 zero bits */
	RzILOpEffect *eff_load_zext = SETG("rbx",
		LOGAND(UNSIGNED(64, LOAD(VARG("rsi"))), U64(0xffffffffffffff00ULL)));
	mu_assert_true(run_single_effect_check_x86_64(eff_load_zext, RZ_ABSINT_VALUE_DOMAIN_KNOWN_BITS,
			       check_global_width, &(GlobalWidthExpectation){ .name = "rbx", .expect_const = true, .expect_width = 64, .expect_value = 0 }),
		"UNSIGNED(64, LOAD(rsi)) has upper 56 bits known zero");
	mu_end;
}

static bool test_absint_sdiv_smod(void) {
	const RzAbsIntBuiltinValueDomain domains[2] = {
		RZ_ABSINT_VALUE_DOMAIN_CONST,
		RZ_ABSINT_VALUE_DOMAIN_KNOWN_BITS
	};
	for (size_t i = 0; i < 2; i++) {
		RzAbsIntBuiltinValueDomain dom = domains[i];

		/* Signed division and modulo across sign combinations */
		mu_assert_true(run_single_effect_check_x86_64(
				       SETG("rbx", SDIV(U32((ut32)-7), U32(2))), dom,
				       check_global_width, &(GlobalWidthExpectation){ .name = "rbx", .expect_const = true, .expect_width = 32, .expect_value = (ut32)-3 }),
			"SDIV(-7, 2) == -3");
		mu_assert_true(run_single_effect_check_x86_64(
				       SETG("rbx", SMOD(U32((ut32)-7), U32(2))), dom,
				       check_global_width, &(GlobalWidthExpectation){ .name = "rbx", .expect_const = true, .expect_width = 32, .expect_value = (ut32)-1 }),
			"SMOD(-7, 2) == -1");
		mu_assert_true(run_single_effect_check_x86_64(
				       SETG("rbx", SDIV(U32((ut32)-7), U32((ut32)-2))), dom,
				       check_global_width, &(GlobalWidthExpectation){ .name = "rbx", .expect_const = true, .expect_width = 32, .expect_value = 3 }),
			"SDIV(-7, -2) == 3");
		mu_assert_true(run_single_effect_check_x86_64(
				       SETG("rbx", SMOD(U32((ut32)-7), U32((ut32)-2))), dom,
				       check_global_width, &(GlobalWidthExpectation){ .name = "rbx", .expect_const = true, .expect_width = 32, .expect_value = (ut32)-1 }),
			"SMOD(-7, -2) == -1");
		mu_assert_true(run_single_effect_check_x86_64(
				       SETG("rbx", SDIV(U32(7), U32((ut32)-2))), dom,
				       check_global_width, &(GlobalWidthExpectation){ .name = "rbx", .expect_const = true, .expect_width = 32, .expect_value = (ut32)-3 }),
			"SDIV(7, -2) == -3");
		mu_assert_true(run_single_effect_check_x86_64(
				       SETG("rbx", SMOD(U32(7), U32((ut32)-2))), dom,
				       check_global_width, &(GlobalWidthExpectation){ .name = "rbx", .expect_const = true, .expect_width = 32, .expect_value = (ut32)-1 }),
			"SMOD(7, -2) == -1");

		/* Edge cases matching RzIL theory_bitv.c: div-by-0 and INT_MIN / -1 */
		mu_assert_true(run_single_effect_check_x86_64(
				       SETG("rbx", SDIV(U32(7), U32(0))), dom,
				       check_global_width, &(GlobalWidthExpectation){ .name = "rbx", .expect_const = true, .expect_width = 32, .expect_value = 0xffffffffU }),
			"SDIV(7, 0) == -1");
		mu_assert_true(run_single_effect_check_x86_64(
				       SETG("rbx", SDIV(U32((ut32)-7), U32(0))), dom,
				       check_global_width, &(GlobalWidthExpectation){ .name = "rbx", .expect_const = true, .expect_width = 32, .expect_value = 1 }),
			"SDIV(-7, 0) == 1");
		mu_assert_true(run_single_effect_check_x86_64(
				       SETG("rbx", SMOD(U32(7), U32(0))), dom,
				       check_global_width, &(GlobalWidthExpectation){ .name = "rbx", .expect_const = true, .expect_width = 32, .expect_value = 7 }),
			"SMOD(7, 0) == 7");
		mu_assert_true(run_single_effect_check_x86_64(
				       SETG("rbx", SMOD(U32((ut32)-7), U32(0))), dom,
				       check_global_width, &(GlobalWidthExpectation){ .name = "rbx", .expect_const = true, .expect_width = 32, .expect_value = (ut32)-7 }),
			"SMOD(-7, 0) == -7");
		mu_assert_true(run_single_effect_check_x86_64(
				       SETG("rbx", SDIV(U32(0x80000000U), U32(0xffffffffU))), dom,
				       check_global_width, &(GlobalWidthExpectation){ .name = "rbx", .expect_const = true, .expect_width = 32, .expect_value = 0x80000000U }),
			"SDIV(INT32_MIN, -1) == INT32_MIN");
		mu_assert_true(run_single_effect_check_x86_64(
				       SETG("rbx", SMOD(U32(0x80000000U), U32(0xffffffffU))), dom,
				       check_global_width, &(GlobalWidthExpectation){ .name = "rbx", .expect_const = true, .expect_width = 32, .expect_value = 0 }),
			"SMOD(INT32_MIN, -1) == 0");

		/* Non-constant operand produces TOP */
		mu_assert_true(run_single_effect_check_x86_64(
				       SETG("rbx", SDIV(VARG("rax"), U64(2))), dom,
				       check_global_width, &(GlobalWidthExpectation){ .name = "rbx", .expect_const = false }),
			"SDIV(TOP, 2) is non-const");
	}
	mu_end;
}

static bool test_absint_algebraic_identities(void) {
	/* LOCAL variable x ^ x == 0 and x - x == 0 preserve exact local bit width */
	mu_assert_true(run_single_effect_check_x86_64(
			       SEQ2(SETL("t", VARG("rax")), SETG("rbx", LOGXOR(VARL("t"), VARL("t")))),
			       RZ_ABSINT_VALUE_DOMAIN_KNOWN_BITS, check_global_width,
			       &(GlobalWidthExpectation){ .name = "rbx", .expect_const = true, .expect_width = 64, .expect_value = 0 }),
		"LOCAL 64-bit t ^ t == 0");
	mu_assert_true(run_single_effect_check_x86_64(
			       SEQ2(SETL("t", VARG("cwd")), SETG("cwd", SUB(VARL("t"), VARL("t")))),
			       RZ_ABSINT_VALUE_DOMAIN_KNOWN_BITS, check_global_width,
			       &(GlobalWidthExpectation){ .name = "cwd", .expect_const = true, .expect_width = 16, .expect_value = 0 }),
		"LOCAL 16-bit t - t == 0");

	/* Bitvector complement identities: x & ~x == 0, x | ~x == ~0, x ^ ~x == ~0 */
	mu_assert_true(run_single_effect_check_x86_64(
			       SETG("rbx", LOGAND(VARG("rax"), LOGNOT(VARG("rax")))),
			       RZ_ABSINT_VALUE_DOMAIN_KNOWN_BITS, check_global_width,
			       &(GlobalWidthExpectation){ .name = "rbx", .expect_const = true, .expect_width = 64, .expect_value = 0 }),
		"x & ~x == 0");
	mu_assert_true(run_single_effect_check_x86_64(
			       SETG("rbx", LOGAND(LOGNOT(VARG("rax")), VARG("rax"))),
			       RZ_ABSINT_VALUE_DOMAIN_KNOWN_BITS, check_global_width,
			       &(GlobalWidthExpectation){ .name = "rbx", .expect_const = true, .expect_width = 64, .expect_value = 0 }),
		"~x & x == 0");
	mu_assert_true(run_single_effect_check_x86_64(
			       SETG("rbx", LOGOR(VARG("rax"), LOGNOT(VARG("rax")))),
			       RZ_ABSINT_VALUE_DOMAIN_KNOWN_BITS, check_global_width,
			       &(GlobalWidthExpectation){ .name = "rbx", .expect_const = true, .expect_width = 64, .expect_value = UT64_MAX }),
		"x | ~x == ~0");
	mu_assert_true(run_single_effect_check_x86_64(
			       SETG("rbx", LOGOR(LOGNOT(VARG("rax")), VARG("rax"))),
			       RZ_ABSINT_VALUE_DOMAIN_KNOWN_BITS, check_global_width,
			       &(GlobalWidthExpectation){ .name = "rbx", .expect_const = true, .expect_width = 64, .expect_value = UT64_MAX }),
		"~x | x == ~0");
	mu_assert_true(run_single_effect_check_x86_64(
			       SETG("rbx", LOGXOR(VARG("rax"), LOGNOT(VARG("rax")))),
			       RZ_ABSINT_VALUE_DOMAIN_KNOWN_BITS, check_global_width,
			       &(GlobalWidthExpectation){ .name = "rbx", .expect_const = true, .expect_width = 64, .expect_value = UT64_MAX }),
		"x ^ ~x == ~0");

	/* Boolean complement identities: b && !b == false, b || !b == true, b ^^ !b == true */
	mu_assert_true(run_single_effect_check_x86_64(
			       SETG("rbx", ITE(AND(VARG("zf"), INV(VARG("zf"))), U64(1), U64(2))),
			       RZ_ABSINT_VALUE_DOMAIN_KNOWN_BITS, check_global_width,
			       &(GlobalWidthExpectation){ .name = "rbx", .expect_const = true, .expect_width = 64, .expect_value = 2 }),
		"b && !b == false");
	mu_assert_true(run_single_effect_check_x86_64(
			       SETG("rbx", ITE(OR(INV(VARG("zf")), VARG("zf")), U64(1), U64(2))),
			       RZ_ABSINT_VALUE_DOMAIN_KNOWN_BITS, check_global_width,
			       &(GlobalWidthExpectation){ .name = "rbx", .expect_const = true, .expect_width = 64, .expect_value = 1 }),
		"!b || b == true");
	mu_assert_true(run_single_effect_check_x86_64(
			       SETG("rbx", ITE(XOR(VARG("zf"), INV(VARG("zf"))), U64(1), U64(2))),
			       RZ_ABSINT_VALUE_DOMAIN_KNOWN_BITS, check_global_width,
			       &(GlobalWidthExpectation){ .name = "rbx", .expect_const = true, .expect_width = 64, .expect_value = 1 }),
		"b ^^ !b == true");

	/* Consecutive multiplication evenness: x * (x +/- 1) has bit 0 known zero */
	mu_assert_true(run_single_effect_check_x86_64(
			       SETG("rbx", LOGAND(MUL(VARG("rax"), ADD(VARG("rax"), U64(1))), U64(1))),
			       RZ_ABSINT_VALUE_DOMAIN_KNOWN_BITS, check_global_width,
			       &(GlobalWidthExpectation){ .name = "rbx", .expect_const = true, .expect_width = 64, .expect_value = 0 }),
		"(x * (x + 1)) & 1 == 0");
	mu_assert_true(run_single_effect_check_x86_64(
			       SETG("rbx", LOGAND(MUL(SUB(VARG("rax"), U64(1)), VARG("rax")), U64(1))),
			       RZ_ABSINT_VALUE_DOMAIN_KNOWN_BITS, check_global_width,
			       &(GlobalWidthExpectation){ .name = "rbx", .expect_const = true, .expect_width = 64, .expect_value = 0 }),
		"((x - 1) * x) & 1 == 0");
	mu_assert_true(run_single_effect_check_x86_64(
			       SETG("rbx", LOGAND(MUL(VARG("rax"), ADD(VARG("rax"), U64(UT64_MAX))), U64(1))),
			       RZ_ABSINT_VALUE_DOMAIN_KNOWN_BITS, check_global_width,
			       &(GlobalWidthExpectation){ .name = "rbx", .expect_const = true, .expect_width = 64, .expect_value = 0 }),
		"(x * (x + -1)) & 1 == 0");

	/* Negative test: x * (x + 2) is NOT always even (3 * 5 == 15) */
	mu_assert_true(run_single_effect_check_x86_64(
			       SETG("rbx", LOGAND(MUL(VARG("rax"), ADD(VARG("rax"), U64(2))), U64(1))),
			       RZ_ABSINT_VALUE_DOMAIN_KNOWN_BITS, check_global_width,
			       &(GlobalWidthExpectation){ .name = "rbx", .expect_const = false }),
		"(x * (x + 2)) & 1 must stay non-const");
	mu_end;
}

#include <rz_il/rz_il_opbuilder_end.h>
#include <rz_core.h>

static bool test_absint_core_domain_and_comments(void) {
	/* 1. RzCore inquiry.domain=known_bits prunes dead opaque branch */
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	RzCoreFile *cf = rz_core_file_open(core, "malloc://0x100", RZ_PERM_RWX, 0x1000);
	mu_assert_notnull(cf, "open malloc://0x100");
	rz_io_map_add(core->io, cf->fd, RZ_PERM_RWX, 0, 0x1000, 0x100);
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);
	mu_assert_true(rz_config_set_string(core->config, "inquiry.domain", "known_bits"), "set inquiry.domain=known_bits");
	mu_assert_streq(rz_config_get_string(core->config, "inquiry.domain"), "known_bits", "inquiry.domain is known_bits");
	mu_assert_false(rz_config_set_string(core->config, "inquiry.domain", "invalid_domain"), "reject invalid inquiry.domain");
	mu_assert_true(rz_config_set_bool(core->config, "inquiry.comment", true), "set inquiry.comment=true");

	/* and eax, 1; cmp eax, 2; je 0x1020; xor ebx, ebx; ret */
	const ut8 opaque_code[] = { 0x83, 0xe0, 0x01, 0x83, 0xf8, 0x02, 0x74, 0x18, 0x31, 0xdb, 0xc3 };
	mu_assert_true(rz_io_write_at(core->io, 0x1000, opaque_code, sizeof(opaque_code)), "write code");
	mu_assert_true(rz_core_inquiry_analyze_at(core, 0x1000), "rz_core_inquiry_analyze_at ok");

	RzAnalysisFunction *fcn = rz_analysis_get_function_at(core->analysis, 0x1000);
	mu_assert_notnull(fcn, "core inquiry created function");
	mu_assert_null(rz_analysis_get_block_at(core->analysis, 0x1020), "core known_bits pruned dead block 0x1020");
	rz_core_free(core);

	/* 2. Invalid val_domain rejected cleanly by builtin lookup and rz_absint_driver_run */
	mu_assert_null(rz_absint_builtin_value_domain((RzAbsIntBuiltinValueDomain)999), "invalid domain returns NULL");
	RzAnalysis *a = rz_analysis_new(NULL);
	rz_analysis_use(a, "x86");
	rz_analysis_set_bits(a, 64);
	RzIO *io = rz_io_new();
	io->va = 1;
	rz_io_open_at(io, "hex://c3", RZ_PERM_RX, 0644, 0x1000, NULL);
	RzInterrupt *intr = rz_interrupt_new();
	RzSetU *entries = rz_set_u_new();
	rz_set_u_add(entries, 0x1000);
	RzAbsIntDriverConfig bad_cfg = {
		.intr = intr,
		.analysis = a,
		.io = io,
		.fcn_entry_points = entries,
		.dimens = RZ_ABSINT_RESULT_DIMEN_BASE,
		.trace_opts = RZ_ABSINT_TRACE_NONE,
		.val_domain = (RzAbsIntBuiltinValueDomain)999,
		.n_threads = 1
	};
	mu_assert_false(rz_absint_driver_run(&bad_cfg), "driver rejects invalid val_domain");
	rz_set_u_free(entries);
	rz_interrupt_free(intr);
	rz_io_free(io);
	rz_analysis_free(a);

	/* 3. RZ_ABSINT_RESULT_DIMEN_COMMENTS & kb_val_as_str formatting */
	const char *cmt_hex = "hex://83e00131dbc3"; // 0x1000: and eax, 1; 0x1003: xor ebx, ebx; 0x1005: ret
	TestInterp *interp = interp_new_with_domain("x86", 64, 0x1000, cmt_hex, RZ_ABSINT_VALUE_DOMAIN_KNOWN_BITS);
	mu_assert_notnull(interp, "init comments interp");
	RzAbsIntResult *res = NULL;
	RzAbsIntResultCode code = rz_absint_run(interp->inst, 0x1000, RZ_ABSINT_RESULT_DIMEN_COMMENTS, &res);
	mu_assert_eq(code, RZ_ABSINT_RESULT_OK, "comments run ok");
	mu_assert_notnull(res, "res");
	mu_assert_notnull(res->comments, "comments table");

	const char *c0 = ht_up_find(res->comments, 0x1000, NULL);
	const char *c1 = ht_up_find(res->comments, 0x1003, NULL);
	const char *c2 = ht_up_find(res->comments, 0x1005, NULL);
	mu_assert_notnull(c0, "comment at 0x1000");
	mu_assert_notnull(c1, "comment at 0x1003");
	mu_assert_notnull(c2, "comment at 0x1005");
	mu_assert("entry comment shows TOP", strstr(c0, RZ_ABSINT_STR_TOP) != NULL);
	mu_assert("post-and comment formats known-bits", strstr(c1, "kb(") != NULL);
	mu_assert("post-xor comment formats constant 0x0", strstr(c2, "0x0") != NULL);

	const RzAbsIntValueDomain *kb_dom = rz_absint_builtin_value_domain(RZ_ABSINT_VALUE_DOMAIN_KNOWN_BITS);
	RzAbsIntVal *vtop = kb_dom->val_new_top_sized(64);
	RzStrBuf sb;
	rz_strbuf_init(&sb);
	mu_assert_true(kb_dom->val_as_str(vtop, &sb), "kb_val_as_str TOP ok");
	mu_assert_streq(rz_strbuf_get(&sb), RZ_ABSINT_STR_TOP, "kb_val_as_str TOP string");
	rz_strbuf_fini(&sb);
	kb_dom->val_free(vtop);

	rz_absint_result_free(interp->inst, res);
	interp_free(interp);
	mu_end;
}

bool all_tests() {
	mu_run_test(test_absint_known_bits_domain);
	mu_run_test(test_absint_known_bits_64bit_opaque_and_non_opaque);
	mu_run_test(test_absint_same_var_cast_fill_and_width);
	mu_run_test(test_absint_known_bits_loop_widening);
	mu_run_test(test_absint_known_bits_sized_top);
	mu_run_test(test_absint_sdiv_smod);
	mu_run_test(test_absint_algebraic_identities);
	mu_run_test(test_absint_core_domain_and_comments);
	mu_run_test(test_absint_block_resolve_bounds_single);
	mu_run_test(test_absint_block_resolve_bounds_prepend, false, false);
	mu_run_test(test_absint_block_resolve_bounds_prepend, false, true);
	mu_run_test(test_absint_block_resolve_bounds_prepend, true, false);
	mu_run_test(test_absint_block_resolve_bounds_prepend, true, true);
	mu_run_test(test_absint_block_resolve_bounds_split, false, false);
	mu_run_test(test_absint_block_resolve_bounds_split, false, true);
	mu_run_test(test_absint_block_resolve_bounds_split, true, false);
	mu_run_test(test_absint_block_resolve_bounds_split, true, true);
	mu_run_test(test_absint_cfg_single_block);
	mu_run_test(test_absint_cfg_direct_jmp);
	mu_run_test(test_absint_cfg_branch);
	mu_run_test(test_absint_cfg_branch_join);
	mu_run_test(test_absint_cfg_multi_entry_fallthrough_jmp, false);
	mu_run_test(test_absint_cfg_multi_entry_fallthrough_jmp, true);
	mu_run_test(test_absint_cfg_multi_entry_fallthrough_jmp_before);
	mu_run_test(test_absint_cfg_multi_entry_fallthrough_jmp_inside_self);
	mu_run_test(test_absint_cfg_multi_entry_fallthrough_jmp_inside_other);
	mu_run_test(test_absint_cfg_call_link_register);
	mu_run_test(test_absint_cfg_call_multi_insn);
	mu_run_test(test_absint_cfg_call_ret_in_memory);
	mu_run_test(test_absint_cfg_merge_multiple_consecutive);
	mu_run_test(test_absint_xrefs);
	mu_run_test(test_absint_repeat_unknown);
	mu_run_test(test_absint_repeat_known);
	mu_run_test(test_absint_comments);
	mu_run_test(test_absint_ite_top_cond_identical_arms);
	mu_run_test(test_absint_ite_top_cond_equal_valued_arms);
	mu_run_test(test_absint_ite_top_cond_different_arms);
	mu_run_test(test_absint_ite_const_cond);
	mu_run_test(test_absint_let_nested_distinct);
	mu_run_test(test_absint_let_shadow_restored_after_body);
	mu_run_test(test_absint_let_shadow_in_bound_exp);
	mu_run_test(test_absint_let_shadow_three_levels);
	mu_run_test(test_absint_let_shadow_different_width);
	mu_run_test(test_absint_let_ite_top_cond_no_leak_between_arms_top);
	mu_run_test(test_absint_let_ite_top_cond_no_leak_between_arms_const);
	mu_run_test(test_absint_let_ite_top_cond_same_name_in_arms);
	mu_run_test(test_absint_state_copy);
	mu_run_test(test_absint_state_pool_reuse);
	mu_run_test(test_absint_driver, 1);
	mu_run_test(test_absint_driver, 8);
	return tests_passed != tests_run;
}

mu_main(all_tests)
