// SPDX-FileCopyrightText: 2026 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

#include "../../librz/inquiry/absint/absint_priv.h"

#include "minunit.h"

typedef struct test_absint_t {
	RzAnalysis *analysis;
	RzIO *io;
	RzILCache *il_cache;
	RzAbsIntInstance *inst;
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

#define TEST_ABSINT_BASE_ADDR       0x10000ULL
#define TEST_ABSINT_STACK_BASE      RZ_ABSINT_DEFAULT_STACK_BASE
#define TEST_ABSINT_STACK_FRAME_SZ  0x20ULL
#define TEST_ABSINT_STACK_SLOT_OFF  0x08ULL
#define TEST_ABSINT_WRITABLE_BASE   0x20000ULL
#define TEST_ABSINT_WRITABLE_SLOT_A 0x20008ULL
#define TEST_ABSINT_WRITABLE_SLOT_B 0x20010ULL
#define TEST_ABSINT_WRITABLE_SLOT_C 0x20018ULL
#define TEST_ABSINT_RO_BASE         0x30000ULL
#define TEST_ABSINT_RO_SIZE         0x10ULL
#define TEST_ABSINT_RO_MAGIC        0xdeadbeefULL
#define TEST_ABSINT_VAL_A           0x42ULL
#define TEST_ABSINT_VAL_B           0x1122334455667788ULL
#define TEST_ABSINT_VAL_C           0x99ULL
#define TEST_ABSINT_VAL_D           0x77ULL
#define TEST_ABSINT_VAL_BYTE        0xaaU
#define TEST_ABSINT_BITS_8          8U
#define TEST_ABSINT_BITS_32         32U
#define TEST_ABSINT_BITS_64         64U
#define TEST_ABSINT_BYTES_8         8U
#define TEST_ABSINT_INSN_SZ         4ULL
#define TEST_ABSINT_CAP_EXTRA       8U
#define TEST_ABSINT_STRIDE_8        8ULL

static bool absint_val_is_u64(const RzAbsIntInstance *inst, const RzAbsIntVal *val, ut64 expected) {
	if (!val) {
		return false;
	}
	RzBitVector bv;
	rz_bv_init(&bv, TEST_ABSINT_BITS_64);
	bool ok = val_domain(inst)->to_concrete_const(val, &bv) &&
		rz_bv_len(&bv) <= TEST_ABSINT_BITS_64 &&
		rz_bv_to_ut64(&bv) == expected;
	rz_bv_fini(&bv);
	return ok;
}

static bool slice_has_insn(const RzAbsIntSlice *slice, ut64 addr) {
	return rz_vector_contains((RzVector *)&slice->insns, &addr);
}

static bool slice_has_var_edge(const RzAbsIntSlice *slice, ut64 def_addr, ut64 use_addr, const char *var_name) {
	ut64 hash = rz_il_var_name_hash(var_name);
	RzAbsIntSliceEdge *edge;
	rz_vector_foreach ((RzVector *)&slice->edges, edge) {
		if (edge->def_addr == def_addr && edge->use_addr == use_addr &&
			edge->loc.kind == RZ_ABSINT_SLICE_LOC_VAR && edge->loc.var.hash == hash) {
			return true;
		}
	}
	return false;
}

static bool slice_has_mem_edge(const RzAbsIntSlice *slice, ut64 def_addr, ut64 use_addr, ut64 mem_addr, ut32 mem_size) {
	RzAbsIntSliceEdge *edge;
	rz_vector_foreach ((RzVector *)&slice->edges, edge) {
		if (edge->def_addr == def_addr && edge->use_addr == use_addr &&
			edge->loc.kind == RZ_ABSINT_SLICE_LOC_MEM &&
			edge->loc.mem.addr == mem_addr && edge->loc.mem.size == mem_size) {
			return true;
		}
	}
	return false;
}

static RzAbsIntIOReadResult io_read_ro_magic(RzAbsIntIOReadRequest *req, void *user) {
	(void)user;
	if (req->mem_idx == 0 && rz_bv_to_ut64(req->addr) == TEST_ABSINT_RO_BASE) {
		rz_bv_set_from_ut64(req->ld_data, TEST_ABSINT_RO_MAGIC);
		return RZ_ABSINT_IO_READ_RESULT_OK;
	}
	return RZ_ABSINT_IO_READ_RESULT_TOP;
}

static TestInterp *interp_new_with_policy(const char *arch, int bits, ut64 baddr, const char *url,
	const RzAbsIntMemPolicy *policy,
	RzAbsIntIOReadResult (*io_read_cb)(RzAbsIntIOReadRequest *, void *)) {
	TestInterp *interp = RZ_NEW0(TestInterp);
	interp->analysis = rz_analysis_new(NULL);
	rz_analysis_use(interp->analysis, arch);
	rz_analysis_set_bits(interp->analysis, bits);
	interp->io = rz_io_new();
	interp->io->va = 1;
	interp->il_cache = rz_il_cache_new(interp->analysis, interp->io, RZ_IL_CACHE_CONFIG_NOP_UNLIFTED);
	RzAbsIntConfig config = {
		.val_domain = rz_absint_builtin_value_domain(RZ_ABSINT_VALUE_DOMAIN_CONST),
		.mem_policy = policy,
		.cb_user = interp,
		.io_read = io_read_cb ? io_read_cb : io_read,
		.lift_block = lift_block
	};
	interp->inst = rz_absint_instance_new(interp->analysis, &config);
	if (!rz_io_open_at(interp->io, url, RZ_PERM_RX, 0644, baddr, NULL)) {
		interp_free(interp);
		return NULL;
	}
	return interp;
}

/**
 * Stack-slot store -> load round-trip resolves an indirect branch whose target
 * was spilled to the stack and reloaded after clobbering the source register.
 */
bool test_absint_mem_stack_spill_reload_indirect_jmp(void) {
	const char *code_hex = "hex://" // clang-format off
		"ff8300d1"  // 0x00  sub   sp, sp, 0x20
		"c0000010"  // 0x04  adr   x0, 0x1001c
		"e08300f8"  // 0x08  stur  x0, [sp, 8]
		"000080d2"  // 0x0c  mov   x0, 0
		"e18340f8"  // 0x10  ldur  x1, [sp, 8]
		"20001fd6"  // 0x14  br    x1
		"1f2003d5"  // 0x18  nop
		"c0035fd6"; // 0x1c  ret
	// clang-format on

	// Without store tracking, br x1 cannot be resolved (only 1 block).
	RzAbsIntMemPolicy untracked = {
		.ro_mem = { .kind = RZ_ABSINT_MEM_RO_NONE },
		.tracked = false,
		.stack_base = 0
	};
	TestInterp *interp_off = interp_new_with_policy("arm", TEST_ABSINT_BITS_64, TEST_ABSINT_BASE_ADDR, code_hex, &untracked, NULL);
	mu_assert_notnull(interp_off, "init untracked");
	RzAbsIntResult *res_off = NULL;
	RzAbsIntResultCode code_off = rz_absint_run(interp_off->inst, TEST_ABSINT_BASE_ADDR, RZ_ABSINT_RESULT_DIMEN_BASE, &res_off);
	EXTRACT_RESULT(code_off, res_off, 1);
	ASSERT_BLOCK(0, TEST_ABSINT_BASE_ADDR, TEST_ABSINT_BASE_ADDR + 0x18, false, UT64_MAX);
	rz_absint_result_free(interp_off->inst, res_off);
	interp_free(interp_off);

	// With store tracking + stack_base, br x1 resolves to 0x1001c and xrefs do not include synthetic stack writes.
	RzAbsIntMemPolicy tracked = {
		.ro_mem = { .kind = RZ_ABSINT_MEM_RO_NONE },
		.tracked = true,
		.stack_base = TEST_ABSINT_STACK_BASE
	};
	TestInterp *interp_on = interp_new_with_policy("arm", TEST_ABSINT_BITS_64, TEST_ABSINT_BASE_ADDR, code_hex, &tracked, NULL);
	mu_assert_notnull(interp_on, "init tracked");
	RzAbsIntResult *res_on = NULL;
	RzAbsIntResultCode code_on = rz_absint_run(interp_on->inst, TEST_ABSINT_BASE_ADDR, RZ_ABSINT_RESULT_DIMEN_XREFS, &res_on);
	mu_assert_eq(code_on, RZ_ABSINT_RESULT_OK, "tracked result ok");
	mu_assert_notnull(res_on, "tracked result");
	RzAbsIntBlock *on_blocks[2] = { 0 };
	mu_assert_eq(do_extract_blocks(res_on, on_blocks, RZ_ARRAY_SIZE(on_blocks)), RZ_ARRAY_SIZE(on_blocks), "tracked block count");
	mu_assert_eq(block_start(on_blocks[0]), TEST_ABSINT_BASE_ADDR, "block 0 start");
	mu_assert_eq(block_end(on_blocks[0]), TEST_ABSINT_BASE_ADDR + 0x18, "block 0 end");
	mu_assert_eq(rz_vector_len(&on_blocks[0]->jump_targets), 1, "resolved indirect jump target count");
	mu_assert_eq(*(ut64 *)rz_vector_index_ptr(&on_blocks[0]->jump_targets, 0), TEST_ABSINT_BASE_ADDR + 0x1c, "resolved indirect jump target");
	mu_assert_eq(block_start(on_blocks[1]), TEST_ABSINT_BASE_ADDR + 0x1c, "block 1 start");
	// Only the CODE xref from br x1 -> 0x1001c; no bogus MEM_READ/MEM_WRITE xrefs into synthetic stack window.
	mu_assert_eq(rz_vector_len(&res_on->xrefs), 1, "no synthetic stack xrefs");
	RzAnalysisXRef *xref = rz_vector_index_ptr(&res_on->xrefs, 0);
	mu_assert_eq(xref->from, TEST_ABSINT_BASE_ADDR + 0x14, "code xref from");
	mu_assert_eq(xref->to, TEST_ABSINT_BASE_ADDR + 0x1c, "code xref to");
	mu_assert_eq(xref->type, RZ_ANALYSIS_XREF_TYPE_CODE, "code xref type");

	// Verify the stack slot persists in block 1 entry state.
	ut64 slot_addr = TEST_ABSINT_STACK_BASE - TEST_ABSINT_STACK_FRAME_SZ + TEST_ABSINT_STACK_SLOT_OFF;
	ut32 slot_bits = 0;
	const RzAbsIntVal *slot_val = rz_absint_state_mem_get(on_blocks[1]->entry_state, slot_addr, &slot_bits);
	mu_assert_eq(slot_bits, TEST_ABSINT_BITS_64, "slot width");
	mu_assert_true(absint_val_is_u64(interp_on->inst, slot_val, TEST_ABSINT_BASE_ADDR + 0x1c), "slot value");

	rz_absint_result_free(interp_on->inst, res_on);
	interp_free(interp_on);
	mu_end;
}

/**
 * CFG diamond branch join over stack/memory slots:
 * - Matching constant values in both arms are preserved.
 * - Different constant values in the two arms widen to top.
 * - A slot written in only one arm widens to top.
 * - A slot written before the branch and untouched in both arms is preserved.
 * - A slot written with mismatched widths widens to top.
 */
bool test_absint_mem_branch_join(void) {
	RzAbsIntMemPolicy policy = {
		.ro_mem = { .kind = RZ_ABSINT_MEM_RO_NONE },
		.tracked = true,
		.stack_base = 0
	};
	TestInterp *interp = interp_new_with_policy("arm", TEST_ABSINT_BITS_64, TEST_ABSINT_BASE_ADDR, "hex://1f2003d5", &policy, NULL);
	mu_assert_notnull(interp, "init");

	ut64 slot_same = TEST_ABSINT_WRITABLE_BASE + 0x00;
	ut64 slot_diff = TEST_ABSINT_WRITABLE_BASE + 0x08;
	ut64 slot_one = TEST_ABSINT_WRITABLE_BASE + 0x10;
	ut64 slot_pre = TEST_ABSINT_WRITABLE_BASE + 0x18;
	ut64 slot_width = TEST_ABSINT_WRITABLE_BASE + 0x20;

	RzILOpEffect *true_arm = SEQ4(
		STOREW(U64(slot_same), U64(TEST_ABSINT_VAL_A)),
		STOREW(U64(slot_diff), U64(TEST_ABSINT_VAL_A)),
		STOREW(U64(slot_one), U64(TEST_ABSINT_VAL_C)),
		STOREW(U64(slot_width), U64(TEST_ABSINT_VAL_D)));
	RzILOpEffect *false_arm = SEQ3(
		STOREW(U64(slot_same), U64(TEST_ABSINT_VAL_A)),
		STOREW(U64(slot_diff), U64(TEST_ABSINT_VAL_C)),
		STOREW(U64(slot_width), U32((ut32)TEST_ABSINT_VAL_D)));

	RzILOpEffect *eff = SEQ2(
		STOREW(U64(slot_pre), U64(TEST_ABSINT_VAL_D)),
		BRANCH(IS_ZERO(VARG("x0")), true_arm, false_arm));

	RzILCacheInsnPkt pkt = { .effect = eff, .insn_pkt_size = TEST_ABSINT_INSN_SZ };
	RzILCacheBlock block = { .il_ops = rz_pvector_new(NULL), .size = TEST_ABSINT_INSN_SZ, .addr = TEST_ABSINT_BASE_ADDR };
	rz_pvector_push(block.il_ops, &pkt);
	interp->handmade = &block;

	RzAbsIntResult *res = NULL;
	RzAbsIntResultCode code = rz_absint_run(interp->inst, TEST_ABSINT_BASE_ADDR, RZ_ABSINT_RESULT_DIMEN_BASE, &res);
	mu_assert_eq(code, RZ_ABSINT_RESULT_OK, "result ok");
	RzAbsIntBlock *after = rz_interval_tree_at(&res->blocks, TEST_ABSINT_BASE_ADDR + TEST_ABSINT_INSN_SZ);
	mu_assert_notnull(after, "post-branch fallthrough state");

	ut32 bits = 0;
	mu_assert_true(absint_val_is_u64(interp->inst, rz_absint_state_mem_get(after->entry_state, slot_same, &bits), TEST_ABSINT_VAL_A), "matching slot preserved");
	mu_assert_eq(bits, TEST_ABSINT_BITS_64, "matching slot width");
	mu_assert_true(absint_val_is_u64(interp->inst, rz_absint_state_mem_get(after->entry_state, slot_pre, NULL), TEST_ABSINT_VAL_D), "pre-branch slot preserved");
	mu_assert_null(rz_absint_state_mem_get(after->entry_state, slot_diff, NULL), "differing slot widened to top");
	mu_assert_null(rz_absint_state_mem_get(after->entry_state, slot_one, NULL), "single-branch slot widened to top");
	mu_assert_null(rz_absint_state_mem_get(after->entry_state, slot_width, NULL), "mismatched-width slot widened to top");

	rz_absint_result_free(interp->inst, res);
	rz_pvector_free(block.il_ops);
	rz_il_op_effect_free(eff);
	interp_free(interp);
	mu_end;
}

/**
 * Unknown-address store soundly invalidates all tracked writable slots while
 * leaving #7300 read-only memory ranges untouched.
 */
bool test_absint_mem_unknown_store_preserves_ro(void) {
	RzAbsIntMemPolicy policy = {
		.ro_mem = { .kind = RZ_ABSINT_MEM_RO_NONE },
		.tracked = true,
		.stack_base = 0
	};
	RzVector /*<RzInterval>*/ *ro_ranges = rz_vector_new(sizeof(RzInterval), NULL, NULL);
	RzInterval ro_itv = { .addr = TEST_ABSINT_RO_BASE, .size = TEST_ABSINT_RO_SIZE };
	rz_vector_push(ro_ranges, &ro_itv);
	mu_assert_true(rz_sorted_merged_range_set_init(&policy.ro_mem.none.include, ro_ranges), "init ro range");

	TestInterp *interp = interp_new_with_policy("arm", TEST_ABSINT_BITS_64, TEST_ABSINT_BASE_ADDR, "hex://1f2003d5", &policy, io_read_ro_magic);
	mu_assert_notnull(interp, "init");

	RzILOpEffect *eff = SEQ5(
		STOREW(U64(TEST_ABSINT_WRITABLE_SLOT_A), U64(TEST_ABSINT_VAL_A)),
		SETG("x1", LOADW(TEST_ABSINT_BITS_64, U64(TEST_ABSINT_WRITABLE_SLOT_A))),
		STOREW(VARG("x7"), U64(TEST_ABSINT_VAL_C)),
		SETG("x2", LOADW(TEST_ABSINT_BITS_64, U64(TEST_ABSINT_WRITABLE_SLOT_A))),
		SETG("x3", LOADW(TEST_ABSINT_BITS_64, U64(TEST_ABSINT_RO_BASE))));

	RzILCacheInsnPkt pkt = { .effect = eff, .insn_pkt_size = TEST_ABSINT_INSN_SZ };
	RzILCacheBlock block = { .il_ops = rz_pvector_new(NULL), .size = TEST_ABSINT_INSN_SZ, .addr = TEST_ABSINT_BASE_ADDR };
	rz_pvector_push(block.il_ops, &pkt);
	interp->handmade = &block;

	RzAbsIntResult *res = NULL;
	RzAbsIntResultCode code = rz_absint_run(interp->inst, TEST_ABSINT_BASE_ADDR, RZ_ABSINT_RESULT_DIMEN_BASE, &res);
	mu_assert_eq(code, RZ_ABSINT_RESULT_OK, "result ok");
	RzAbsIntBlock *after = rz_interval_tree_at(&res->blocks, TEST_ABSINT_BASE_ADDR + TEST_ABSINT_INSN_SZ);
	mu_assert_notnull(after, "post-effect state");

	RzAbsIntVal *x1 = ht_up_find(after->entry_state->globals, rz_il_var_name_hash("x1"), NULL);
	RzAbsIntVal *x2 = ht_up_find(after->entry_state->globals, rz_il_var_name_hash("x2"), NULL);
	RzAbsIntVal *x3 = ht_up_find(after->entry_state->globals, rz_il_var_name_hash("x3"), NULL);
	mu_assert_true(absint_val_is_u64(interp->inst, x1, TEST_ABSINT_VAL_A), "load before unknown store sees stored value");
	mu_assert_true(val_domain(interp->inst)->is_top(x2), "load after unknown store invalidated to top");
	mu_assert_true(absint_val_is_u64(interp->inst, x3, TEST_ABSINT_RO_MAGIC), "RO memory unaffected by unknown store");

	rz_absint_result_free(interp->inst, res);
	rz_pvector_free(block.il_ops);
	rz_il_op_effect_free(eff);
	interp_free(interp);
	rz_absint_mem_policy_fini(&policy);
	mu_end;
}

/**
 * Overlapping stores, known-width TOP stores preserving neighbors, unknown-count
 * REPEAT invalidation, slot budget cap, and state clone/eq/str.
 */
bool test_absint_mem_overlap_cap_repeat_and_state_eq(void) {
	RzAbsIntMemPolicy policy = {
		.ro_mem = { .kind = RZ_ABSINT_MEM_RO_NONE },
		.tracked = true,
		.stack_base = 0
	};
	TestInterp *interp = interp_new_with_policy("arm", TEST_ABSINT_BITS_64, TEST_ABSINT_BASE_ADDR, "hex://1f2003d5", &policy, NULL);
	mu_assert_notnull(interp, "init");

	// 1. Overlapping byte store invalidates 64-bit slot; known-width TOP stores (VAR, CAST, LOAD, LOADW, ADD, ITE) preserve neighbor C.
	RzILOpEffect *eff = SEQ6(
		STOREW(U64(TEST_ABSINT_WRITABLE_SLOT_A), U64(TEST_ABSINT_VAL_B)),
		STORE(U64(TEST_ABSINT_WRITABLE_SLOT_A + TEST_ABSINT_INSN_SZ), U8(TEST_ABSINT_VAL_BYTE)),
		STOREW(U64(TEST_ABSINT_WRITABLE_SLOT_B), U64(TEST_ABSINT_VAL_A)),
		STOREW(U64(TEST_ABSINT_WRITABLE_SLOT_C), U64(TEST_ABSINT_VAL_D)),
		SEQ5(
			STOREW(U64(TEST_ABSINT_WRITABLE_SLOT_B), VARG("x7")),
			STOREW(U64(TEST_ABSINT_WRITABLE_SLOT_B), UNSIGNED(TEST_ABSINT_BITS_32, VARG("x7"))),
			STOREW(U64(TEST_ABSINT_WRITABLE_SLOT_B), LOAD(VARG("x7"))),
			STOREW(U64(TEST_ABSINT_WRITABLE_SLOT_B), LOADW(TEST_ABSINT_BITS_32, VARG("x7"))),
			STOREW(U64(TEST_ABSINT_WRITABLE_SLOT_B), ITE(IS_ZERO(VARG("x7")), ADD(VARG("x7"), U64(1)), U64(0)))),
		SETG("x4", LOAD(U64(TEST_ABSINT_WRITABLE_SLOT_A + TEST_ABSINT_INSN_SZ))));

	RzILCacheInsnPkt pkt = { .effect = eff, .insn_pkt_size = TEST_ABSINT_INSN_SZ };
	RzILCacheBlock block = { .il_ops = rz_pvector_new(NULL), .size = TEST_ABSINT_INSN_SZ, .addr = TEST_ABSINT_BASE_ADDR };
	rz_pvector_push(block.il_ops, &pkt);
	interp->handmade = &block;

	RzAbsIntResult *res = NULL;
	RzAbsIntResultCode code = rz_absint_run(interp->inst, TEST_ABSINT_BASE_ADDR, RZ_ABSINT_RESULT_DIMEN_BASE, &res);
	mu_assert_eq(code, RZ_ABSINT_RESULT_OK, "overlap run ok");
	RzAbsIntBlock *after = rz_interval_tree_at(&res->blocks, TEST_ABSINT_BASE_ADDR + TEST_ABSINT_INSN_SZ);
	mu_assert_notnull(after, "after state");
	mu_assert_null(rz_absint_state_mem_get(after->entry_state, TEST_ABSINT_WRITABLE_SLOT_A, NULL), "overlapped 64-bit slot invalidated");
	ut32 byte_bits = 0;
	mu_assert_true(absint_val_is_u64(interp->inst, rz_absint_state_mem_get(after->entry_state, TEST_ABSINT_WRITABLE_SLOT_A + TEST_ABSINT_INSN_SZ, &byte_bits), TEST_ABSINT_VAL_BYTE), "overlapping byte slot stored");
	mu_assert_eq(byte_bits, TEST_ABSINT_BITS_8, "byte slot width");
	mu_assert_null(rz_absint_state_mem_get(after->entry_state, TEST_ABSINT_WRITABLE_SLOT_B, NULL), "TOP-value store invalidated slot B");
	mu_assert_true(absint_val_is_u64(interp->inst, rz_absint_state_mem_get(after->entry_state, TEST_ABSINT_WRITABLE_SLOT_C, NULL), TEST_ABSINT_VAL_D), "neighbor slot C preserved");
	RzAbsIntVal *x4 = ht_up_find(after->entry_state->globals, rz_il_var_name_hash("x4"), NULL);
	mu_assert_true(absint_val_is_u64(interp->inst, x4, TEST_ABSINT_VAL_BYTE), "LOAD reads 8-bit tracked slot");

	// Verify clone, equality, and string formatting of memory slots.
	RzAbsIntBlock *entry_blk = rz_interval_tree_at(&res->blocks, TEST_ABSINT_BASE_ADDR);
	mu_assert_notnull(entry_blk, "entry block");
	RzAbsIntState *cloned = rz_absint_state_clone(interp->inst, after->entry_state);
	mu_assert_notnull(cloned, "clone state");
	mu_assert_true(rz_absint_state_eq(interp->inst, after->entry_state, cloned), "cloned state equals original");
	mu_assert_true(rz_absint_state_eq(interp->inst, entry_blk->entry_state, entry_blk->entry_state), "empty mem state equals itself");
	mu_assert_false(rz_absint_state_eq(interp->inst, after->entry_state, entry_blk->entry_state), "different states are not equal");
	// Check PC mismatch, pc_state mismatch, and same-size different-value memory mismatch.
	cloned->pc = TEST_ABSINT_BASE_ADDR;
	mu_assert_false(rz_absint_state_eq(interp->inst, after->entry_state, cloned), "pc mismatch");
	cloned->pc_state = RZ_ABSINT_PC_ANY;
	mu_assert_false(rz_absint_state_eq(interp->inst, after->entry_state, cloned), "pc_state mismatch");
	cloned->pc_state = after->entry_state->pc_state;
	cloned->pc = after->entry_state->pc;
	RzAbsIntMemSlot *slot_c = ht_up_find(cloned->mem, TEST_ABSINT_WRITABLE_SLOT_C, NULL);
	mu_assert_notnull(slot_c, "slot C present in clone");
	RzBitVector diff_bv;
	rz_bv_init(&diff_bv, TEST_ABSINT_BITS_64);
	rz_bv_set_from_ut64(&diff_bv, TEST_ABSINT_VAL_C);
	val_domain(interp->inst)->set_const_bv(slot_c->val, &diff_bv);
	mu_assert_false(rz_absint_state_eq(interp->inst, after->entry_state, cloned), "same-size different slot value");
	rz_bv_fini(&diff_bv);
	RzStrBuf sb;
	rz_strbuf_init(&sb);
	mu_assert_true(rz_absint_state_as_str(interp->inst, cloned, &sb), "state_as_str ok");
	mu_assert_notnull(strstr(rz_strbuf_get(&sb), "Memory"), "state_as_str prints Memory section");
	rz_strbuf_fini(&sb);
	rz_strbuf_init(&sb);
	mu_assert_true(rz_absint_state_as_str(interp->inst, entry_blk->entry_state, &sb), "empty mem state_as_str ok");
	mu_assert_null(strstr(rz_strbuf_get(&sb), "Memory"), "empty mem omits Memory section");
	rz_strbuf_fini(&sb);
	rz_absint_state_free(interp->inst, cloned);

	rz_absint_result_free(interp->inst, res);
	rz_il_op_effect_free(eff);

	// 2. Verify RZ_ABSINT_MEM_MAX_SLOTS cap drops excess writes soundly.
	RzILOpEffect *cap_eff = NOP();
	for (ut32 i = 0; i < RZ_ABSINT_MEM_MAX_SLOTS + TEST_ABSINT_CAP_EXTRA; i++) {
		RzILOpEffect *st = STOREW(U64(TEST_ABSINT_WRITABLE_BASE + (ut64)i * TEST_ABSINT_STRIDE_8), U64(TEST_ABSINT_VAL_A));
		cap_eff = SEQ2(cap_eff, st);
	}
	pkt.effect = cap_eff;
	res = NULL;
	code = rz_absint_run(interp->inst, TEST_ABSINT_BASE_ADDR, RZ_ABSINT_RESULT_DIMEN_BASE, &res);
	mu_assert_eq(code, RZ_ABSINT_RESULT_OK, "cap run ok");
	after = rz_interval_tree_at(&res->blocks, TEST_ABSINT_BASE_ADDR + TEST_ABSINT_INSN_SZ);
	mu_assert_notnull(after, "after cap");
	mu_assert_eq(ht_up_size(after->entry_state->mem), RZ_ABSINT_MEM_MAX_SLOTS, "memory capped at RZ_ABSINT_MEM_MAX_SLOTS");
	mu_assert_null(rz_absint_state_mem_get(after->entry_state, TEST_ABSINT_WRITABLE_BASE + (ut64)RZ_ABSINT_MEM_MAX_SLOTS * TEST_ABSINT_STRIDE_8, NULL), "excess slot dropped to top");
	rz_absint_result_free(interp->inst, res);
	rz_il_op_effect_free(cap_eff);

	// 3. Unknown-width TOP store (local var holding TOP) clears all tracked slots soundly.
	RzILOpEffect *unk_w_eff = SEQ3(
		STOREW(U64(TEST_ABSINT_WRITABLE_SLOT_A), U64(TEST_ABSINT_VAL_A)),
		SETL("unk", ITE(IS_ZERO(VARG("x0")), U64(TEST_ABSINT_VAL_A), U64(TEST_ABSINT_VAL_C))),
		STOREW(U64(TEST_ABSINT_WRITABLE_SLOT_B), VARL("unk")));
	pkt.effect = unk_w_eff;
	res = NULL;
	code = rz_absint_run(interp->inst, TEST_ABSINT_BASE_ADDR, RZ_ABSINT_RESULT_DIMEN_BASE, &res);
	mu_assert_eq(code, RZ_ABSINT_RESULT_OK, "unknown-width run ok");
	after = rz_interval_tree_at(&res->blocks, TEST_ABSINT_BASE_ADDR + TEST_ABSINT_INSN_SZ);
	mu_assert_notnull(after, "after unknown-width store");
	mu_assert_eq(ht_up_size(after->entry_state->mem), 0, "unknown-width TOP store clears mem");
	rz_absint_result_free(interp->inst, res);
	rz_il_op_effect_free(unk_w_eff);

	// 4. Unknown-count REPEAT with STOREW & SETG soundly clears tracked memory and records def-use.
	RzILOpEffect *rep_eff = SEQ3(
		STOREW(U64(TEST_ABSINT_WRITABLE_SLOT_A), U64(TEST_ABSINT_VAL_A)),
		REPEAT(NON_ZERO(VARG("x6")), SEQ2(SETG("x2", ADD(VARG("x2"), U64(1))), STOREW(VARG("x5"), U64(0)))),
		SETG("x1", LOADW(TEST_ABSINT_BITS_64, U64(TEST_ABSINT_WRITABLE_SLOT_A))));
	pkt.effect = rep_eff;
	res = NULL;
	code = rz_absint_run(interp->inst, TEST_ABSINT_BASE_ADDR, RZ_ABSINT_RESULT_DIMEN_DEFUSE, &res);
	mu_assert_eq(code, RZ_ABSINT_RESULT_OK, "repeat run ok");
	after = rz_interval_tree_at(&res->blocks, TEST_ABSINT_BASE_ADDR + TEST_ABSINT_INSN_SZ);
	mu_assert_notnull(after, "after repeat");
	RzAbsIntVal *x1 = ht_up_find(after->entry_state->globals, rz_il_var_name_hash("x1"), NULL);
	mu_assert_true(val_domain(interp->inst)->is_top(x1), "repeat with store invalidates tracked memory");
	rz_absint_result_free(interp->inst, res);
	rz_il_op_effect_free(rep_eff);
	rz_pvector_free(block.il_ops);
	interp_free(interp);
	mu_end;
}

/**
 * Multi-block backward and forward def-use slicing across diamond branches,
 * loop back-edges (cycle safety), stack-slot spill/reload chains, and call barriers.
 */
bool test_absint_slice_multi_block_loop_and_stack(void) {
	const char *code_hex = "hex://" // clang-format off
		"ff8300d1"  // 0x00  sub   sp, sp, 0x20
		"400880d2"  // 0x04  mov   x0, 0x42
		"251380d2"  // 0x08  mov   x5, 0x99      (unrelated)
		"e08300f8"  // 0x0c  stur  x0, [sp, 8]
		"89000054"  // 0x10  b.ls  0x10020
		"e18340f8"  // 0x14  ldur  x1, [sp, 8]
		"21040091"  // 0x18  add   x1, x1, 1
		"03000014"  // 0x1c  b     0x10028
		"e18340f8"  // 0x20  ldur  x1, [sp, 8]
		"21080091"  // 0x24  add   x1, x1, 2
		"210400f1"  // 0x28  subs  x1, x1, 1     (loop header)
		"e1ffff54"  // 0x2c  b.ne  0x10028
		"e20301aa"  // 0x30  mov   x2, x1
		"c0035fd6"; // 0x34  ret
	// clang-format on

	RzAbsIntMemPolicy policy = {
		.ro_mem = { .kind = RZ_ABSINT_MEM_RO_NONE },
		.tracked = true,
		.stack_base = TEST_ABSINT_STACK_BASE
	};
	TestInterp *interp = interp_new_with_policy("arm", TEST_ABSINT_BITS_64, TEST_ABSINT_BASE_ADDR, code_hex, &policy, NULL);
	mu_assert_notnull(interp, "init");

	// Without DIMEN_DEFUSE, slicing returns NULL.
	RzAbsIntResult *res_no_du = NULL;
	mu_assert_eq(rz_absint_run(interp->inst, TEST_ABSINT_BASE_ADDR, RZ_ABSINT_RESULT_DIMEN_BASE, &res_no_du), RZ_ABSINT_RESULT_OK, "run without defuse");
	RzAbsIntSliceLoc loc_x2 = rz_absint_slice_loc_var("x2");
	mu_assert_null(rz_absint_slice_backward(res_no_du, TEST_ABSINT_BASE_ADDR + 0x30, &loc_x2), "backward slice NULL without defuse");
	mu_assert_null(rz_absint_slice_forward(res_no_du, TEST_ABSINT_BASE_ADDR + 0x04, &loc_x2), "forward slice NULL without defuse");
	rz_absint_result_free(interp->inst, res_no_du);

	// Run with DIMEN_DEFUSE.
	RzAbsIntResult *res = NULL;
	mu_assert_eq(rz_absint_run(interp->inst, TEST_ABSINT_BASE_ADDR, RZ_ABSINT_RESULT_DIMEN_DEFUSE, &res), RZ_ABSINT_RESULT_OK, "run with defuse");
	mu_assert_notnull(res->defuse, "defuse table populated");

	ut64 slot_addr = TEST_ABSINT_STACK_BASE - TEST_ABSINT_STACK_FRAME_SZ + TEST_ABSINT_STACK_SLOT_OFF;

	// Backward slice from (0x10030 mov x2, x1, x2).
	RzAbsIntSlice *bwd = rz_absint_slice_backward(res, TEST_ABSINT_BASE_ADDR + 0x30, &loc_x2);
	mu_assert_notnull(bwd, "backward slice");
	mu_assert_false(bwd->truncated, "backward slice not truncated");
	mu_assert_true(slice_has_insn(bwd, TEST_ABSINT_BASE_ADDR + 0x00), "bwd has sub sp");
	mu_assert_true(slice_has_insn(bwd, TEST_ABSINT_BASE_ADDR + 0x04), "bwd has mov x0");
	mu_assert_false(slice_has_insn(bwd, TEST_ABSINT_BASE_ADDR + 0x08), "bwd excludes unrelated mov x5");
	mu_assert_true(slice_has_insn(bwd, TEST_ABSINT_BASE_ADDR + 0x0c), "bwd has stur");
	mu_assert_true(slice_has_insn(bwd, TEST_ABSINT_BASE_ADDR + 0x14), "bwd has left ldur");
	mu_assert_true(slice_has_insn(bwd, TEST_ABSINT_BASE_ADDR + 0x18), "bwd has left add");
	mu_assert_true(slice_has_insn(bwd, TEST_ABSINT_BASE_ADDR + 0x20), "bwd has right ldur");
	mu_assert_true(slice_has_insn(bwd, TEST_ABSINT_BASE_ADDR + 0x24), "bwd has right add");
	mu_assert_true(slice_has_insn(bwd, TEST_ABSINT_BASE_ADDR + 0x28), "bwd has loop subs");
	mu_assert_true(slice_has_insn(bwd, TEST_ABSINT_BASE_ADDR + 0x30), "bwd has seed mov x2");
	mu_assert_true(slice_has_mem_edge(bwd, TEST_ABSINT_BASE_ADDR + 0x0c, TEST_ABSINT_BASE_ADDR + 0x14, slot_addr, TEST_ABSINT_BYTES_8), "bwd mem edge left");
	mu_assert_true(slice_has_mem_edge(bwd, TEST_ABSINT_BASE_ADDR + 0x0c, TEST_ABSINT_BASE_ADDR + 0x20, slot_addr, TEST_ABSINT_BYTES_8), "bwd mem edge right");
	mu_assert_true(slice_has_var_edge(bwd, TEST_ABSINT_BASE_ADDR + 0x28, TEST_ABSINT_BASE_ADDR + 0x28, "x1"), "bwd loop-carried edge");
	rz_absint_slice_free(bwd);

	// Forward slice from (0x10004 mov x0, 0x42, x0).
	RzAbsIntSliceLoc loc_x0 = rz_absint_slice_loc_var("x0");
	RzAbsIntSlice *fwd = rz_absint_slice_forward(res, TEST_ABSINT_BASE_ADDR + 0x04, &loc_x0);
	mu_assert_notnull(fwd, "forward slice");
	mu_assert_false(fwd->truncated, "forward slice not truncated");
	mu_assert_false(slice_has_insn(fwd, TEST_ABSINT_BASE_ADDR + 0x08), "fwd excludes unrelated mov x5");
	mu_assert_true(slice_has_insn(fwd, TEST_ABSINT_BASE_ADDR + 0x0c), "fwd reaches stur");
	mu_assert_true(slice_has_insn(fwd, TEST_ABSINT_BASE_ADDR + 0x14), "fwd crosses stack slot left");
	mu_assert_true(slice_has_insn(fwd, TEST_ABSINT_BASE_ADDR + 0x20), "fwd crosses stack slot right");
	mu_assert_true(slice_has_insn(fwd, TEST_ABSINT_BASE_ADDR + 0x28), "fwd reaches loop subs");
	mu_assert_true(slice_has_insn(fwd, TEST_ABSINT_BASE_ADDR + 0x2c), "fwd reaches loop branch via flags");
	mu_assert_true(slice_has_insn(fwd, TEST_ABSINT_BASE_ADDR + 0x30), "fwd reaches mov x2, x1");
	mu_assert_true(slice_has_mem_edge(fwd, TEST_ABSINT_BASE_ADDR + 0x0c, TEST_ABSINT_BASE_ADDR + 0x14, slot_addr, TEST_ABSINT_BYTES_8), "fwd mem edge left");
	mu_assert_true(slice_has_var_edge(fwd, TEST_ABSINT_BASE_ADDR + 0x28, TEST_ABSINT_BASE_ADDR + 0x30, "x1"), "fwd loop-to-exit edge");
	rz_absint_slice_free(fwd);

	// Memory-location seed backward and forward slice on [sp+8] (size 0 = wildcard width).
	RzAbsIntSliceLoc loc_mem = rz_absint_slice_loc_mem(slot_addr, 0);
	RzAbsIntSlice *mem_bwd = rz_absint_slice_backward(res, TEST_ABSINT_BASE_ADDR + 0x14, &loc_mem);
	mu_assert_notnull(mem_bwd, "mem backward slice");
	mu_assert_true(slice_has_insn(mem_bwd, TEST_ABSINT_BASE_ADDR + 0x0c), "mem bwd reaches stur");
	mu_assert_true(slice_has_insn(mem_bwd, TEST_ABSINT_BASE_ADDR + 0x04), "mem bwd reaches mov x0");
	rz_absint_slice_free(mem_bwd);

	RzAbsIntSlice *mem_fwd = rz_absint_slice_forward(res, TEST_ABSINT_BASE_ADDR + 0x0c, &loc_mem);
	mu_assert_notnull(mem_fwd, "mem forward slice");
	mu_assert_true(slice_has_insn(mem_fwd, TEST_ABSINT_BASE_ADDR + 0x14), "mem fwd reaches left ldur");
	mu_assert_true(slice_has_insn(mem_fwd, TEST_ABSINT_BASE_ADDR + 0x20), "mem fwd reaches right ldur");
	rz_absint_slice_free(mem_fwd);

	// Forward slice seeding on an instruction that uses seed_loc (0x10018: add x1, x1, 1).
	RzAbsIntSliceLoc loc_x1_seed = rz_absint_slice_loc_var("x1");
	RzAbsIntSlice *use_fwd = rz_absint_slice_forward(res, TEST_ABSINT_BASE_ADDR + 0x18, &loc_x1_seed);
	mu_assert_notnull(use_fwd, "use-seeded forward slice");
	mu_assert_true(slice_has_insn(use_fwd, TEST_ABSINT_BASE_ADDR + 0x28), "use-seeded fwd reaches loop");
	rz_absint_slice_free(use_fwd);

	// Backward slice seeding on an instruction that does not define seed_loc (0x10034: ret, seed x2).
	RzAbsIntSlice *nondef_bwd = rz_absint_slice_backward(res, TEST_ABSINT_BASE_ADDR + 0x34, &loc_x2);
	mu_assert_notnull(nondef_bwd, "non-def backward slice");
	mu_assert_true(slice_has_insn(nondef_bwd, TEST_ABSINT_BASE_ADDR + 0x30), "non-def bwd reaches mov x2, x1");
	rz_absint_slice_free(nondef_bwd);

	// Invalid seed address returns NULL; rz_absint_slice_free(NULL) is a safe no-op.
	mu_assert_null(rz_absint_slice_backward(res, TEST_ABSINT_BASE_ADDR + 0x100, &loc_x2), "missing seed returns NULL");
	mu_assert_null(rz_absint_slice_forward(res, TEST_ABSINT_BASE_ADDR + 0x100, &loc_x0), "missing seed fwd returns NULL");
	rz_absint_slice_free(NULL);

	rz_absint_result_free(interp->inst, res);
	interp_free(interp);
	mu_end;
}

/**
 * Call instructions act as def-use barriers (matching eval_call), and
 * unknown-address stores act as conservative may-defs for memory slices.
 */
bool test_absint_slice_call_barrier_and_unknown_mem(void) {
	// 1. Call barrier: bl stops backward/forward propagation of clobbered registers.
	const char *call_hex = "hex://" // clang-format off
		"400880d2"  // 0x00  mov x0, 0x42
		"ff430094"  // 0x04  bl  0x11000
		"e10300aa"  // 0x08  mov x1, x0
		"c0035fd6"; // 0x0c  ret
	// clang-format on
	TestInterp *interp = interp_new("arm", TEST_ABSINT_BITS_64, TEST_ABSINT_BASE_ADDR, call_hex);
	mu_assert_notnull(interp, "init call test");
	RzAbsIntResult *res = NULL;
	mu_assert_eq(rz_absint_run(interp->inst, TEST_ABSINT_BASE_ADDR, RZ_ABSINT_RESULT_DIMEN_DEFUSE, &res), RZ_ABSINT_RESULT_OK, "run call");
	RzAbsIntSliceLoc loc_x1 = rz_absint_slice_loc_var("x1");
	RzAbsIntSlice *bwd = rz_absint_slice_backward(res, TEST_ABSINT_BASE_ADDR + 0x08, &loc_x1);
	mu_assert_notnull(bwd, "call bwd slice");
	mu_assert_false(slice_has_insn(bwd, TEST_ABSINT_BASE_ADDR + 0x00), "call barrier blocks pre-call mov x0");
	rz_absint_slice_free(bwd);

	RzAbsIntSliceLoc loc_x0 = rz_absint_slice_loc_var("x0");
	RzAbsIntSlice *fwd = rz_absint_slice_forward(res, TEST_ABSINT_BASE_ADDR + 0x00, &loc_x0);
	mu_assert_notnull(fwd, "call fwd slice");
	mu_assert_false(slice_has_insn(fwd, TEST_ABSINT_BASE_ADDR + 0x08), "call barrier blocks post-call mov x1, x0");
	rz_absint_slice_free(fwd);
	rz_absint_result_free(interp->inst, res);
	interp_free(interp);

	// 2. Unknown-address store is treated as a may-def (included without killing prior concrete store).
	RzAbsIntMemPolicy policy = {
		.ro_mem = { .kind = RZ_ABSINT_MEM_RO_NONE },
		.tracked = true,
		.stack_base = 0
	};
	TestInterp *interp2 = interp_new_with_policy("arm", TEST_ABSINT_BITS_64, TEST_ABSINT_BASE_ADDR, "hex://1f2003d51f2003d51f2003d51f2003d5", &policy, NULL);
	mu_assert_notnull(interp2, "init unknown mem slice");
	RzPVector /*<RzILCacheInsnPkt *>*/ *ops = rz_pvector_new(handmade_pkt_free);
	mu_assert_true(handmade_push(ops, STOREW(U64(TEST_ABSINT_WRITABLE_SLOT_A), U64(TEST_ABSINT_VAL_A))), "op0 concrete store");
	mu_assert_true(handmade_push(ops, STOREW(VARG("x7"), VARG("x8"))), "op1 unknown store");
	mu_assert_true(handmade_push(ops, SETG("x1", LOADW(TEST_ABSINT_BITS_64, U64(TEST_ABSINT_WRITABLE_SLOT_A)))), "op2 concrete load");
	mu_assert_true(handmade_push(ops, SETG("x2", LOADW(TEST_ABSINT_BITS_64, VARG("x9")))), "op3 unknown load");
	RzILCacheBlock hblock = { .il_ops = ops, .size = TEST_ABSINT_INSN_SZ * 4, .addr = TEST_ABSINT_BASE_ADDR };
	interp2->handmade = &hblock;

	res = NULL;
	mu_assert_eq(rz_absint_run(interp2->inst, TEST_ABSINT_BASE_ADDR, RZ_ABSINT_RESULT_DIMEN_DEFUSE, &res), RZ_ABSINT_RESULT_OK, "run unknown mem");
	bwd = rz_absint_slice_backward(res, TEST_ABSINT_BASE_ADDR + TEST_ABSINT_INSN_SZ * 2, &loc_x1);
	mu_assert_notnull(bwd, "unknown mem bwd");
	mu_assert_true(slice_has_insn(bwd, TEST_ABSINT_BASE_ADDR), "concrete store still reached through may-def");
	mu_assert_true(slice_has_insn(bwd, TEST_ABSINT_BASE_ADDR + TEST_ABSINT_INSN_SZ), "unknown store included as may-def");
	rz_absint_slice_free(bwd);

	RzAbsIntSliceLoc loc_mem = rz_absint_slice_loc_mem(TEST_ABSINT_WRITABLE_SLOT_A, TEST_ABSINT_BYTES_8);
	fwd = rz_absint_slice_forward(res, TEST_ABSINT_BASE_ADDR, &loc_mem);
	mu_assert_notnull(fwd, "unknown mem fwd");
	mu_assert_true(slice_has_insn(fwd, TEST_ABSINT_BASE_ADDR + TEST_ABSINT_INSN_SZ * 2), "fwd reaches concrete load");
	mu_assert_true(slice_has_insn(fwd, TEST_ABSINT_BASE_ADDR + TEST_ABSINT_INSN_SZ * 3), "fwd reaches unknown load");
	rz_absint_slice_free(fwd);

	rz_absint_result_free(interp2->inst, res);
	interp2->handmade = NULL;
	rz_pvector_free(ops);
	interp_free(interp2);
	mu_end;
}

static RzAbsIntIOReadResult io_read_always_magic(RzAbsIntIOReadRequest *req, void *user) {
	(void)user;
	if (req->mem_idx == 0) {
		rz_bv_set_from_ut64(req->ld_data, TEST_ABSINT_RO_MAGIC);
		return RZ_ABSINT_IO_READ_RESULT_OK;
	}
	return RZ_ABSINT_IO_READ_RESULT_TOP;
}

/**
 * Regression checks for:
 * 1. RO image ranges and tracked writable memory are strictly disjoint:
 *    joining c1 and c2 at a tracked address widens to TOP instead of falling
 *    back to stale io_read image bytes, and stores to RO ranges are ignored.
 * 2. REPEAT widening via set_written_vars_to_top() records upward-exposed
 *    global uses and uses_unknown_mem for slicing.
 * 3. Unknown-mem seed backward slice, call-seed forward barrier, and
 *    forward taint propagation across unknown-address stores.
 * 4. High-bit stack_base normalization in reset_state() and synthetic stack xref filter.
 */
bool test_absint_mem_ro_disjoint_and_slice_edge_cases(void) {
	// 1. Disjoint RO vs tracked writable memory (c1 join c2 -> TOP, never stale io_read).
	RzAbsIntMemPolicy policy = {
		.ro_mem = { .kind = RZ_ABSINT_MEM_RO_NONE },
		.tracked = true,
		.stack_base = 0
	};
	RzVector /*<RzInterval>*/ *ro_ranges = rz_vector_new(sizeof(RzInterval), NULL, NULL);
	RzInterval ro_itv = { .addr = TEST_ABSINT_RO_BASE, .size = TEST_ABSINT_RO_SIZE };
	rz_vector_push(ro_ranges, &ro_itv);
	mu_assert_true(rz_sorted_merged_range_set_init(&policy.ro_mem.none.include, ro_ranges), "init ro");

	TestInterp *interp = interp_new_with_policy("arm", TEST_ABSINT_BITS_64, TEST_ABSINT_BASE_ADDR, "hex://1f2003d5", &policy, io_read_always_magic);
	mu_assert_notnull(interp, "init disjoint test");

	RzILOpEffect *disjoint_eff = SEQ4(
		BRANCH(IS_ZERO(VARG("x0")),
			STOREW(U64(TEST_ABSINT_WRITABLE_SLOT_A), U64(TEST_ABSINT_VAL_A)),
			STOREW(U64(TEST_ABSINT_WRITABLE_SLOT_A), U64(TEST_ABSINT_VAL_C))),
		SETG("x1", LOADW(TEST_ABSINT_BITS_64, U64(TEST_ABSINT_WRITABLE_SLOT_A))),
		STOREW(U64(TEST_ABSINT_RO_BASE), U64(TEST_ABSINT_VAL_A)),
		SETG("x2", LOADW(TEST_ABSINT_BITS_64, U64(TEST_ABSINT_RO_BASE))));
	RzILCacheInsnPkt pkt = { .effect = disjoint_eff, .insn_pkt_size = TEST_ABSINT_INSN_SZ };
	RzILCacheBlock hblock = { .il_ops = rz_pvector_new(NULL), .size = TEST_ABSINT_INSN_SZ, .addr = TEST_ABSINT_BASE_ADDR };
	rz_pvector_push(hblock.il_ops, &pkt);
	interp->handmade = &hblock;

	RzAbsIntResult *res = NULL;
	mu_assert_eq(rz_absint_run(interp->inst, TEST_ABSINT_BASE_ADDR, RZ_ABSINT_RESULT_DIMEN_BASE, &res), RZ_ABSINT_RESULT_OK, "run disjoint");
	RzAbsIntBlock *after = rz_interval_tree_at(&res->blocks, TEST_ABSINT_BASE_ADDR + TEST_ABSINT_INSN_SZ);
	mu_assert_notnull(after, "after disjoint");
	RzAbsIntVal *x1 = ht_up_find(after->entry_state->globals, rz_il_var_name_hash("x1"), NULL);
	RzAbsIntVal *x2 = ht_up_find(after->entry_state->globals, rz_il_var_name_hash("x2"), NULL);
	mu_assert_true(val_domain(interp->inst)->is_top(x1), "widened writable slot returns TOP, not stale io_read");
	mu_assert_true(absint_val_is_u64(interp->inst, x2, TEST_ABSINT_RO_MAGIC), "RO range ignores store and reads image");
	mu_assert_null(rz_absint_state_mem_get(after->entry_state, TEST_ABSINT_RO_BASE, NULL), "RO store not inserted into state->mem");
	rz_absint_result_free(interp->inst, res);
	rz_pvector_free(hblock.il_ops);
	rz_il_op_effect_free(disjoint_eff);
	interp_free(interp);
	rz_absint_mem_policy_fini(&policy);

	// 2. REPEAT body upward-exposed uses and uses_unknown_mem recorded for slicing.
	RzAbsIntMemPolicy rep_policy = {
		.ro_mem = { .kind = RZ_ABSINT_MEM_RO_NONE },
		.tracked = true,
		.stack_base = 0
	};
	TestInterp *rep_interp = interp_new_with_policy("arm", TEST_ABSINT_BITS_64, TEST_ABSINT_BASE_ADDR, "hex://1f2003d51f2003d51f2003d5", &rep_policy, NULL);
	mu_assert_notnull(rep_interp, "init repeat defuse test");
	RzPVector *rep_ops = rz_pvector_new(handmade_pkt_free);
	mu_assert_true(handmade_push(rep_ops, SETG("x4", U64(TEST_ABSINT_VAL_A))), "op0 def x4");
	mu_assert_true(handmade_push(rep_ops,
			       REPEAT(NON_ZERO(VARG("x6")),
				       SETG("x2", ADD(VARG("x4"), LOADW(TEST_ABSINT_BITS_64, VARG("x5")))))),
		"op1 repeat using x4 and LOADW(x5)");
	mu_assert_true(handmade_push(rep_ops, SETG("x3", VARG("x2"))), "op2 use x2");
	RzILCacheBlock rep_block = { .il_ops = rep_ops, .size = TEST_ABSINT_INSN_SZ * 3, .addr = TEST_ABSINT_BASE_ADDR };
	rep_interp->handmade = &rep_block;

	res = NULL;
	mu_assert_eq(rz_absint_run(rep_interp->inst, TEST_ABSINT_BASE_ADDR, RZ_ABSINT_RESULT_DIMEN_DEFUSE, &res), RZ_ABSINT_RESULT_OK, "run repeat defuse");
	RzAbsIntSliceLoc loc_x3 = rz_absint_slice_loc_var("x3");
	RzAbsIntSlice *rep_bwd = rz_absint_slice_backward(res, TEST_ABSINT_BASE_ADDR + TEST_ABSINT_INSN_SZ * 2, &loc_x3);
	mu_assert_notnull(rep_bwd, "repeat backward slice");
	mu_assert_true(slice_has_insn(rep_bwd, TEST_ABSINT_BASE_ADDR), "repeat bwd reaches pre-repeat def of x4");
	mu_assert_true(slice_has_insn(rep_bwd, TEST_ABSINT_BASE_ADDR + TEST_ABSINT_INSN_SZ), "repeat bwd includes repeat insn");
	const RzAbsIntBlockDefUse *rep_bdu = ht_up_find(res->defuse, TEST_ABSINT_BASE_ADDR, NULL);
	mu_assert_notnull(rep_bdu, "repeat bdu");
	const RzAbsIntInsnDefUse *rep_insn = rz_vector_index_ptr((RzVector *)&rep_bdu->insns, 1);
	mu_assert_true(rep_insn->uses_unknown_mem, "repeat records uses_unknown_mem for LOADW");
	rz_absint_slice_free(rep_bwd);
	rz_absint_result_free(rep_interp->inst, res);
	rep_interp->handmade = NULL;
	rz_pvector_free(rep_ops);
	interp_free(rep_interp);

	// 3. Unknown-mem seed backward slice & forward propagation across unknown-address store + call-seed barrier.
	TestInterp *unk_interp = interp_new_with_policy("arm", TEST_ABSINT_BITS_64, TEST_ABSINT_BASE_ADDR, "hex://1f2003d51f2003d51f2003d51f2003d5", &rep_policy, NULL);
	mu_assert_notnull(unk_interp, "init unk slice test");
	RzPVector *unk_ops = rz_pvector_new(handmade_pkt_free);
	mu_assert_true(handmade_push(unk_ops, SETG("x8", U64(TEST_ABSINT_VAL_A))), "op0 def x8");
	mu_assert_true(handmade_push(unk_ops, STOREW(VARG("x7"), VARG("x8"))), "op1 unknown store");
	mu_assert_true(handmade_push(unk_ops, SETG("x1", LOADW(TEST_ABSINT_BITS_64, U64(TEST_ABSINT_WRITABLE_SLOT_A)))), "op2 concrete load");
	mu_assert_true(handmade_push(unk_ops, SETG("x2", VARG("x1"))), "op3 use x1");
	RzILCacheBlock unk_block = { .il_ops = unk_ops, .size = TEST_ABSINT_INSN_SZ * 4, .addr = TEST_ABSINT_BASE_ADDR };
	unk_interp->handmade = &unk_block;

	res = NULL;
	mu_assert_eq(rz_absint_run(unk_interp->inst, TEST_ABSINT_BASE_ADDR, RZ_ABSINT_RESULT_DIMEN_DEFUSE, &res), RZ_ABSINT_RESULT_OK, "run unk slice");
	RzAbsIntSliceLoc loc_mem = rz_absint_slice_loc_mem(TEST_ABSINT_WRITABLE_SLOT_A, TEST_ABSINT_BYTES_8);
	RzAbsIntSlice *unk_bwd = rz_absint_slice_backward(res, TEST_ABSINT_BASE_ADDR + TEST_ABSINT_INSN_SZ, &loc_mem);
	mu_assert_notnull(unk_bwd, "bwd seeded at unknown store");
	mu_assert_true(slice_has_insn(unk_bwd, TEST_ABSINT_BASE_ADDR), "bwd from unknown store reaches x8 def");
	rz_absint_slice_free(unk_bwd);

	RzAbsIntSliceLoc loc_x8 = rz_absint_slice_loc_var("x8");
	RzAbsIntSlice *unk_fwd = rz_absint_slice_forward(res, TEST_ABSINT_BASE_ADDR, &loc_x8);
	mu_assert_notnull(unk_fwd, "fwd across unknown store");
	mu_assert_true(slice_has_insn(unk_fwd, TEST_ABSINT_BASE_ADDR + TEST_ABSINT_INSN_SZ), "fwd reaches unknown store");
	mu_assert_true(slice_has_insn(unk_fwd, TEST_ABSINT_BASE_ADDR + TEST_ABSINT_INSN_SZ * 2), "fwd taints concrete load after unknown store");
	mu_assert_true(slice_has_insn(unk_fwd, TEST_ABSINT_BASE_ADDR + TEST_ABSINT_INSN_SZ * 3), "fwd continues through loaded x1");
	rz_absint_slice_free(unk_fwd);
	rz_absint_result_free(unk_interp->inst, res);
	unk_interp->handmade = NULL;
	rz_pvector_free(unk_ops);
	interp_free(unk_interp);

	// Forward slice seeded directly on a call instruction does not leak past the call.
	const char *call_hex = "hex://" // clang-format off
		"400880d2"  // 0x00  mov x0, 0x42
		"ff430094"  // 0x04  bl  0x11000
		"e10300aa"  // 0x08  mov x1, x0
		"c0035fd6"; // 0x0c  ret
	// clang-format on
	TestInterp *call_interp = interp_new("arm", TEST_ABSINT_BITS_64, TEST_ABSINT_BASE_ADDR, call_hex);
	mu_assert_notnull(call_interp, "init call seed test");
	res = NULL;
	mu_assert_eq(rz_absint_run(call_interp->inst, TEST_ABSINT_BASE_ADDR, RZ_ABSINT_RESULT_DIMEN_DEFUSE, &res), RZ_ABSINT_RESULT_OK, "run call seed");
	RzAbsIntSliceLoc loc_x0 = rz_absint_slice_loc_var("x0");
	RzAbsIntSlice *call_fwd = rz_absint_slice_forward(res, TEST_ABSINT_BASE_ADDR + 0x04, &loc_x0);
	mu_assert_notnull(call_fwd, "fwd seeded at call");
	mu_assert_false(slice_has_insn(call_fwd, TEST_ABSINT_BASE_ADDR + 0x08), "call seed blocks post-call propagation");
	rz_absint_slice_free(call_fwd);
	rz_absint_result_free(call_interp->inst, res);
	interp_free(call_interp);

	// 4. High-bit stack_base (bit 63 set) masks consistently in reset_state and addr_in_synthetic_stack.
	RzAbsIntMemPolicy hi_stack = {
		.ro_mem = { .kind = RZ_ABSINT_MEM_RO_NONE },
		.tracked = true,
		.stack_base = (1ULL << 63) | TEST_ABSINT_STACK_BASE
	};
	const char *stack_hex = "hex://" // clang-format off
		"ff8300d1"  // 0x00  sub   sp, sp, 0x20
		"400880d2"  // 0x04  mov   x0, 0x42
		"e08300f8"  // 0x08  stur  x0, [sp, 8]
		"e18340f8"  // 0x0c  ldur  x1, [sp, 8]
		"c0035fd6"; // 0x10  ret
	// clang-format on
	TestInterp *hi_interp = interp_new_with_policy("arm", TEST_ABSINT_BITS_64, TEST_ABSINT_BASE_ADDR, stack_hex, &hi_stack, NULL);
	mu_assert_notnull(hi_interp, "init hi stack test");
	res = NULL;
	mu_assert_eq(rz_absint_run(hi_interp->inst, TEST_ABSINT_BASE_ADDR, RZ_ABSINT_RESULT_DIMEN_XREFS, &res), RZ_ABSINT_RESULT_OK, "run hi stack");
	mu_assert_eq(rz_vector_len(&res->xrefs), 0, "masked high-bit stack produces no synthetic stack xrefs");
	rz_absint_result_free(hi_interp->inst, res);
	interp_free(hi_interp);

	// 5. Storing top expressions built from unary, bitwise, arithmetic, shift, append, let,
	//    ite fallback, and float-cast ops must infer exact bit width and preserve disjoint slots.
	RzILOpPure *top_exprs[] = {
		NEG(VARG("x0")),
		LOGNOT(VARG("x0")),
		LOGAND(VARG("x0"), U64(0xff)),
		LOGOR(VARG("x0"), U64(1)),
		LOGXOR(VARG("x0"), U64(1)),
		MUL(VARG("x0"), U64(3)),
		SHIFTL0(VARG("x0"), U8(4)),
		SHIFTR0(VARG("x0"), U8(4)),
		APPEND(CAST(32, IL_FALSE, VARG("x0")), CAST(32, IL_FALSE, VARG("x0"))),
		LET("t", VARG("x0"), ADD(VARLP("t"), U64(1))),
		ITE(IS_ZERO(VARG("x0")), LET("u", VARG("x0"), VARLP("u")), U64(7)),
		F2INT(64, RZ_FLOAT_RMODE_RNE, FLOATV64(VARG("x0"))),
		F2SINT(64, RZ_FLOAT_RMODE_RNE, FLOATV64(VARG("x0"))),
	};
	RzAbsIntMemPolicy w_pol = {
		.ro_mem = { .kind = RZ_ABSINT_MEM_RO_NONE },
		.tracked = true,
		.stack_base = 0
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(top_exprs); i++) {
		RzILOpEffect *eff = SEQ3(
			STOREW(U64(TEST_ABSINT_WRITABLE_SLOT_B), U64(TEST_ABSINT_VAL_A)),
			STOREW(U64(TEST_ABSINT_WRITABLE_SLOT_A), top_exprs[i]),
			SETG("x1", LOADW(64, U64(TEST_ABSINT_WRITABLE_SLOT_B))));
		TestInterp *w_interp = interp_new_with_policy("arm", TEST_ABSINT_BITS_64, 0, "hex://1f2003d5", &w_pol, NULL);
		mu_assert_notnull(w_interp, "init width interp");
		RzILCacheInsnPkt pkt = { .effect = eff, .insn_pkt_size = 4 };
		RzILCacheBlock blk = { .il_ops = rz_pvector_new(NULL), .size = 4, .addr = 0 };
		rz_pvector_push(blk.il_ops, &pkt);
		w_interp->handmade = &blk;
		RzAbsIntResult *w_res = NULL;
		mu_assert_eq(rz_absint_run(w_interp->inst, 0, RZ_ABSINT_RESULT_DIMEN_BASE, &w_res), RZ_ABSINT_RESULT_OK, "width run ok");
		RzAbsIntBlock *entry_b = rz_interval_tree_at(&w_res->blocks, 0);
		RzAbsIntBlock *next_b = entry_b ? rz_interval_tree_at(&w_res->blocks, block_end(entry_b)) : NULL;
		mu_assert_notnull(next_b, "width next block");
		const RzAbsIntVal *x1_val = ht_up_find(next_b->entry_state->globals, rz_il_var_name_hash("x1"), NULL);
		mu_assert_true(absint_val_is_u64(w_interp->inst, x1_val, TEST_ABSINT_VAL_A), "disjoint slot preserved across top store");
		rz_absint_result_free(w_interp->inst, w_res);
		rz_pvector_free(blk.il_ops);
		rz_il_op_effect_free(eff);
		interp_free(w_interp);
	}
	mu_end;
}

#undef TEST_ABSINT_BASE_ADDR
#undef TEST_ABSINT_STACK_BASE
#undef TEST_ABSINT_STACK_FRAME_SZ
#undef TEST_ABSINT_STACK_SLOT_OFF
#undef TEST_ABSINT_WRITABLE_BASE
#undef TEST_ABSINT_WRITABLE_SLOT_A
#undef TEST_ABSINT_WRITABLE_SLOT_B
#undef TEST_ABSINT_WRITABLE_SLOT_C
#undef TEST_ABSINT_RO_BASE
#undef TEST_ABSINT_RO_SIZE
#undef TEST_ABSINT_RO_MAGIC
#undef TEST_ABSINT_VAL_A
#undef TEST_ABSINT_VAL_B
#undef TEST_ABSINT_VAL_C
#undef TEST_ABSINT_VAL_D
#undef TEST_ABSINT_VAL_BYTE
#undef TEST_ABSINT_BITS_8
#undef TEST_ABSINT_BITS_32
#undef TEST_ABSINT_BITS_64
#undef TEST_ABSINT_BYTES_8
#undef TEST_ABSINT_INSN_SZ
#undef TEST_ABSINT_CAP_EXTRA
#undef TEST_ABSINT_STRIDE_8

#include <rz_il/rz_il_opbuilder_end.h>

bool all_tests() {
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
	mu_run_test(test_absint_mem_stack_spill_reload_indirect_jmp);
	mu_run_test(test_absint_mem_branch_join);
	mu_run_test(test_absint_mem_unknown_store_preserves_ro);
	mu_run_test(test_absint_mem_overlap_cap_repeat_and_state_eq);
	mu_run_test(test_absint_slice_multi_block_loop_and_stack);
	mu_run_test(test_absint_slice_call_barrier_and_unknown_mem);
	mu_run_test(test_absint_mem_ro_disjoint_and_slice_edge_cases);
	mu_run_test(test_absint_driver, 1);
	mu_run_test(test_absint_driver, 8);
	return tests_passed != tests_run;
}

mu_main(all_tests)
