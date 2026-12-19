// SPDX-FileCopyrightText: 2026 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2025-2026 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef RZ_ABSINT_PRIV_H
#define RZ_ABSINT_PRIV_H

#include <rz_inquiry/rz_absint.h>
#include <limits.h>

#define RZ_ABSINT_STACK_XREF_WINDOW    0x10000ULL
#define RZ_ABSINT_PURE_WIDTH_MAX_DEPTH 32

static inline ut64 rz_absint_bits_to_bytes(ut32 n_bits) {
	return ((ut64)n_bits + (CHAR_BIT - 1)) / CHAR_BIT;
}

static inline bool absint_mem_is_tracked(const RzAbsIntInstance *inst) {
	return !inst->config.mem_policy || inst->config.mem_policy->tracked;
}

// These functions are actually internal, but need RZ_API to be called from unit tests
RZ_API bool rz_absint_run_context_init(RZ_BORROW RZ_NONNULL RzAbsIntRunContext *ctx, RZ_BORROW RZ_NONNULL RzAbsIntInstance *inst);
RZ_API void rz_absint_run_context_fini(RZ_NULLABLE RzAbsIntRunContext *ctx);

RZ_IPI RZ_OWN RzAbsIntBlock *rz_absint_run_pop(RZ_BORROW RZ_NONNULL RzAbsIntRunContext *ctx);
RZ_API void rz_absint_run_push(RZ_BORROW RZ_NONNULL RzAbsIntRunContext *ctx, RZ_BORROW RZ_NONNULL RzAbsIntState *as, bool is_fallthrough);

RZ_API RZ_BORROW RzAbsIntBlock *rz_absint_block_create(RZ_NONNULL RzAbsIntInstance *inst, RZ_NONNULL RZ_OUT RzIntervalTree *dst, RZ_BORROW RZ_NONNULL RzAbsIntState *entry_state);
RZ_API RZ_BORROW RzAbsIntBlock *rz_absint_block_at(RZ_NONNULL RzAbsIntRunContext *ctx, ut64 addr);
RZ_API void rz_absint_block_resolve_bounds(RZ_BORROW RzAbsIntRunContext *ctx, RZ_BORROW RzAbsIntBlock *interp_block, const RzILCacheBlock *il_block);

static inline ut64 rz_absint_block_get_start(RzAbsIntBlock *block) {
	return block->entry_state->pc;
}

/** end is inclusive */
static inline ut64 rz_absint_block_get_end(RzAbsIntBlock *block) {
	return block->node->end;
}

RZ_API RZ_OWN RzAbsIntState *rz_absint_state_new(RZ_NONNULL RzAbsIntInstance *inst);
RZ_API void rz_absint_state_free(RZ_BORROW RzAbsIntInstance *inst, RZ_OWN RZ_NULLABLE RzAbsIntState *state);
RZ_API void rz_absint_state_set_pc_const(RzAbsIntState *state, ut64 pc);
RZ_API RZ_OWN RzAbsIntState *rz_absint_state_clone(RZ_NONNULL RzAbsIntInstance *iset, const RzAbsIntState *state);
RZ_API bool rz_absint_state_as_str(RZ_NONNULL RzAbsIntInstance *inst, RZ_NONNULL const RzAbsIntState *state, RZ_NONNULL RZ_OUT RzStrBuf *sb);
RZ_API bool rz_absint_state_as_str_short(RZ_NONNULL RzAbsIntInstance *inst, RZ_NONNULL const RzAbsIntState *astate, RZ_NONNULL RZ_OUT RzStrBuf *sb);

RZ_IPI bool reset_state(RzAbsIntInstance *inst, RZ_BORROW RzAbsIntState *state, ut64 entry_point);
RZ_IPI bool join_state(RzAbsIntInstance *inst, RZ_BORROW RZ_INOUT RzAbsIntState *a, RZ_BORROW RZ_IN const RzAbsIntState *b);

RZ_IPI void interp_blocks_init(RzAbsIntRunContext *ctx);
RZ_IPI void interp_blocks_fini(RzAbsIntInstance *inst, RzIntervalTree *blocks);
RZ_IPI void interp_block_add_non_fallthrough_target(RzAbsIntBlock *block, ut64 target);
RZ_IPI bool interp_block_tree_as_str(const RzIntervalTree /* RzAbsIntBlock */ *blocks, RZ_NONNULL RZ_OUT RzStrBuf *sb);
RZ_IPI void interp_block_mark_uninterpreted(RZ_BORROW RzAbsIntRunContext *ctx, RZ_BORROW RzAbsIntBlock *block);

RZ_IPI void absint_mem_free(RZ_NONNULL const RzAbsIntInstance *inst, RZ_OWN RZ_NULLABLE HtUP /*<RzAbsIntMemSlot *>*/ *mem);
RZ_IPI void absint_mem_clear(RZ_NONNULL const RzAbsIntInstance *inst, RZ_NULLABLE HtUP /*<RzAbsIntMemSlot *>*/ *mem);
RZ_IPI RZ_OWN RZ_NULLABLE HtUP /*<RzAbsIntMemSlot *>*/ *absint_mem_clone(RZ_NONNULL const RzAbsIntInstance *inst, RZ_NONNULL const HtUP /*<RzAbsIntMemSlot *>*/ *mem);
RZ_IPI bool absint_mem_join(RZ_NONNULL const RzAbsIntInstance *inst, RZ_NONNULL HtUP /*<RzAbsIntMemSlot *>*/ *a, RZ_NONNULL const HtUP /*<RzAbsIntMemSlot *>*/ *b);
RZ_IPI bool absint_mem_eq(RZ_NONNULL const RzAbsIntInstance *inst, RZ_NONNULL const HtUP /*<RzAbsIntMemSlot *>*/ *a, RZ_NONNULL const HtUP /*<RzAbsIntMemSlot *>*/ *b);
RZ_IPI bool absint_mem_as_str(RZ_NONNULL const RzAbsIntInstance *inst, RZ_NONNULL const HtUP /*<RzAbsIntMemSlot *>*/ *mem, RZ_NONNULL RZ_OUT RzStrBuf *sb);
RZ_IPI void absint_mem_store(RZ_NONNULL const RzAbsIntInstance *inst, RZ_NONNULL RzAbsIntState *state, ut64 addr, ut32 n_bits, RZ_NONNULL const RzAbsIntVal *src);
RZ_IPI bool absint_mem_load(RZ_NONNULL const RzAbsIntInstance *inst, RZ_NONNULL const RzAbsIntState *state, ut64 addr, ut32 n_bits, RZ_NONNULL RZ_OUT RzAbsIntVal *out);
RZ_IPI ut32 absint_pure_bit_width(RZ_NONNULL const RzAbsIntInstance *inst, RZ_NULLABLE const RzILOpPure *pure);
RZ_IPI bool absint_val_eq(RZ_NONNULL const RzAbsIntInstance *inst, RZ_NONNULL const RzAbsIntVal *a, RZ_NONNULL const RzAbsIntVal *b);

RZ_IPI RZ_OWN RZ_NULLABLE RzAbsIntBlockDefUse *absint_defuse_block_new(ut64 start);
RZ_IPI void absint_defuse_block_free(RZ_OWN RZ_NULLABLE void *p);
RZ_IPI RZ_BORROW RZ_NULLABLE RzAbsIntInsnDefUse *absint_defuse_block_push_insn(RZ_NONNULL RzAbsIntBlockDefUse *bdu, ut64 addr, ut32 size);
RZ_IPI void absint_defuse_record_def(RZ_NONNULL RzAbsIntRunContext *ctx, const RzAbsIntSliceLoc *loc, bool is_kill);
RZ_IPI void absint_defuse_record_use(RZ_NONNULL RzAbsIntRunContext *ctx, const RzAbsIntSliceLoc *loc);

static inline const RzAbsIntValueDomain *val_domain(const RzAbsIntInstance *inst) {
	return inst->config.val_domain;
}

/** Whether during evaluation, analysis results should be collected */
static inline bool interp_is_analyzing(RzAbsIntRunContext *ctx) {
	return ctx->res != NULL;
}

/** Whether during evaluation, new states may be discoveres */
static inline bool interp_is_collecting_states(RzAbsIntRunContext *ctx) {
	return ctx->res == NULL;
}

#endif
