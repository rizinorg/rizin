// SPDX-FileCopyrightText: 2026 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2025-2026 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include "absint_priv.h"

/**
 * \brief Initializes an abstract state.
 */
RZ_API RZ_OWN RzAbsIntState *rz_absint_state_new(
	RZ_NONNULL RzAbsIntInstance *inst) {
	rz_return_val_if_fail(inst, NULL);
	RzAbsIntState *state = RZ_NEW0(RzAbsIntState);
	if (!state) {
		return NULL;
	}
	state->pc_state = RZ_ABSINT_PC_UNREACHABLE;
	// Initialize the register file with uninitialized abstract values.
	state->globals = ht_up_new_size(inst->il_ctx->reg_binding->regs_count, NULL, NULL);
	if (!state->globals) {
		free(state);
		return NULL;
	}
	for (size_t i = 0; i < inst->il_ctx->reg_binding->regs_count; i++) {
		const char *rname = inst->il_ctx->reg_binding->regs[i].name;
		RzAbsIntVal *aval = val_domain(inst)->val_new_top();
		if (!aval) {
			rz_warn_if_reached();
			goto err_globals;
		}
		ut64 reg_hash = rz_il_var_name_hash(rname);
		if (!ht_up_insert(state->globals, reg_hash, aval)) {
			RZ_LOG_ERROR("Failed to add %s to the global variable map.", rname);
			val_domain(inst)->val_free(aval);
			goto err_globals;
		}
	}
	state->locals = ht_up_new(NULL, NULL);
	state->lets = ht_up_new(NULL, NULL);
	if (!state->locals || !state->lets) {
		rz_absint_state_free(inst, state);
		return NULL;
	}
	return state;
err_globals:
	rz_absint_state_free(inst, state);
	return NULL;
}

static bool var_set_free_val_cb(void *user, const ut64 k, const void *v) {
	const RzAbsIntValueDomain *dom = user;
	dom->val_free((RzAbsIntVal *)v);
	return true;
}

static void var_set_clear(const RzAbsIntInstance *inst, HtUP *vars) {
	if (!vars || !ht_up_size(vars)) {
		return;
	}
	ht_up_foreach(vars, var_set_free_val_cb, (void *)val_domain(inst));
	ht_up_clear(vars);
}

static void var_set_free(const RzAbsIntInstance *inst, HtUP *vars) {
	if (!vars) {
		return;
	}
	if (ht_up_size(vars)) {
		ht_up_foreach(vars, var_set_free_val_cb, (void *)val_domain(inst));
	}
	ht_up_free(vars);
}

RZ_API void rz_absint_state_free(RZ_BORROW RzAbsIntInstance *inst, RZ_OWN RZ_NULLABLE RzAbsIntState *state) {
	if (!state) {
		return;
	}
	var_set_free(inst, state->globals);
	var_set_free(inst, state->locals);
	var_set_free(inst, state->lets);
	free(state);
}

/**
 * \brief Set the PC of the \p state to the given constant value.
 *
 * \param state The state to set the PC in.
 * \param pc The constant value to set it to.
 */
RZ_API void rz_absint_state_set_pc_const(RzAbsIntState *state, ut64 pc) {
	rz_return_if_fail(state);
	state->pc = pc;
	state->pc_state = RZ_ABSINT_PC_CONST;
}

static bool reset_var_cb(void *user, const ut64 k, const void *v) {
	const RzAbsIntValueDomain *dom = user;
	if (v) {
		dom->set_top((RzAbsIntVal *)v);
	}
	return true;
}

RZ_IPI bool reset_state(RzAbsIntInstance *inst, RZ_BORROW RzAbsIntState *state, ut64 entry_point) {
	state->pc_state = RZ_ABSINT_PC_CONST;
	state->pc = entry_point;

	ht_up_foreach(state->globals, reset_var_cb, (void *)val_domain(inst));
	var_set_clear(inst, state->locals);
	var_set_clear(inst, state->lets);
	return true;
}

/**
 * \brief Prints the state as string to \p sb.
 *
 * \param inst The abstract instance for accessing the value domain.
 * \param state The abstract state to print.
 * \param sb The string buffer to output the string into.
 *
 * \return True on success, false otherwise.
 */
RZ_API bool rz_absint_state_as_str(RZ_NONNULL RzAbsIntInstance *inst, RZ_NONNULL const RzAbsIntState *state, RZ_NONNULL RZ_OUT RzStrBuf *sb) {
	rz_return_val_if_fail(inst && state && sb, false);

	rz_strbuf_append(sb, "Globals\n\n");
	rz_strbuf_append(sb, "\tpc = ");
	if (state->pc_state == RZ_ABSINT_PC_CONST) {
		rz_strbuf_appendf(sb, "0x%" PFMT64x, state->pc);
	} else {
		rz_strbuf_append(sb, state->pc_state == RZ_ABSINT_PC_ANY ? RZ_ABSINT_STR_TOP : RZ_ABSINT_STR_BOTTOM);
	}
	rz_strbuf_append(sb, "\n\n");

	RzIterator it = (RzIterator){ 0 };
	if (!ht_up_as_iter_keys(state->globals, &it)) {
		return false;
	}
	ut64 *k;
	rz_iterator_foreach(&it, k) {
		const char *gname = ht_up_find(inst->var_name_hashes, *k, NULL);
		rz_strbuf_appendf(sb, "\t%s = ", gname);
		RzAbsIntVal *av = ht_up_find(state->globals, *k, NULL);
		val_domain(inst)->val_as_str(av, sb);
		rz_strbuf_append(sb, "\n");
	}
	rz_iterator_fini(&it);
	return true;
}

/**
 * \brief Prints the state as a _single line_ string to \p sb.
 * Use rz_absint_state_as_str() to print more details.
 *
 * \param inst The abstract instance for accessing the value domain.
 * \param state The abstract state to print.
 * \param sb The string buffer to output the string into.
 *
 * \return True on success, false otherwise.
 */
RZ_API bool rz_absint_state_as_str_short(RZ_NONNULL RzAbsIntInstance *inst, RZ_NONNULL const RzAbsIntState *astate, RZ_NONNULL RZ_OUT RzStrBuf *sb) {
	rz_return_val_if_fail(inst && astate && sb, false);

	bool first = true;
	RzIterator it = (RzIterator){ 0 };
	if (!ht_up_as_iter_keys(astate->globals, &it)) {
		return false;
	}
	ut64 *k;
	bool all_top = true;
	rz_iterator_foreach(&it, k) {
		ut64 reg_hash = *k;
		RzAbsIntVal *av = ht_up_find(astate->globals, reg_hash, NULL);
		if (!av || val_domain(inst)->is_top(av)) {
			continue;
		}
		all_top = false;
		if (!first) {
			rz_strbuf_append(sb, ", ");
		}
		first = false;
		const char *varname = ht_up_find(inst->var_name_hashes, reg_hash, NULL);
		rz_strbuf_appendf(sb, "%s = ", varname);
		val_domain(inst)->val_as_str(av, sb);
	}
	rz_iterator_fini(&it);
	if (all_top) {
		rz_strbuf_append(sb, RZ_ABSINT_STR_TOP);
	}
	return true;
}

typedef struct {
	const RzAbsIntValueDomain *dom;
	HtUP *dst;
	bool ok;
} VarSetCopyCtx;

static bool var_set_clone_cb(void *user, const ut64 k, const void *v) {
	VarSetCopyCtx *ctx = user;
	RzAbsIntVal *val = ctx->dom->val_new_top();
	if (!val) {
		ctx->ok = false;
		return false;
	}
	ctx->dom->copy(val, v);
	if (!ht_up_insert(ctx->dst, k, val)) {
		ctx->dom->val_free(val);
		ctx->ok = false;
		return false;
	}
	return true;
}

static bool var_set_copy_inplace_cb(void *user, const ut64 k, const void *v) {
	VarSetCopyCtx *ctx = user;
	RzAbsIntVal *dst_val = ht_up_find(ctx->dst, k, NULL);
	if (RZ_LIKELY(dst_val != NULL)) {
		ctx->dom->copy(dst_val, v);
		return true;
	}
	RzAbsIntVal *val = ctx->dom->val_new_top();
	if (!val) {
		ctx->ok = false;
		return false;
	}
	ctx->dom->copy(val, v);
	if (!ht_up_insert(ctx->dst, k, val)) {
		ctx->dom->val_free(val);
		ctx->ok = false;
		return false;
	}
	return true;
}

static HtUP *var_set_clone(const RzAbsIntInstance *inst, HtUP *vars) {
	ut32 sz = ht_up_size(vars);
	HtUP *r = sz ? ht_up_new_size(sz, NULL, NULL) : ht_up_new(NULL, NULL);
	if (!r) {
		return NULL;
	}
	if (!sz) {
		return r;
	}
	VarSetCopyCtx ctx = {
		.dom = val_domain(inst),
		.dst = r,
		.ok = true,
	};
	ht_up_foreach(vars, var_set_clone_cb, &ctx);
	if (!ctx.ok) {
		var_set_free(inst, r);
		return NULL;
	}
	return r;
}

RZ_API RZ_OWN RzAbsIntState *rz_absint_state_clone(RZ_NONNULL RzAbsIntInstance *iset, const RzAbsIntState *state) {
	rz_return_val_if_fail(iset && state, NULL);

	RzAbsIntState *r = RZ_NEW0(RzAbsIntState);
	if (!r) {
		return NULL;
	}
	r->pc = state->pc;
	r->pc_state = state->pc_state;
	r->globals = var_set_clone(iset, state->globals);
	r->locals = var_set_clone(iset, state->locals);
	r->lets = var_set_clone(iset, state->lets);
	if (!r->globals || !r->locals || !r->lets) {
		rz_absint_state_free(iset, r);
		return NULL;
	}
	return r;
}

/**
 * \brief Copy \p src into an existing pre-allocated state \p dst in place.
 *
 * Reuses \p dst's global value allocations and hash tables without reallocating them.
 * \param inst Abstract interpretation instance.
 * \param dst Destination state to overwrite in place.
 * \param src Source state to copy from.
 * \return true on success, false on allocation failure.
 */
RZ_API bool rz_absint_state_copy(RZ_NONNULL RzAbsIntInstance *inst, RZ_NONNULL RZ_INOUT RzAbsIntState *dst, RZ_NONNULL const RzAbsIntState *src) {
	rz_return_val_if_fail(inst && dst && src, false);
	if (dst == src) {
		return true;
	}
	dst->pc = src->pc;
	dst->pc_state = src->pc_state;

	VarSetCopyCtx gctx = {
		.dom = val_domain(inst),
		.dst = dst->globals,
		.ok = true,
	};
	ht_up_foreach(src->globals, var_set_copy_inplace_cb, &gctx);
	if (!gctx.ok) {
		return false;
	}
	if (RZ_UNLIKELY(ht_up_size(dst->globals) > ht_up_size(src->globals))) {
		var_set_clear(inst, dst->globals);
		ht_up_foreach(src->globals, var_set_clone_cb, &gctx);
		if (!gctx.ok) {
			return false;
		}
	}

	var_set_clear(inst, dst->locals);
	if (ht_up_size(src->locals)) {
		VarSetCopyCtx lctx = {
			.dom = val_domain(inst),
			.dst = dst->locals,
			.ok = true,
		};
		ht_up_foreach(src->locals, var_set_clone_cb, &lctx);
		if (!lctx.ok) {
			return false;
		}
	}

	var_set_clear(inst, dst->lets);
	if (ht_up_size(src->lets)) {
		VarSetCopyCtx let_ctx = {
			.dom = val_domain(inst),
			.dst = dst->lets,
			.ok = true,
		};
		ht_up_foreach(src->lets, var_set_clone_cb, &let_ctx);
		if (!let_ctx.ok) {
			return false;
		}
	}
	return true;
}

typedef struct {
	const RzAbsIntValueDomain *dom;
	HtUP *b;
	bool changed;
} JoinVarsCtx;

static bool join_vars_cb(void *user, const ut64 k, const void *v) {
	JoinVarsCtx *ctx = user;
	RzAbsIntVal *bv = ht_up_find(ctx->b, k, NULL);
	if (!v || !bv) {
		return true;
	}
	if (ctx->dom->join((RzAbsIntVal *)v, bv)) {
		ctx->changed = true;
	}
	return true;
}

/**
 * \brief Join (least upper bound) on var sets
 * \return True if a was changed
 */
static bool join_vars(RzAbsIntInstance *inst, RZ_BORROW RZ_INOUT HtUP *a, RZ_BORROW RZ_IN HtUP *b) {
	if (!ht_up_size(a) || !ht_up_size(b)) {
		return false;
	}
	JoinVarsCtx ctx = {
		.dom = val_domain(inst),
		.b = b,
		.changed = false,
	};
	ht_up_foreach(a, join_vars_cb, &ctx);
	return ctx.changed;
}

RZ_IPI bool join_state(RzAbsIntInstance *inst, RZ_BORROW RZ_INOUT RzAbsIntState *a, RZ_BORROW RZ_IN const RzAbsIntState *b) {
	bool global_change = join_vars(inst, a->globals, b->globals);
	bool local_change = join_vars(inst, a->locals, b->locals);
	// lets are not be relevant here since they are immutable within their scope
	return global_change || local_change;
}

#define ABSINT_STATE_POOL_MAX_SIZE 256

RZ_IPI RZ_OWN RzAbsIntState *rz_absint_state_pool_acquire_new(RZ_NONNULL RzAbsIntInstance *inst) {
	RzPVector *pool = &inst->state_pool;
	if (RZ_LIKELY(pool->v.len > 0)) {
		return ((void **)pool->v.a)[--pool->v.len];
	}
	return rz_absint_state_new(inst);
}

RZ_IPI RZ_OWN RzAbsIntState *rz_absint_state_pool_acquire_clone(RZ_NONNULL RzAbsIntInstance *inst, RZ_NONNULL const RzAbsIntState *src) {
	RzPVector *pool = &inst->state_pool;
	if (RZ_LIKELY(pool->v.len > 0)) {
		RzAbsIntState *dst = ((void **)pool->v.a)[--pool->v.len];
		if (RZ_LIKELY(rz_absint_state_copy(inst, dst, src))) {
			return dst;
		}
		rz_absint_state_free(inst, dst);
		return NULL;
	}
	return rz_absint_state_clone(inst, src);
}

RZ_IPI void rz_absint_state_pool_release(RZ_NONNULL RzAbsIntInstance *inst, RZ_NULLABLE RZ_OWN RzAbsIntState *state) {
	if (!state) {
		return;
	}
	RzPVector *pool = &inst->state_pool;
	if (pool->v.len >= ABSINT_STATE_POOL_MAX_SIZE) {
		rz_absint_state_free(inst, state);
		return;
	}
	if (RZ_LIKELY(pool->v.len < pool->v.capacity)) {
		((void **)pool->v.a)[pool->v.len++] = state;
		return;
	}
	if (!rz_pvector_push(pool, state)) {
		rz_absint_state_free(inst, state);
	}
}
