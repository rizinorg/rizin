// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file
 * \brief Bounded abstract stack and writable memory domain for RzAbsInt
 *
 * Models concrete-address stores in IL memory 0 as a bounded map of disjoint
 * `(addr, n_bits) -> RzAbsIntVal` slots. Any address absent from the map is
 * implicitly top. Lattice joins remove missing/widened-to-top slots, ensuring
 * finite lattice height and guaranteed fixpoint termination.
 */

#include "absint_priv.h"

static void mem_slot_free(const RzAbsIntInstance *inst, RzAbsIntMemSlot *slot) {
	val_domain(inst)->val_free(slot->val);
	free(slot);
}

static bool ranges_overlap(ut64 a_start, ut64 a_size, ut64 b_start, ut64 b_size) {
	if (UT64_ADD_OVFCHK(a_start, a_size) || UT64_ADD_OVFCHK(b_start, b_size)) {
		return true;
	}
	return a_start < b_start + b_size && b_start < a_start + a_size;
}

/**
 * \brief Test lattice equality of two abstract values in the configured value domain.
 *
 * Two values are equal iff neither changes when joined with the other.
 */
RZ_IPI bool absint_val_eq(RZ_NONNULL const RzAbsIntInstance *inst, RZ_NONNULL const RzAbsIntVal *a, RZ_NONNULL const RzAbsIntVal *b) {
	rz_return_val_if_fail(inst && a && b, false);
	if (a == b) {
		return true;
	}
	const RzAbsIntValueDomain *dom = val_domain(inst);
	bool a_top = dom->is_top(a);
	bool b_top = dom->is_top(b);
	if (a_top || b_top) {
		return a_top == b_top;
	}
	RzBitVector bv_a;
	RzBitVector bv_b;
	rz_bv_init(&bv_a, 64);
	rz_bv_init(&bv_b, 64);
	bool a_const = dom->to_concrete_const(a, &bv_a);
	bool b_const = dom->to_concrete_const(b, &bv_b);
	if (a_const || b_const) {
		bool eq = a_const && b_const && rz_bv_eq(&bv_a, &bv_b);
		rz_bv_fini(&bv_a);
		rz_bv_fini(&bv_b);
		return eq;
	}
	rz_bv_fini(&bv_a);
	rz_bv_fini(&bv_b);
	RzAbsIntVal *tmp = dom->val_new_top();
	if (!tmp) {
		return false;
	}
	dom->copy(tmp, a);
	bool eq = !dom->join(tmp, b);
	if (eq) {
		dom->copy(tmp, b);
		eq = !dom->join(tmp, a);
	}
	dom->val_free(tmp);
	return eq;
}

static bool mem_clear_cb(void *user, const ut64 k, const void *v) {
	(void)k;
	const RzAbsIntInstance *inst = user;
	mem_slot_free(inst, (RzAbsIntMemSlot *)v);
	return true;
}

/**
 * \brief Clear all tracked abstract memory slots (soundly widening writable memory to top).
 */
RZ_IPI void absint_mem_clear(RZ_NONNULL const RzAbsIntInstance *inst, RZ_NULLABLE HtUP /*<RzAbsIntMemSlot *>*/ *mem) {
	rz_return_if_fail(inst);
	if (!mem || ht_up_size(mem) == 0) {
		return;
	}
	ht_up_foreach(mem, mem_clear_cb, (void *)inst);
	ht_up_clear(mem);
}

/**
 * \brief Free an abstract memory map and all owned slots.
 */
RZ_IPI void absint_mem_free(RZ_NONNULL const RzAbsIntInstance *inst, RZ_OWN RZ_NULLABLE HtUP /*<RzAbsIntMemSlot *>*/ *mem) {
	rz_return_if_fail(inst);
	if (!mem) {
		return;
	}
	absint_mem_clear(inst, mem);
	ht_up_free(mem);
}

typedef struct mem_clone_ctx_t {
	const RzAbsIntInstance *inst;
	HtUP /*<RzAbsIntMemSlot *>*/ *dst;
	bool ok;
} MemCloneCtx;

static bool mem_clone_cb(void *user, const ut64 k, const void *v) {
	(void)k;
	MemCloneCtx *ctx = user;
	const RzAbsIntMemSlot *src = v;
	RzAbsIntMemSlot *dst = RZ_NEW0(RzAbsIntMemSlot);
	RzAbsIntVal *val = dst ? val_domain(ctx->inst)->val_new_top() : NULL;
	if (!val) {
		free(dst);
		ctx->ok = false;
		return false;
	}
	dst->addr = src->addr;
	dst->n_bits = src->n_bits;
	dst->val = val;
	val_domain(ctx->inst)->copy(dst->val, src->val);
	if (!ht_up_insert(ctx->dst, dst->addr, dst)) {
		mem_slot_free(ctx->inst, dst);
		ctx->ok = false;
		return false;
	}
	return true;
}

/**
 * \brief Deep-clone an abstract memory map.
 */
RZ_IPI RZ_OWN RZ_NULLABLE HtUP /*<RzAbsIntMemSlot *>*/ *absint_mem_clone(RZ_NONNULL const RzAbsIntInstance *inst, RZ_NONNULL const HtUP /*<RzAbsIntMemSlot *>*/ *mem) {
	rz_return_val_if_fail(inst && mem, NULL);
	HtUP /*<RzAbsIntMemSlot *>*/ *r = ht_up_new(NULL, NULL);
	if (!r || ht_up_size(mem) == 0) {
		return r;
	}
	MemCloneCtx ctx = {
		.inst = inst,
		.dst = r,
		.ok = true
	};
	ht_up_foreach((HtUP *)mem, mem_clone_cb, &ctx);
	if (!ctx.ok) {
		absint_mem_free(inst, r);
		return NULL;
	}
	return r;
}

typedef struct mem_join_ctx_t {
	const RzAbsIntValueDomain *dom;
	const HtUP /*<RzAbsIntMemSlot *>*/ *b;
	RzVector /*<ut64>*/ *to_remove;
	bool changed;
} MemJoinCtx;

static bool mem_join_cb(void *user, const ut64 k, const void *v) {
	(void)k;
	MemJoinCtx *ctx = user;
	RzAbsIntMemSlot *slot_a = (RzAbsIntMemSlot *)v;
	const RzAbsIntMemSlot *slot_b = ht_up_find((HtUP *)ctx->b, slot_a->addr, NULL);
	if (!slot_b || slot_b->n_bits != slot_a->n_bits) {
		rz_vector_push(ctx->to_remove, &slot_a->addr);
		ctx->changed = true;
		return true;
	}
	if (ctx->dom->join(slot_a->val, slot_b->val)) {
		ctx->changed = true;
	}
	if (ctx->dom->is_top(slot_a->val)) {
		rz_vector_push(ctx->to_remove, &slot_a->addr);
		ctx->changed = true;
	}
	return true;
}

/**
 * \brief Join (least upper bound) abstract memory \p b into \p a.
 *
 * Slots present in \p a with a matching slot of equal width in \p b are joined
 * via the value domain; slots missing in \p b, having a different width, or
 * joining to top are removed from \p a.
 *
 * \return True if \p a changed.
 */
RZ_IPI bool absint_mem_join(RZ_NONNULL const RzAbsIntInstance *inst, RZ_NONNULL HtUP /*<RzAbsIntMemSlot *>*/ *a, RZ_NONNULL const HtUP /*<RzAbsIntMemSlot *>*/ *b) {
	rz_return_val_if_fail(inst && a && b, false);
	if (ht_up_size(a) == 0) {
		return false;
	}
	RzVector /*<ut64>*/ to_remove;
	rz_vector_init(&to_remove, sizeof(ut64), NULL, NULL);
	MemJoinCtx ctx = {
		.dom = val_domain(inst),
		.b = b,
		.to_remove = &to_remove,
		.changed = false
	};
	ht_up_foreach(a, mem_join_cb, &ctx);

	ut64 *addr_p;
	rz_vector_foreach (&to_remove, addr_p) {
		RzAbsIntMemSlot *slot = ht_up_find(a, *addr_p, NULL);
		ht_up_delete(a, *addr_p);
		mem_slot_free(inst, slot);
	}
	rz_vector_fini(&to_remove);
	return ctx.changed;
}

typedef struct mem_eq_ctx_t {
	const RzAbsIntInstance *inst;
	const HtUP /*<RzAbsIntMemSlot *>*/ *b;
	bool eq;
} MemEqCtx;

static bool mem_eq_cb(void *user, const ut64 k, const void *v) {
	(void)k;
	MemEqCtx *ctx = user;
	const RzAbsIntMemSlot *slot_a = v;
	const RzAbsIntMemSlot *slot_b = ht_up_find((HtUP *)ctx->b, slot_a->addr, NULL);
	if (!slot_b || slot_b->n_bits != slot_a->n_bits || !absint_val_eq(ctx->inst, slot_a->val, slot_b->val)) {
		ctx->eq = false;
		return false;
	}
	return true;
}

/**
 * \brief Check lattice equality of two abstract memory maps.
 */
RZ_IPI bool absint_mem_eq(RZ_NONNULL const RzAbsIntInstance *inst, RZ_NONNULL const HtUP /*<RzAbsIntMemSlot *>*/ *a, RZ_NONNULL const HtUP /*<RzAbsIntMemSlot *>*/ *b) {
	rz_return_val_if_fail(inst && a && b, false);
	ut32 sz_a = ht_up_size(a);
	if (sz_a != ht_up_size(b)) {
		return false;
	}
	if (sz_a == 0) {
		return true;
	}
	MemEqCtx ctx = {
		.inst = inst,
		.b = b,
		.eq = true
	};
	ht_up_foreach((HtUP *)a, mem_eq_cb, &ctx);
	return ctx.eq;
}

static int addr_u64_cmp(const void *a, const void *b, void *user) {
	(void)user;
	ut64 va = *(const ut64 *)a;
	ut64 vb = *(const ut64 *)b;
	return va < vb ? -1 : (va > vb ? 1 : 0);
}

static bool mem_collect_keys_cb(void *user, const ut64 k, const void *v) {
	(void)v;
	RzVector /*<ut64>*/ *addrs = user;
	ut64 addr = k;
	rz_vector_push(addrs, &addr);
	return true;
}

/**
 * \brief Format tracked abstract memory slots into \p sb in ascending address order.
 */
RZ_IPI bool absint_mem_as_str(RZ_NONNULL const RzAbsIntInstance *inst, RZ_NONNULL const HtUP /*<RzAbsIntMemSlot *>*/ *mem, RZ_NONNULL RZ_OUT RzStrBuf *sb) {
	rz_return_val_if_fail(inst && mem && sb, false);
	if (ht_up_size(mem) == 0) {
		return true;
	}
	RzVector /*<ut64>*/ addrs;
	rz_vector_init(&addrs, sizeof(ut64), NULL, NULL);
	ht_up_foreach((HtUP *)mem, mem_collect_keys_cb, &addrs);
	rz_vector_sort(&addrs, addr_u64_cmp, false, NULL);

	rz_strbuf_append(sb, "\nMemory\n\n");
	ut64 *addr_p;
	rz_vector_foreach (&addrs, addr_p) {
		const RzAbsIntMemSlot *slot = ht_up_find((HtUP *)mem, *addr_p, NULL);
		rz_strbuf_appendf(sb, "\t[0x%" PFMT64x ":%" PFMT32u "b] = ", slot->addr, slot->n_bits);
		val_domain(inst)->val_as_str(slot->val, sb);
		rz_strbuf_append(sb, "\n");
	}
	rz_vector_fini(&addrs);
	return true;
}

typedef struct mem_overlap_ctx_t {
	ut64 addr;
	ut64 st_bytes;
	RzVector /*<ut64>*/ *overlapping;
} MemOverlapCtx;

static bool mem_overlap_cb(void *user, const ut64 k, const void *v) {
	(void)k;
	MemOverlapCtx *ctx = user;
	const RzAbsIntMemSlot *slot = v;
	ut64 slot_bytes = rz_absint_bits_to_bytes(slot->n_bits);
	if (ranges_overlap(ctx->addr, ctx->st_bytes, slot->addr, slot_bytes)) {
		ut64 saddr = slot->addr;
		rz_vector_push(ctx->overlapping, &saddr);
	}
	return true;
}

/**
 * \brief Record a concrete-address store into \p state->mem.
 *
 * Invalidates all existing slots overlapping `[addr, addr + bytes(n_bits))`.
 * If \p src is non-top and the slot budget RZ_ABSINT_MEM_MAX_SLOTS is not
 * exhausted, inserts a cloned slot; otherwise leaves the slot absent (top).
 */
RZ_IPI void absint_mem_store(RZ_NONNULL const RzAbsIntInstance *inst, RZ_NONNULL RzAbsIntState *state, ut64 addr, ut32 n_bits, RZ_NONNULL const RzAbsIntVal *src) {
	rz_return_if_fail(inst && state && state->mem && src);
	ut64 st_bytes = rz_absint_bits_to_bytes(n_bits);
	if (n_bits == 0 || UT64_ADD_OVFCHK(addr, st_bytes)) {
		absint_mem_clear(inst, state->mem);
		return;
	}

	const RzAbsIntValueDomain *dom = val_domain(inst);

	// Fast path: exact (addr, n_bits) overwrite on a disjoint slot map cannot
	// overlap any other slot, so update in place (or delete on top) without scanning.
	RzAbsIntMemSlot *existing = ht_up_find(state->mem, addr, NULL);
	if (existing && existing->n_bits == n_bits) {
		if (dom->is_top(src)) {
			ht_up_delete(state->mem, addr);
			mem_slot_free(inst, existing);
		} else {
			dom->copy(existing->val, src);
		}
		return;
	}

	// Remove every existing slot whose byte range overlaps this store.
	if (ht_up_size(state->mem) > 0) {
		RzVector /*<ut64>*/ overlapping;
		rz_vector_init(&overlapping, sizeof(ut64), NULL, NULL);
		MemOverlapCtx octx = {
			.addr = addr,
			.st_bytes = st_bytes,
			.overlapping = &overlapping
		};
		ht_up_foreach(state->mem, mem_overlap_cb, &octx);
		ut64 *k;
		rz_vector_foreach (&overlapping, k) {
			RzAbsIntMemSlot *slot = ht_up_find(state->mem, *k, NULL);
			ht_up_delete(state->mem, *k);
			mem_slot_free(inst, slot);
		}
		rz_vector_fini(&overlapping);
	}

	if (dom->is_top(src) || ht_up_size(state->mem) >= RZ_ABSINT_MEM_MAX_SLOTS) {
		// Sound widening: top values and excess slots remain absent (top).
		return;
	}

	RzAbsIntMemSlot *slot = RZ_NEW0(RzAbsIntMemSlot);
	RzAbsIntVal *val = slot ? dom->val_new_top() : NULL;
	if (!val) {
		free(slot);
		return;
	}
	slot->addr = addr;
	slot->n_bits = n_bits;
	slot->val = val;
	dom->copy(slot->val, src);
	if (!ht_up_insert(state->mem, addr, slot)) {
		mem_slot_free(inst, slot);
	}
}

/**
 * \brief Try to satisfy a load at `(addr, n_bits)` from \p state->mem.
 *
 * \return True if an exact-width tracked slot matched and was copied to \p out.
 */
RZ_IPI bool absint_mem_load(RZ_NONNULL const RzAbsIntInstance *inst, RZ_NONNULL const RzAbsIntState *state, ut64 addr, ut32 n_bits, RZ_NONNULL RZ_OUT RzAbsIntVal *out) {
	rz_return_val_if_fail(inst && state && state->mem && out, false);
	const RzAbsIntMemSlot *slot = ht_up_find(state->mem, addr, NULL);
	if (!slot || slot->n_bits != n_bits) {
		return false;
	}
	val_domain(inst)->copy(out, slot->val);
	return true;
}

static ut32 pure_bit_width_rec(const RzAbsIntInstance *inst, const RzILOpPure *pure, ut32 depth) {
	if (!pure || depth >= RZ_ABSINT_PURE_WIDTH_MAX_DEPTH) {
		return 0;
	}
	switch (pure->code) {
	case RZ_IL_OP_BITV:
		return pure->op.bitv.value ? rz_bv_len(pure->op.bitv.value) : 0;
	case RZ_IL_OP_CAST:
		return pure->op.cast.length;
	case RZ_IL_OP_FCAST_INT:
		return pure->op.fcast_int.length;
	case RZ_IL_OP_FCAST_SINT:
		return pure->op.fcast_sint.length;
	case RZ_IL_OP_LOAD:
		return CHAR_BIT;
	case RZ_IL_OP_LOADW:
		return pure->op.loadw.n_bits;
	case RZ_IL_OP_VAR:
		if (pure->op.var.kind == RZ_IL_VAR_KIND_GLOBAL) {
			bool found = false;
			ut64 bits = ht_uu_find(inst->var_bit_widths, pure->op.var.hash, &found);
			return found ? (ut32)bits : 0;
		}
		return 0;
	case RZ_IL_OP_NEG:
	case RZ_IL_OP_LOGNOT:
		return pure_bit_width_rec(inst, pure->op.unop.x, depth + 1);
	case RZ_IL_OP_ADD:
	case RZ_IL_OP_SUB:
	case RZ_IL_OP_MUL:
	case RZ_IL_OP_DIV:
	case RZ_IL_OP_SDIV:
	case RZ_IL_OP_MOD:
	case RZ_IL_OP_SMOD:
	case RZ_IL_OP_LOGAND:
	case RZ_IL_OP_LOGOR:
	case RZ_IL_OP_LOGXOR: {
		ut32 w = pure_bit_width_rec(inst, pure->op.binop.x, depth + 1);
		return w ? w : pure_bit_width_rec(inst, pure->op.binop.y, depth + 1);
	}
	case RZ_IL_OP_SHIFTL:
	case RZ_IL_OP_SHIFTR:
		return pure_bit_width_rec(inst, pure->op.shift.x, depth + 1);
	case RZ_IL_OP_APPEND: {
		ut32 hi = pure_bit_width_rec(inst, pure->op.append.high, depth + 1);
		ut32 lo = pure_bit_width_rec(inst, pure->op.append.low, depth + 1);
		if (!hi || !lo || UT32_ADD_OVFCHK(hi, lo)) {
			return 0;
		}
		return hi + lo;
	}
	case RZ_IL_OP_ITE: {
		ut32 w = pure_bit_width_rec(inst, pure->op.ite.x, depth + 1);
		return w ? w : pure_bit_width_rec(inst, pure->op.ite.y, depth + 1);
	}
	case RZ_IL_OP_LET:
		return pure_bit_width_rec(inst, pure->op.let.body, depth + 1);
	default:
		return 0;
	}
}

/**
 * \brief Statically infer the bit width of an RzIL pure bitvector expression.
 *
 * Used to preserve non-overlapping stack slots when storing a top value to a
 * concrete address. Returns 0 if the width cannot be determined.
 */
RZ_IPI ut32 absint_pure_bit_width(RZ_NONNULL const RzAbsIntInstance *inst, RZ_NULLABLE const RzILOpPure *pure) {
	rz_return_val_if_fail(inst, 0);
	return pure_bit_width_rec(inst, pure, 0);
}

/**
 * \brief Look up a tracked abstract memory slot at \p addr in \p state.
 *
 * \param state Abstract state to inspect.
 * \param addr Concrete address in IL memory 0.
 * \param n_bits_out Optional output receiving the slot width in bits.
 * \return Borrowed pointer to the stored abstract value, or NULL if absent (top).
 */
RZ_API RZ_BORROW RZ_NULLABLE const RzAbsIntVal *rz_absint_state_mem_get(RZ_NONNULL const RzAbsIntState *state, ut64 addr, RZ_NULLABLE RZ_OUT ut32 *n_bits_out) {
	rz_return_val_if_fail(state && state->mem, NULL);
	const RzAbsIntMemSlot *slot = ht_up_find(state->mem, addr, NULL);
	if (!slot) {
		return NULL;
	}
	if (n_bits_out) {
		*n_bits_out = slot->n_bits;
	}
	return slot->val;
}

/**
 * \brief Finalize the range sets owned by \p policy.
 */
RZ_API void rz_absint_mem_policy_fini(RZ_NULLABLE RzAbsIntMemPolicy *policy) {
	if (!policy) {
		return;
	}
	switch (policy->ro_mem.kind) {
	case RZ_ABSINT_MEM_RO_ALL:
		rz_sorted_merged_range_set_fini(&policy->ro_mem.all.exclude);
		break;
	case RZ_ABSINT_MEM_RO_NONE:
		rz_sorted_merged_range_set_fini(&policy->ro_mem.none.include);
		break;
	case RZ_ABSINT_MEM_RO_SOME:
		rz_sorted_merged_range_set_fini(&policy->ro_mem.some.include);
		rz_sorted_merged_range_set_fini(&policy->ro_mem.some.exclude);
		break;
	}
}
