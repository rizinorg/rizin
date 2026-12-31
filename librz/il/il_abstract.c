// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file
 * \brief Bounded known-bits and stack-slot abstract evaluator for RzIL
 */

#include <rz_il/rz_il_abstract.h>
#include <rz_util/ht_up.h>
#include <rz_util/rz_assert.h>
#include <rz_util/rz_str.h>
#include <rz_types_overflow.h>
#include <rz_vector.h>
#include <string.h>

typedef struct {
	st64 offset;
	ut8 zeros;
	ut8 ones;
} StackByteSlot;

typedef struct {
	st64 offset;
	ut32 width;
	st64 stack_delta;
} StackPtrSlot;

struct rz_il_abs_state_t {
	ut32 pc_width;
	bool big_endian;
	RzILAbsReadRoCb read_ro;
	void *read_ro_user;
	HtUP /*<RzILAbsVal *>*/ *globals;
	HtUP /*<RzILAbsVal *>*/ *locals;
	HtUP /*<RzILAbsVal *>*/ *lets;
	StackByteSlot stack_bytes[RZ_IL_ABS_MAX_STACK_BYTES];
	size_t n_stack_bytes;
	StackPtrSlot stack_ptrs[RZ_IL_ABS_MAX_STACK_PTRS];
	size_t n_stack_ptrs;
};

static inline ut64 width_mask(ut32 width) {
	if (width == 0) {
		return 0;
	}
	if (width >= 64) {
		return UT64_MAX;
	}
	return (1ULL << width) - 1ULL;
}

static inline st64 sign_extend_u64(ut64 v, ut32 width) {
	if (width == 0 || width >= 64) {
		return (st64)v;
	}
	ut64 sign = 1ULL << (width - 1);
	ut64 m = width_mask(width);
	v &= m;
	if (v & sign) {
		return (st64)(v | ~m);
	}
	return (st64)v;
}

static inline ut32 ctz_known_zero(ut64 zeros, ut32 width) {
	ut32 count = 0;
	while (count < width && ((zeros >> count) & 1ULL)) {
		count++;
	}
	return count;
}

static void val_reset_heap(RzILAbsVal *val) {
	if (val->kind == RZ_IL_ABS_KNOWN_BITS && val->width > 64) {
		rz_bv_free(val->data.bits.bv_zeros);
		rz_bv_free(val->data.bits.bv_ones);
		val->data.bits.bv_zeros = NULL;
		val->data.bits.bv_ones = NULL;
	}
}

static void abs_val_free_cb(void *val) {
	if (!val) {
		return;
	}
	RzILAbsVal *v = val;
	rz_il_abs_val_fini(v);
	free(v);
}

static inline void val_normalize_u64(RzILAbsVal *val) {
	if (val->kind != RZ_IL_ABS_KNOWN_BITS || val->width > 64) {
		return;
	}
	ut64 m = width_mask(val->width);
	val->data.bits.zeros &= m;
	val->data.bits.ones &= m;
	ut64 conflict = val->data.bits.zeros & val->data.bits.ones;
	if (conflict) {
		val->data.bits.zeros &= ~conflict;
		val->data.bits.ones &= ~conflict;
	}
	if (val->width == 0 || (val->data.bits.zeros == 0 && val->data.bits.ones == 0)) {
		val->kind = RZ_IL_ABS_TOP;
	}
}

/**
 * \brief Initialize \p val as TOP with optional bit width \p width.
 */
RZ_API void rz_il_abs_val_init_top(RZ_OUT RZ_NONNULL RzILAbsVal *val, ut32 width) {
	rz_return_if_fail(val);
	memset(val, 0, sizeof(*val));
	val->kind = RZ_IL_ABS_TOP;
	val->width = width;
}

/**
 * \brief Initialize \p val as a concrete constant of bit width \p width (1..64).
 */
RZ_API void rz_il_abs_val_init_const(RZ_OUT RZ_NONNULL RzILAbsVal *val, ut32 width, ut64 c) {
	rz_return_if_fail(val);
	memset(val, 0, sizeof(*val));
	if (width == 0 || width > 64) {
		val->kind = RZ_IL_ABS_TOP;
		val->width = width;
		return;
	}
	ut64 m = width_mask(width);
	ut64 masked = c & m;
	val->kind = RZ_IL_ABS_KNOWN_BITS;
	val->width = width;
	val->data.bits.ones = masked;
	val->data.bits.zeros = (~masked) & m;
}

/**
 * \brief Initialize \p val with explicit known-zero and known-one bit masks (width 1..64).
 */
RZ_API void rz_il_abs_val_init_known_bits(RZ_OUT RZ_NONNULL RzILAbsVal *val, ut32 width, ut64 zeros, ut64 ones) {
	rz_return_if_fail(val);
	memset(val, 0, sizeof(*val));
	if (width == 0 || width > 64) {
		val->kind = RZ_IL_ABS_TOP;
		val->width = width;
		return;
	}
	val->kind = RZ_IL_ABS_KNOWN_BITS;
	val->width = width;
	val->data.bits.zeros = zeros;
	val->data.bits.ones = ones;
	val_normalize_u64(val);
}

/**
 * \brief Initialize \p val as a concrete bitvector constant from \p bv (supports > 64 bits).
 */
RZ_API bool rz_il_abs_val_init_bv(RZ_OUT RZ_NONNULL RzILAbsVal *val, RZ_NONNULL const RzBitVector *bv) {
	rz_return_val_if_fail(val && bv, false);
	ut32 len = rz_bv_len(bv);
	if (len == 0) {
		rz_il_abs_val_init_top(val, 0);
		return true;
	}
	if (len <= 64) {
		rz_il_abs_val_init_const(val, len, rz_bv_to_ut64(bv));
		return true;
	}
	memset(val, 0, sizeof(*val));
	RzBitVector *ones = rz_bv_dup(bv);
	if (!ones) {
		return false;
	}
	RzBitVector *zeros = rz_bv_dup(bv);
	if (!zeros) {
		rz_bv_free(ones);
		return false;
	}
	if (!rz_bv_not_inplace(zeros)) {
		rz_bv_free(ones);
		rz_bv_free(zeros);
		return false;
	}
	val->kind = RZ_IL_ABS_KNOWN_BITS;
	val->width = len;
	val->data.bits.bv_ones = ones;
	val->data.bits.bv_zeros = zeros;
	return true;
}

/**
 * \brief Initialize \p val as a boolean abstract value.
 */
RZ_API void rz_il_abs_val_init_bool(RZ_OUT RZ_NONNULL RzILAbsVal *val, bool may_be_false, bool may_be_true) {
	rz_return_if_fail(val);
	memset(val, 0, sizeof(*val));
	if (!may_be_false && !may_be_true) {
		val->kind = RZ_IL_ABS_TOP;
		val->width = 1;
		return;
	}
	val->kind = RZ_IL_ABS_BOOL;
	val->width = 1;
	val->data.b.may_be_false = may_be_false;
	val->data.b.may_be_true = may_be_true;
}

/**
 * \brief Initialize \p val as a concrete boolean constant.
 */
RZ_API void rz_il_abs_val_init_const_bool(RZ_OUT RZ_NONNULL RzILAbsVal *val, bool b) {
	rz_il_abs_val_init_bool(val, !b, b);
}

/**
 * \brief Initialize \p val as a symbolic stack-pointer offset SP_0 + \p delta.
 */
RZ_API void rz_il_abs_val_init_stack_off(RZ_OUT RZ_NONNULL RzILAbsVal *val, ut32 width, st64 delta) {
	rz_return_if_fail(val);
	memset(val, 0, sizeof(*val));
	if (width == 0 || width > 64) {
		val->kind = RZ_IL_ABS_TOP;
		val->width = width;
		return;
	}
	val->kind = RZ_IL_ABS_STACK_OFF;
	val->width = width;
	val->data.stack_delta = sign_extend_u64((ut64)delta, width);
}

/**
 * \brief Release any heap storage held by \p val.
 */
RZ_API void rz_il_abs_val_fini(RZ_NULLABLE RzILAbsVal *val) {
	if (!val) {
		return;
	}
	val_reset_heap(val);
	memset(val, 0, sizeof(*val));
}

/**
 * \brief Deep-copy \p src into an uninitialized or previously finalized \p dst.
 */
RZ_API bool rz_il_abs_val_copy(RZ_OUT RZ_NONNULL RzILAbsVal *dst, RZ_NONNULL const RzILAbsVal *src) {
	rz_return_val_if_fail(dst && src, false);
	if (dst == src) {
		return true;
	}
	if (src->kind == RZ_IL_ABS_KNOWN_BITS && src->width > 64) {
		RzBitVector *z = src->data.bits.bv_zeros ? rz_bv_dup(src->data.bits.bv_zeros) : NULL;
		RzBitVector *o = src->data.bits.bv_ones ? rz_bv_dup(src->data.bits.bv_ones) : NULL;
		if ((src->data.bits.bv_zeros && !z) || (src->data.bits.bv_ones && !o)) {
			rz_bv_free(z);
			rz_bv_free(o);
			return false;
		}
		memset(dst, 0, sizeof(*dst));
		dst->kind = RZ_IL_ABS_KNOWN_BITS;
		dst->width = src->width;
		dst->data.bits.bv_zeros = z;
		dst->data.bits.bv_ones = o;
		return true;
	}
	*dst = *src;
	return true;
}

static bool val_assign(RzILAbsVal *dst, const RzILAbsVal *src) {
	if (dst == src) {
		return true;
	}
	RzILAbsVal tmp;
	if (!rz_il_abs_val_copy(&tmp, src)) {
		return false;
	}
	rz_il_abs_val_fini(dst);
	*dst = tmp;
	return true;
}

static void val_set_top_preserve_width(RzILAbsVal *val, ut32 width) {
	val_reset_heap(val);
	rz_il_abs_val_init_top(val, width);
}

static void val_normalize_wide(RzILAbsVal *val) {
	if (val->kind != RZ_IL_ABS_KNOWN_BITS || val->width <= 64) {
		return;
	}
	if (!val->data.bits.bv_zeros || !val->data.bits.bv_ones) {
		val_set_top_preserve_width(val, val->width);
		return;
	}
	if (rz_bv_is_zero_vector(val->data.bits.bv_zeros) &&
		rz_bv_is_zero_vector(val->data.bits.bv_ones)) {
		val_set_top_preserve_width(val, val->width);
	}
}

static void val_init_const_fill(RzILAbsVal *val, ut32 width, bool all_ones) {
	if (width == 0) {
		rz_il_abs_val_init_top(val, 0);
		return;
	}
	if (width <= 64) {
		rz_il_abs_val_init_const(val, width, all_ones ? width_mask(width) : 0ULL);
		return;
	}
	RzBitVector *bv = rz_bv_new(width);
	if (!bv) {
		rz_il_abs_val_init_top(val, width);
		return;
	}
	if (all_ones) {
		rz_bv_set_all(bv, true);
	}
	if (!rz_il_abs_val_init_bv(val, bv)) {
		rz_il_abs_val_init_top(val, width);
	}
	rz_bv_free(bv);
}

/**
 * \brief Return true if \p val carries no bit or boolean constraints.
 */
RZ_API bool rz_il_abs_val_is_top(RZ_NONNULL const RzILAbsVal *val) {
	rz_return_val_if_fail(val, true);
	switch (val->kind) {
	case RZ_IL_ABS_TOP:
		return true;
	case RZ_IL_ABS_BOOL:
		return val->data.b.may_be_false && val->data.b.may_be_true;
	case RZ_IL_ABS_STACK_OFF:
		return false;
	case RZ_IL_ABS_KNOWN_BITS:
		if (val->width == 0) {
			return true;
		}
		if (val->width <= 64) {
			return val->data.bits.zeros == 0 && val->data.bits.ones == 0;
		}
		return (!val->data.bits.bv_zeros || rz_bv_is_zero_vector(val->data.bits.bv_zeros)) &&
			(!val->data.bits.bv_ones || rz_bv_is_zero_vector(val->data.bits.bv_ones));
	default:
		return true;
	}
}

/**
 * \brief Return true if \p val represents a single concrete bitvector of width <= 64.
 */
RZ_API bool rz_il_abs_val_is_const_u64(RZ_NONNULL const RzILAbsVal *val, RZ_NULLABLE RZ_OUT ut64 *out) {
	rz_return_val_if_fail(val, false);
	if (val->kind == RZ_IL_ABS_BOOL) {
		if (val->data.b.may_be_true != val->data.b.may_be_false) {
			if (out) {
				*out = val->data.b.may_be_true ? 1ULL : 0ULL;
			}
			return true;
		}
		return false;
	}
	if (val->kind != RZ_IL_ABS_KNOWN_BITS || val->width == 0 || val->width > 64) {
		return false;
	}
	ut64 m = width_mask(val->width);
	if (((val->data.bits.zeros | val->data.bits.ones) & m) != m) {
		return false;
	}
	if (out) {
		*out = val->data.bits.ones & m;
	}
	return true;
}

/**
 * \brief Concretize \p val into \p out if it represents a single constant bitvector.
 */
RZ_API bool rz_il_abs_val_to_bv(RZ_NONNULL const RzILAbsVal *val, RZ_NULLABLE RZ_OUT RzBitVector *out) {
	rz_return_val_if_fail(val, false);
	if (val->kind == RZ_IL_ABS_BOOL) {
		if (val->data.b.may_be_true == val->data.b.may_be_false) {
			return false;
		}
		if (out) {
			if (!rz_bv_cast_inplace(out, 1, false)) {
				return false;
			}
			rz_bv_set_from_ut64(out, val->data.b.may_be_true ? 1ULL : 0ULL);
		}
		return true;
	}
	if (val->kind != RZ_IL_ABS_KNOWN_BITS || val->width == 0) {
		return false;
	}
	if (val->width <= 64) {
		ut64 c = 0;
		if (!rz_il_abs_val_is_const_u64(val, &c)) {
			return false;
		}
		if (out) {
			if (!rz_bv_cast_inplace(out, val->width, false)) {
				return false;
			}
			rz_bv_set_from_ut64(out, c);
		}
		return true;
	}
	if (!val->data.bits.bv_zeros || !val->data.bits.bv_ones) {
		return false;
	}
	RzBitVector *known = rz_bv_or(val->data.bits.bv_zeros, val->data.bits.bv_ones);
	if (!known) {
		return false;
	}
	bool all_known = rz_bv_is_all_one(known);
	rz_bv_free(known);
	if (!all_known) {
		return false;
	}
	if (out) {
		if (!rz_bv_cast_inplace(out, val->width, false)) {
			return false;
		}
		rz_bv_copy(out, val->data.bits.bv_ones);
	}
	return true;
}

/**
 * \brief Return true if the concrete set of \p val may evaluate to boolean \p target.
 */
RZ_API bool rz_il_abs_val_may_be_bool(RZ_NONNULL const RzILAbsVal *val, bool target) {
	rz_return_val_if_fail(val, true);
	if (val->kind == RZ_IL_ABS_BOOL) {
		return target ? val->data.b.may_be_true : val->data.b.may_be_false;
	}
	if (val->kind == RZ_IL_ABS_KNOWN_BITS && val->width == 1) {
		if (val->data.bits.ones & 1ULL) {
			return target;
		}
		if (val->data.bits.zeros & 1ULL) {
			return !target;
		}
	}
	return true;
}

/**
 * \brief Append a human-readable representation of \p val to \p sb.
 */
RZ_API bool rz_il_abs_val_as_str(RZ_NONNULL const RzILAbsVal *val, RZ_NONNULL RZ_OUT RzStrBuf *sb) {
	rz_return_val_if_fail(val && sb, false);
	if (rz_il_abs_val_is_top(val)) {
		return rz_strbuf_append(sb, "TOP");
	}
	if (val->kind == RZ_IL_ABS_BOOL) {
		return rz_strbuf_append(sb, val->data.b.may_be_true ? "true" : "false");
	}
	if (val->kind == RZ_IL_ABS_STACK_OFF) {
		if (val->data.stack_delta >= 0) {
			return rz_strbuf_appendf(sb, "SP+0x%" PFMT64x, (ut64)val->data.stack_delta);
		}
		ut64 mag = (ut64)0 - (ut64)val->data.stack_delta;
		return rz_strbuf_appendf(sb, "SP-0x%" PFMT64x, mag);
	}
	ut64 c = 0;
	if (rz_il_abs_val_is_const_u64(val, &c)) {
		return rz_strbuf_appendf(sb, "0x%" PFMT64x, c);
	}
	if (val->width <= 64) {
		ut64 known = (val->data.bits.zeros | val->data.bits.ones) & width_mask(val->width);
		return rz_strbuf_appendf(sb, "kb(w=%u,val=0x%" PFMT64x ",mask=0x%" PFMT64x ")",
			val->width, val->data.bits.ones, known);
	}
	RzBitVector bv = { 0 };
	if (!rz_bv_init(&bv, val->width)) {
		return false;
	}
	bool ok = false;
	if (rz_il_abs_val_to_bv(val, &bv)) {
		char *hex = rz_bv_as_hex_string(&bv, false);
		if (hex) {
			ok = rz_strbuf_append(sb, hex);
			free(hex);
		}
	} else {
		ok = rz_strbuf_appendf(sb, "kb(w=%u)", val->width);
	}
	rz_bv_fini(&bv);
	return ok;
}

static bool extract_bits_u64(const RzILAbsVal *val, ut32 *width, ut64 *zeros, ut64 *ones) {
	if (val->kind == RZ_IL_ABS_KNOWN_BITS && val->width > 0 && val->width <= 64) {
		*width = val->width;
		*zeros = val->data.bits.zeros;
		*ones = val->data.bits.ones;
		return true;
	}
	if (val->kind == RZ_IL_ABS_BOOL) {
		*width = 1;
		*zeros = (!val->data.b.may_be_true && val->data.b.may_be_false) ? 1ULL : 0ULL;
		*ones = (val->data.b.may_be_true && !val->data.b.may_be_false) ? 1ULL : 0ULL;
		return true;
	}
	if (val->kind == RZ_IL_ABS_TOP && val->width > 0 && val->width <= 64) {
		*width = val->width;
		*zeros = 0;
		*ones = 0;
		return true;
	}
	return false;
}

/**
 * \brief Compute least upper bound \p a = join(\p a, \p b). Returns true if \p a changed.
 */
RZ_API bool rz_il_abs_val_join(RZ_INOUT RZ_NONNULL RzILAbsVal *a, RZ_NONNULL const RzILAbsVal *b) {
	rz_return_val_if_fail(a && b, false);
	if (rz_il_abs_val_is_top(a)) {
		if ((a->width != 0 && a->width != b->width) ||
			(a->kind == RZ_IL_ABS_BOOL && b->kind != RZ_IL_ABS_BOOL)) {
			val_set_top_preserve_width(a, 0);
			return true;
		}
		return false;
	}
	if (rz_il_abs_val_is_top(b)) {
		ut32 w = (a->width == b->width &&
				 !(b->kind == RZ_IL_ABS_BOOL && a->kind != RZ_IL_ABS_BOOL))
			? a->width
			: 0;
		val_set_top_preserve_width(a, w);
		return true;
	}
	if (a->kind == RZ_IL_ABS_BOOL && b->kind == RZ_IL_ABS_BOOL) {
		bool nt = a->data.b.may_be_true || b->data.b.may_be_true;
		bool nf = a->data.b.may_be_false || b->data.b.may_be_false;
		bool changed = (nt != a->data.b.may_be_true) || (nf != a->data.b.may_be_false);
		a->data.b.may_be_true = nt;
		a->data.b.may_be_false = nf;
		return changed;
	}
	if (a->kind == RZ_IL_ABS_STACK_OFF && b->kind == RZ_IL_ABS_STACK_OFF) {
		if (a->width == b->width && a->data.stack_delta == b->data.stack_delta) {
			return false;
		}
		ut32 w = (a->width == b->width) ? a->width : 0;
		val_set_top_preserve_width(a, w);
		return true;
	}
	if (a->kind == RZ_IL_ABS_KNOWN_BITS && b->kind == RZ_IL_ABS_KNOWN_BITS && a->width == b->width) {
		if (a->width <= 64) {
			ut64 nz = a->data.bits.zeros & b->data.bits.zeros;
			ut64 no = a->data.bits.ones & b->data.bits.ones;
			bool changed = (nz != a->data.bits.zeros) || (no != a->data.bits.ones);
			a->data.bits.zeros = nz;
			a->data.bits.ones = no;
			val_normalize_u64(a);
			return changed;
		}
		if (a->data.bits.bv_zeros && a->data.bits.bv_ones &&
			b->data.bits.bv_zeros && b->data.bits.bv_ones) {
			RzBitVector *nz = rz_bv_and(a->data.bits.bv_zeros, b->data.bits.bv_zeros);
			RzBitVector *no = rz_bv_and(a->data.bits.bv_ones, b->data.bits.bv_ones);
			if (!nz || !no) {
				rz_bv_free(nz);
				rz_bv_free(no);
				val_set_top_preserve_width(a, a->width);
				return true;
			}
			bool changed = !rz_bv_eq(nz, a->data.bits.bv_zeros) || !rz_bv_eq(no, a->data.bits.bv_ones);
			rz_bv_free(a->data.bits.bv_zeros);
			rz_bv_free(a->data.bits.bv_ones);
			a->data.bits.bv_zeros = nz;
			a->data.bits.bv_ones = no;
			val_normalize_wide(a);
			return changed;
		}
	}
	ut32 w = (a->width == b->width &&
			 (a->kind == RZ_IL_ABS_BOOL) == (b->kind == RZ_IL_ABS_BOOL))
		? a->width
		: 0;
	val_set_top_preserve_width(a, w);
	return true;
}

static void kb_add_carry_u64(ut32 width, ut64 z1, ut64 o1, ut64 z2, ut64 o2, ut64 carry_in,
	ut64 *out_z, ut64 *out_o) {
	ut64 m = width_mask(width);
	ut64 min1 = o1 & m;
	ut64 max1 = (~z1) & m;
	ut64 min2 = o2 & m;
	ut64 max2 = (~z2) & m;
	ut64 u1 = (~(z1 | o1)) & m;
	ut64 u2 = (~(z2 | o2)) & m;

	ut64 sum_min = (min1 + min2 + carry_in) & m;
	ut64 sum_max = (max1 + max2 + carry_in) & m;
	ut64 carry_min = (sum_min ^ min1 ^ min2) & m;
	ut64 carry_max = (sum_max ^ max1 ^ max2) & m;
	ut64 unknown = (u1 | u2 | (carry_min ^ carry_max)) & m;
	ut64 known = (~unknown) & m;
	*out_o = sum_min & known;
	*out_z = (~sum_min) & known;
}

/**
 * \brief Evaluate a unary RzIL pure operation in place on \p val.
 */
RZ_API void rz_il_abs_val_eval_unop(RzILOpPureCode code, RZ_INOUT RZ_NONNULL RzILAbsVal *val) {
	rz_return_if_fail(val);
	if (code == RZ_IL_OP_INV) {
		if (val->kind == RZ_IL_ABS_BOOL) {
			bool t = val->data.b.may_be_true;
			val->data.b.may_be_true = val->data.b.may_be_false;
			val->data.b.may_be_false = t;
		} else if (val->kind == RZ_IL_ABS_KNOWN_BITS && val->width == 1) {
			ut64 z = val->data.bits.zeros & 1ULL;
			ut64 o = val->data.bits.ones & 1ULL;
			rz_il_abs_val_init_bool(val, o != 0 || z == 0, z != 0 || o == 0);
		} else {
			val_set_top_preserve_width(val, 1);
		}
		return;
	}

	if (val->kind == RZ_IL_ABS_KNOWN_BITS && val->width > 64) {
		if (!val->data.bits.bv_zeros || !val->data.bits.bv_ones) {
			bool is_bool_op = (code == RZ_IL_OP_IS_ZERO || code == RZ_IL_OP_LSB || code == RZ_IL_OP_MSB);
			val_set_top_preserve_width(val, is_bool_op ? 1 : val->width);
			return;
		}
		switch (code) {
		case RZ_IL_OP_LOGNOT: {
			RzBitVector *tmp = val->data.bits.bv_zeros;
			val->data.bits.bv_zeros = val->data.bits.bv_ones;
			val->data.bits.bv_ones = tmp;
			val_normalize_wide(val);
			return;
		}
		case RZ_IL_OP_IS_ZERO: {
			bool has_one = !rz_bv_is_zero_vector(val->data.bits.bv_ones);
			bool all_zero = !has_one && rz_bv_is_all_one(val->data.bits.bv_zeros);
			val_reset_heap(val);
			if (has_one) {
				rz_il_abs_val_init_const_bool(val, false);
			} else if (all_zero) {
				rz_il_abs_val_init_const_bool(val, true);
			} else {
				rz_il_abs_val_init_bool(val, true, true);
			}
			return;
		}
		case RZ_IL_OP_LSB: {
			bool is_one = rz_bv_lsb(val->data.bits.bv_ones);
			bool is_zero = rz_bv_lsb(val->data.bits.bv_zeros);
			val_reset_heap(val);
			if (is_one) {
				rz_il_abs_val_init_const_bool(val, true);
			} else if (is_zero) {
				rz_il_abs_val_init_const_bool(val, false);
			} else {
				rz_il_abs_val_init_bool(val, true, true);
			}
			return;
		}
		case RZ_IL_OP_MSB: {
			bool is_one = rz_bv_msb(val->data.bits.bv_ones);
			bool is_zero = rz_bv_msb(val->data.bits.bv_zeros);
			val_reset_heap(val);
			if (is_one) {
				rz_il_abs_val_init_const_bool(val, true);
			} else if (is_zero) {
				rz_il_abs_val_init_const_bool(val, false);
			} else {
				rz_il_abs_val_init_bool(val, true, true);
			}
			return;
		}
		case RZ_IL_OP_NEG: {
			RzBitVector bv = { 0 };
			if (!rz_bv_init(&bv, val->width)) {
				val_set_top_preserve_width(val, val->width);
				return;
			}
			if (rz_il_abs_val_to_bv(val, &bv) && rz_bv_neg_inplace(&bv)) {
				val_reset_heap(val);
				if (!rz_il_abs_val_init_bv(val, &bv)) {
					rz_il_abs_val_init_top(val, rz_bv_len(&bv));
				}
			} else {
				val_set_top_preserve_width(val, val->width);
			}
			rz_bv_fini(&bv);
			return;
		}
		default:
			val_set_top_preserve_width(val, val->width);
			return;
		}
	}

	ut32 w = 0;
	ut64 z = 0, o = 0;
	if (!extract_bits_u64(val, &w, &z, &o)) {
		if (code == RZ_IL_OP_IS_ZERO || code == RZ_IL_OP_LSB || code == RZ_IL_OP_MSB) {
			val_set_top_preserve_width(val, 1);
		} else {
			val_set_top_preserve_width(val, val->width);
		}
		return;
	}
	ut64 m = width_mask(w);
	switch (code) {
	case RZ_IL_OP_LOGNOT:
		rz_il_abs_val_init_known_bits(val, w, o & m, z & m);
		break;
	case RZ_IL_OP_NEG: {
		ut64 rz = 0, ro = 0;
		kb_add_carry_u64(w, m, 0, o, z, 1ULL, &rz, &ro);
		rz_il_abs_val_init_known_bits(val, w, rz, ro);
		break;
	}
	case RZ_IL_OP_IS_ZERO:
		if (o & m) {
			rz_il_abs_val_init_const_bool(val, false);
		} else if ((z & m) == m) {
			rz_il_abs_val_init_const_bool(val, true);
		} else {
			rz_il_abs_val_init_bool(val, true, true);
		}
		break;
	case RZ_IL_OP_LSB:
		if (o & 1ULL) {
			rz_il_abs_val_init_const_bool(val, true);
		} else if (z & 1ULL) {
			rz_il_abs_val_init_const_bool(val, false);
		} else {
			rz_il_abs_val_init_bool(val, true, true);
		}
		break;
	case RZ_IL_OP_MSB: {
		ut64 bit = 1ULL << (w - 1);
		if (o & bit) {
			rz_il_abs_val_init_const_bool(val, true);
		} else if (z & bit) {
			rz_il_abs_val_init_const_bool(val, false);
		} else {
			rz_il_abs_val_init_bool(val, true, true);
		}
		break;
	}
	default:
		val_set_top_preserve_width(val, w);
		break;
	}
}

static bool eval_binop_wide_const(RzILOpPureCode code, RzILAbsVal *x, const RzILAbsVal *y) {
	RzBitVector xv = { 0 }, yv = { 0 };
	if (!rz_bv_init(&xv, x->width ? x->width : 64) ||
		!rz_bv_init(&yv, y->width ? y->width : 64)) {
		rz_bv_fini(&xv);
		rz_bv_fini(&yv);
		return false;
	}
	bool ok = rz_il_abs_val_to_bv(x, &xv) && rz_il_abs_val_to_bv(y, &yv);
	if (!ok || (code != RZ_IL_OP_APPEND && xv.len != yv.len)) {
		rz_bv_fini(&xv);
		rz_bv_fini(&yv);
		return false;
	}
	bool bool_res = false;
	bool is_bool = false;
	bool op_ok = true;
	RzBitVector *owned_res = NULL;
	switch (code) {
	case RZ_IL_OP_APPEND: {
		if (UT32_ADD_OVFCHK(xv.len, yv.len)) {
			op_ok = false;
			break;
		}
		owned_res = rz_bv_append(&xv, &yv);
		op_ok = (owned_res != NULL);
		break;
	}
	case RZ_IL_OP_LOGAND:
		op_ok = rz_bv_and_inplace(&xv, &yv);
		break;
	case RZ_IL_OP_LOGOR:
		op_ok = rz_bv_or_inplace(&xv, &yv);
		break;
	case RZ_IL_OP_LOGXOR:
		op_ok = rz_bv_xor_inplace(&xv, &yv);
		break;
	case RZ_IL_OP_ADD:
		op_ok = rz_bv_add_inplace(&xv, &yv, NULL);
		break;
	case RZ_IL_OP_SUB:
		op_ok = rz_bv_sub_inplace(&xv, &yv, NULL);
		break;
	case RZ_IL_OP_MUL:
		op_ok = rz_bv_mul_inplace(&xv, &yv);
		break;
	case RZ_IL_OP_DIV:
		op_ok = rz_bv_div_inplace(&xv, &yv);
		break;
	case RZ_IL_OP_MOD:
		op_ok = rz_bv_mod_inplace(&xv, &yv);
		break;
	case RZ_IL_OP_SDIV:
		owned_res = rz_bv_sdiv(&xv, &yv);
		op_ok = (owned_res != NULL);
		break;
	case RZ_IL_OP_SMOD:
		owned_res = rz_bv_smod(&xv, &yv);
		op_ok = (owned_res != NULL);
		break;
	case RZ_IL_OP_EQ:
		is_bool = true;
		bool_res = rz_bv_eq(&xv, &yv);
		break;
	case RZ_IL_OP_ULE:
		is_bool = true;
		bool_res = rz_bv_ule(&xv, &yv);
		break;
	case RZ_IL_OP_SLE:
		is_bool = true;
		bool_res = rz_bv_sle(&xv, &yv);
		break;
	default:
		rz_bv_fini(&xv);
		rz_bv_fini(&yv);
		return false;
	}
	if (!op_ok) {
		rz_bv_free(owned_res);
		rz_bv_fini(&xv);
		rz_bv_fini(&yv);
		return false;
	}
	const RzBitVector *res_bv = owned_res ? owned_res : &xv;
	val_reset_heap(x);
	if (is_bool) {
		rz_il_abs_val_init_const_bool(x, bool_res);
	} else if (!rz_il_abs_val_init_bv(x, res_bv)) {
		rz_il_abs_val_init_top(x, rz_bv_len(res_bv));
	}
	rz_bv_free(owned_res);
	rz_bv_fini(&xv);
	rz_bv_fini(&yv);
	return true;
}

static bool eval_binop_wide_known_bits(RzILOpPureCode code, RzILAbsVal *x, const RzILAbsVal *y) {
	if (code != RZ_IL_OP_LOGAND && code != RZ_IL_OP_LOGOR &&
		code != RZ_IL_OP_LOGXOR && code != RZ_IL_OP_EQ) {
		return false;
	}
	bool x_kb = (x->kind == RZ_IL_ABS_KNOWN_BITS && x->width > 64 &&
		x->data.bits.bv_zeros && x->data.bits.bv_ones);
	bool y_kb = (y->kind == RZ_IL_ABS_KNOWN_BITS && y->width > 64 &&
		y->data.bits.bv_zeros && y->data.bits.bv_ones);
	if (!x_kb && !y_kb) {
		return false;
	}
	ut32 w = x_kb ? x->width : y->width;
	if (x_kb && y_kb && x->width != y->width) {
		return false;
	}
	if (!x_kb && !(x->kind == RZ_IL_ABS_TOP && (x->width == 0 || x->width == w))) {
		return false;
	}
	if (!y_kb && !(y->kind == RZ_IL_ABS_TOP && (y->width == 0 || y->width == w))) {
		return false;
	}
	RzBitVector *zx = x_kb ? x->data.bits.bv_zeros : NULL;
	RzBitVector *ox = x_kb ? x->data.bits.bv_ones : NULL;
	RzBitVector *zy = y_kb ? y->data.bits.bv_zeros : NULL;
	RzBitVector *oy = y_kb ? y->data.bits.bv_ones : NULL;

	if (code == RZ_IL_OP_EQ) {
		if (!x_kb || !y_kb) {
			val_reset_heap(x);
			rz_il_abs_val_init_bool(x, true, true);
			return true;
		}
		RzBitVector *c1 = rz_bv_and(ox, zy);
		RzBitVector *c2 = rz_bv_and(zx, oy);
		if (!c1 || !c2) {
			rz_bv_free(c1);
			rz_bv_free(c2);
			return false;
		}
		bool conflict = !rz_bv_is_zero_vector(c1) || !rz_bv_is_zero_vector(c2);
		rz_bv_free(c1);
		rz_bv_free(c2);
		val_reset_heap(x);
		if (conflict) {
			rz_il_abs_val_init_const_bool(x, false);
		} else {
			rz_il_abs_val_init_bool(x, true, true);
		}
		return true;
	}

	RzBitVector *nz = NULL;
	RzBitVector *no = NULL;
	if (code == RZ_IL_OP_LOGAND) {
		nz = (x_kb && y_kb) ? rz_bv_or(zx, zy) : rz_bv_dup(x_kb ? zx : zy);
		no = (x_kb && y_kb) ? rz_bv_and(ox, oy) : rz_bv_new(w);
	} else if (code == RZ_IL_OP_LOGOR) {
		nz = (x_kb && y_kb) ? rz_bv_and(zx, zy) : rz_bv_new(w);
		no = (x_kb && y_kb) ? rz_bv_or(ox, oy) : rz_bv_dup(x_kb ? ox : oy);
	} else {
		if (!x_kb || !y_kb) {
			val_set_top_preserve_width(x, w);
			return true;
		}
		RzBitVector *t1 = rz_bv_and(zx, zy);
		RzBitVector *t2 = rz_bv_and(ox, oy);
		RzBitVector *t3 = rz_bv_and(zx, oy);
		RzBitVector *t4 = rz_bv_and(ox, zy);
		if (t1 && t2 && t3 && t4) {
			nz = rz_bv_or(t1, t2);
			no = rz_bv_or(t3, t4);
		}
		rz_bv_free(t1);
		rz_bv_free(t2);
		rz_bv_free(t3);
		rz_bv_free(t4);
	}
	if (!nz || !no) {
		rz_bv_free(nz);
		rz_bv_free(no);
		val_set_top_preserve_width(x, w);
		return true;
	}
	val_reset_heap(x);
	memset(x, 0, sizeof(*x));
	x->kind = RZ_IL_ABS_KNOWN_BITS;
	x->width = w;
	x->data.bits.bv_zeros = nz;
	x->data.bits.bv_ones = no;
	val_normalize_wide(x);
	return true;
}

/**
 * \brief Evaluate a binary RzIL pure operation in place, storing result into \p x.
 *
 * For RZ_IL_OP_APPEND, \p x is the low bitvector and \p y is the high bitvector.
 */
RZ_API void rz_il_abs_val_eval_binop(RzILOpPureCode code, RZ_INOUT RZ_NONNULL RzILAbsVal *x, RZ_NONNULL const RzILAbsVal *y) {
	rz_return_if_fail(x && y);

	/* Boolean ops */
	if (code == RZ_IL_OP_AND || code == RZ_IL_OP_OR || code == RZ_IL_OP_XOR) {
		bool xt = rz_il_abs_val_may_be_bool(x, true);
		bool xf = rz_il_abs_val_may_be_bool(x, false);
		bool yt = rz_il_abs_val_may_be_bool(y, true);
		bool yf = rz_il_abs_val_may_be_bool(y, false);
		val_reset_heap(x);
		if (code == RZ_IL_OP_AND) {
			rz_il_abs_val_init_bool(x, xf || yf, xt && yt);
		} else if (code == RZ_IL_OP_OR) {
			rz_il_abs_val_init_bool(x, xf && yf, xt || yt);
		} else {
			rz_il_abs_val_init_bool(x, (xf && yf) || (xt && yt), (xf && yt) || (xt && yf));
		}
		return;
	}

	/* Symbolic stack-offset arithmetic */
	if (x->kind == RZ_IL_ABS_STACK_OFF || y->kind == RZ_IL_ABS_STACK_OFF) {
		ut64 c = 0;
		if (code == RZ_IL_OP_ADD && x->kind == RZ_IL_ABS_STACK_OFF &&
			y->kind == RZ_IL_ABS_KNOWN_BITS && x->width == y->width &&
			rz_il_abs_val_is_const_u64(y, &c)) {
			st64 d = sign_extend_u64(c, y->width);
			ut64 new_delta = (ut64)x->data.stack_delta + (ut64)d;
			x->data.stack_delta = sign_extend_u64(new_delta, x->width);
			return;
		}
		if (code == RZ_IL_OP_ADD && y->kind == RZ_IL_ABS_STACK_OFF &&
			x->kind == RZ_IL_ABS_KNOWN_BITS && x->width == y->width &&
			rz_il_abs_val_is_const_u64(x, &c)) {
			st64 d = sign_extend_u64(c, x->width);
			ut64 new_delta = (ut64)y->data.stack_delta + (ut64)d;
			rz_il_abs_val_init_stack_off(x, y->width, sign_extend_u64(new_delta, y->width));
			return;
		}
		if (code == RZ_IL_OP_SUB && x->kind == RZ_IL_ABS_STACK_OFF &&
			y->kind == RZ_IL_ABS_KNOWN_BITS && x->width == y->width &&
			rz_il_abs_val_is_const_u64(y, &c)) {
			st64 d = sign_extend_u64(c, y->width);
			ut64 new_delta = (ut64)x->data.stack_delta - (ut64)d;
			x->data.stack_delta = sign_extend_u64(new_delta, x->width);
			return;
		}
		if (code == RZ_IL_OP_SUB && x->kind == RZ_IL_ABS_STACK_OFF && y->kind == RZ_IL_ABS_STACK_OFF && x->width == y->width) {
			ut64 diff = (ut64)x->data.stack_delta - (ut64)y->data.stack_delta;
			rz_il_abs_val_init_const(x, x->width, diff);
			return;
		}
		if (code == RZ_IL_OP_EQ && x->kind == RZ_IL_ABS_STACK_OFF && y->kind == RZ_IL_ABS_STACK_OFF && x->width == y->width) {
			ut64 m = width_mask(x->width);
			rz_il_abs_val_init_const_bool(x, ((ut64)x->data.stack_delta & m) == ((ut64)y->data.stack_delta & m));
			return;
		}
		bool is_cmp = (code == RZ_IL_OP_EQ || code == RZ_IL_OP_ULE || code == RZ_IL_OP_SLE);
		ut32 out_w = 0;
		if (is_cmp) {
			out_w = 1;
		} else if (code == RZ_IL_OP_APPEND) {
			out_w = (x->width && y->width && !UT32_ADD_OVFCHK(x->width, y->width))
				? (x->width + y->width)
				: 0;
		} else {
			out_w = x->width;
		}
		val_set_top_preserve_width(x, out_w);
		return;
	}

	/* Wide (>64-bit) path */
	if (x->width > 64 || y->width > 64 ||
		(code == RZ_IL_OP_APPEND && x->width > 0 && y->width > 0 &&
			(UT32_ADD_OVFCHK(x->width, y->width) || x->width + y->width > 64))) {
		if (!eval_binop_wide_const(code, x, y) && !eval_binop_wide_known_bits(code, x, y)) {
			bool is_cmp = (code == RZ_IL_OP_EQ || code == RZ_IL_OP_ULE || code == RZ_IL_OP_SLE);
			ut32 out_w = 0;
			if (is_cmp) {
				out_w = 1;
			} else if (code == RZ_IL_OP_APPEND) {
				out_w = (x->width && y->width && !UT32_ADD_OVFCHK(x->width, y->width))
					? (x->width + y->width)
					: 0;
			} else {
				out_w = x->width ? x->width : y->width;
			}
			val_set_top_preserve_width(x, out_w);
		}
		return;
	}

	ut32 wx = 0, wy = 0;
	ut64 zx = 0, ox = 0, zy = 0, oy = 0;
	bool has_x = extract_bits_u64(x, &wx, &zx, &ox);
	bool has_y = extract_bits_u64(y, &wy, &zy, &oy);
	if (code != RZ_IL_OP_APPEND) {
		if (!has_x && has_y && x->kind == RZ_IL_ABS_TOP && x->width == 0) {
			has_x = true;
			wx = wy;
			zx = 0;
			ox = 0;
		} else if (!has_y && has_x && y->kind == RZ_IL_ABS_TOP && y->width == 0) {
			has_y = true;
			wy = wx;
			zy = 0;
			oy = 0;
		}
	}
	if (!has_x || !has_y) {
		if (code == RZ_IL_OP_APPEND) {
			/* Combined APPEND width is wx + wy; if either side has unknown width,
			 * never narrow the result to the other operand's width. */
			val_set_top_preserve_width(x, 0);
			return;
		}
		bool is_cmp = (code == RZ_IL_OP_EQ || code == RZ_IL_OP_ULE || code == RZ_IL_OP_SLE);
		val_set_top_preserve_width(x, is_cmp ? 1 : (has_x ? wx : wy));
		return;
	}

	if (code == RZ_IL_OP_APPEND) {
		/* x is low (wx bits), y is high (wy bits), wx + wy <= 64 */
		ut32 nw = wx + wy;
		ut64 nz = zx | (wx < 64 ? (zy << wx) : 0);
		ut64 no = ox | (wx < 64 ? (oy << wx) : 0);
		rz_il_abs_val_init_known_bits(x, nw, nz, no);
		return;
	}

	if (wx != wy) {
		bool is_cmp = (code == RZ_IL_OP_EQ || code == RZ_IL_OP_ULE || code == RZ_IL_OP_SLE);
		val_set_top_preserve_width(x, is_cmp ? 1 : wx);
		return;
	}

	ut32 w = wx;
	ut64 m = width_mask(w);
	switch (code) {
	case RZ_IL_OP_LOGAND:
		rz_il_abs_val_init_known_bits(x, w, (zx | zy) & m, (ox & oy) & m);
		break;
	case RZ_IL_OP_LOGOR:
		rz_il_abs_val_init_known_bits(x, w, (zx & zy) & m, (ox | oy) & m);
		break;
	case RZ_IL_OP_LOGXOR:
		rz_il_abs_val_init_known_bits(x, w,
			((zx & zy) | (ox & oy)) & m,
			((zx & oy) | (ox & zy)) & m);
		break;
	case RZ_IL_OP_ADD: {
		ut64 rz = 0, ro = 0;
		kb_add_carry_u64(w, zx, ox, zy, oy, 0ULL, &rz, &ro);
		rz_il_abs_val_init_known_bits(x, w, rz, ro);
		break;
	}
	case RZ_IL_OP_SUB: {
		ut64 rz = 0, ro = 0;
		kb_add_carry_u64(w, zx, ox, oy, zy, 1ULL, &rz, &ro);
		rz_il_abs_val_init_known_bits(x, w, rz, ro);
		break;
	}
	case RZ_IL_OP_MUL: {
		ut64 cx = 0, cy = 0;
		if (rz_il_abs_val_is_const_u64(x, &cx) && rz_il_abs_val_is_const_u64(y, &cy)) {
			rz_il_abs_val_init_const(x, w, (cx * cy) & m);
			break;
		}
		ut32 tz = ctz_known_zero(zx, w) + ctz_known_zero(zy, w);
		if (tz >= w) {
			rz_il_abs_val_init_const(x, w, 0);
		} else if (tz > 0) {
			rz_il_abs_val_init_known_bits(x, w, width_mask(tz), 0);
		} else {
			rz_il_abs_val_init_top(x, w);
		}
		break;
	}
	case RZ_IL_OP_DIV: {
		ut64 cx = 0, cy = 0;
		if (rz_il_abs_val_is_const_u64(x, &cx) && rz_il_abs_val_is_const_u64(y, &cy)) {
			rz_il_abs_val_init_const(x, w, cy == 0 ? m : (cx / cy));
		} else {
			rz_il_abs_val_init_top(x, w);
		}
		break;
	}
	case RZ_IL_OP_MOD: {
		ut64 cx = 0, cy = 0;
		if (rz_il_abs_val_is_const_u64(x, &cx) && rz_il_abs_val_is_const_u64(y, &cy)) {
			rz_il_abs_val_init_const(x, w, cy == 0 ? cx : (cx % cy));
		} else {
			rz_il_abs_val_init_top(x, w);
		}
		break;
	}
	case RZ_IL_OP_SDIV:
	case RZ_IL_OP_SMOD: {
		ut64 cx = 0, cy = 0;
		if (rz_il_abs_val_is_const_u64(x, &cx) && rz_il_abs_val_is_const_u64(y, &cy)) {
			RzBitVector *bx = rz_bv_new_from_ut64(w, cx);
			RzBitVector *by = rz_bv_new_from_ut64(w, cy);
			RzBitVector *br = (bx && by)
				? (code == RZ_IL_OP_SDIV ? rz_bv_sdiv(bx, by) : rz_bv_smod(bx, by))
				: NULL;
			if (br) {
				rz_il_abs_val_init_const(x, w, rz_bv_to_ut64(br));
			} else {
				rz_il_abs_val_init_top(x, w);
			}
			rz_bv_free(bx);
			rz_bv_free(by);
			rz_bv_free(br);
		} else {
			rz_il_abs_val_init_top(x, w);
		}
		break;
	}
	case RZ_IL_OP_EQ:
		if (((ox & zy) | (zx & oy)) & m) {
			rz_il_abs_val_init_const_bool(x, false);
		} else if ((((zx | ox) & m) == m) && (((zy | oy) & m) == m) && ((ox & m) == (oy & m))) {
			rz_il_abs_val_init_const_bool(x, true);
		} else {
			rz_il_abs_val_init_bool(x, true, true);
		}
		break;
	case RZ_IL_OP_ULE: {
		ut64 min1 = ox & m;
		ut64 max1 = (~zx) & m;
		ut64 min2 = oy & m;
		ut64 max2 = (~zy) & m;
		if (max1 <= min2) {
			rz_il_abs_val_init_const_bool(x, true);
		} else if (min1 > max2) {
			rz_il_abs_val_init_const_bool(x, false);
		} else {
			rz_il_abs_val_init_bool(x, true, true);
		}
		break;
	}
	case RZ_IL_OP_SLE: {
		ut64 sign = 1ULL << (w - 1);
		ut64 low_m = sign - 1ULL;
		st64 smin1 = sign_extend_u64((ox & low_m) | ((~zx) & sign), w);
		st64 smax1 = sign_extend_u64(((~zx) & low_m) | (ox & sign), w);
		st64 smin2 = sign_extend_u64((oy & low_m) | ((~zy) & sign), w);
		st64 smax2 = sign_extend_u64(((~zy) & low_m) | (oy & sign), w);
		if (smax1 <= smin2) {
			rz_il_abs_val_init_const_bool(x, true);
		} else if (smin1 > smax2) {
			rz_il_abs_val_init_const_bool(x, false);
		} else {
			rz_il_abs_val_init_bool(x, true, true);
		}
		break;
	}
	default:
		rz_il_abs_val_init_top(x, w);
		break;
	}
}

/**
 * \brief Evaluate RZ_IL_OP_CAST of \p val to bit width \p length with fill bit \p fill.
 */
RZ_API void rz_il_abs_val_eval_cast(ut32 length, RZ_NONNULL const RzILAbsVal *fill, RZ_INOUT RZ_NONNULL RzILAbsVal *val) {
	rz_return_if_fail(fill && val);
	if (length == 0) {
		val_set_top_preserve_width(val, 0);
		return;
	}
	if (val->kind == RZ_IL_ABS_STACK_OFF) {
		if (length == val->width) {
			return;
		}
		val_set_top_preserve_width(val, length);
		return;
	}
	if (val->width > 64 || length > 64) {
		ut32 src_w = val->width ? val->width : 64;
		RzBitVector bv = { 0 };
		if (!rz_bv_init(&bv, src_w)) {
			val_set_top_preserve_width(val, length);
			return;
		}
		ut64 fc = 0;
		bool need_fill = (length > val->width);
		bool fill_ok = !need_fill || rz_il_abs_val_is_const_u64(fill, &fc);
		if (fill_ok && rz_il_abs_val_to_bv(val, &bv)) {
			RzBitVector *casted = rz_bv_cast(&bv, length, need_fill && fc != 0);
			if (casted) {
				val_reset_heap(val);
				if (!rz_il_abs_val_init_bv(val, casted)) {
					rz_il_abs_val_init_top(val, length);
				}
				rz_bv_free(casted);
			} else {
				val_set_top_preserve_width(val, length);
			}
		} else {
			val_set_top_preserve_width(val, length);
		}
		rz_bv_fini(&bv);
		return;
	}
	ut32 w = 0;
	ut64 z = 0, o = 0;
	if (!extract_bits_u64(val, &w, &z, &o)) {
		val_set_top_preserve_width(val, length);
		return;
	}
	if (length <= w) {
		ut64 m = width_mask(length);
		rz_il_abs_val_init_known_bits(val, length, z & m, o & m);
		return;
	}
	ut64 ext_mask = width_mask(length) & ~width_mask(w);
	bool ft = rz_il_abs_val_may_be_bool(fill, true);
	bool ff = rz_il_abs_val_may_be_bool(fill, false);
	ut64 nz = z;
	ut64 no = o;
	if (ft && !ff) {
		no |= ext_mask;
	} else if (ff && !ft) {
		nz |= ext_mask;
	}
	rz_il_abs_val_init_known_bits(val, length, nz, no);
}

/**
 * \brief Evaluate RZ_IL_OP_SHIFTL (\p right == false) or RZ_IL_OP_SHIFTR (\p right == true).
 */
RZ_API void rz_il_abs_val_eval_shift(bool right, RZ_INOUT RZ_NONNULL RzILAbsVal *x,
	RZ_NONNULL const RzILAbsVal *y, RZ_NONNULL const RzILAbsVal *fill_bit) {
	rz_return_if_fail(x && y && fill_bit);
	if (x->width > 64) {
		RzBitVector xv = { 0 };
		if (!rz_bv_init(&xv, x->width)) {
			val_set_top_preserve_width(x, x->width);
			return;
		}
		ut64 sh = 0, fc = 0;
		if (rz_il_abs_val_to_bv(x, &xv) && rz_il_abs_val_is_const_u64(y, &sh) &&
			(sh == 0 || rz_il_abs_val_is_const_u64(fill_bit, &fc))) {
			if (sh > UT32_MAX) {
				sh = x->width;
			}
			bool ok = right
				? rz_bv_rshift_fill(&xv, (ut32)sh, fc != 0)
				: rz_bv_lshift_fill(&xv, (ut32)sh, fc != 0);
			val_reset_heap(x);
			if (!ok || !rz_il_abs_val_init_bv(x, &xv)) {
				rz_il_abs_val_init_top(x, rz_bv_len(&xv));
			}
		} else {
			val_set_top_preserve_width(x, x->width);
		}
		rz_bv_fini(&xv);
		return;
	}

	ut32 w = 0;
	ut64 z = 0, o = 0;
	if (!extract_bits_u64(x, &w, &z, &o)) {
		val_set_top_preserve_width(x, x->width);
		return;
	}
	ut64 m = width_mask(w);
	bool ft = rz_il_abs_val_may_be_bool(fill_bit, true);
	bool ff = rz_il_abs_val_may_be_bool(fill_bit, false);

	ut64 sh = 0;
	if (!rz_il_abs_val_is_const_u64(y, &sh)) {
		if (z == m && ff && !ft) {
			rz_il_abs_val_init_const(x, w, 0);
		} else if (o == m && ft && !ff) {
			rz_il_abs_val_init_const(x, w, m);
		} else {
			rz_il_abs_val_init_top(x, w);
		}
		return;
	}
	if (sh == 0) {
		return;
	}
	if (sh >= w) {
		if (ff && !ft) {
			rz_il_abs_val_init_const(x, w, 0);
		} else if (ft && !ff) {
			rz_il_abs_val_init_const(x, w, m);
		} else {
			rz_il_abs_val_init_top(x, w);
		}
		return;
	}
	ut64 nz, no, vacated;
	if (right) {
		nz = (z >> sh) & m;
		no = (o >> sh) & m;
		vacated = m & ~width_mask(w - (ut32)sh);
	} else {
		nz = (z << sh) & m;
		no = (o << sh) & m;
		vacated = width_mask((ut32)sh);
	}
	if (ff && !ft) {
		nz |= vacated;
	} else if (ft && !ff) {
		no |= vacated;
	}
	rz_il_abs_val_init_known_bits(x, w, nz, no);
}

/* ==================== Abstract State ==================== */

/**
 * \brief Create a new bounded RzIL abstract state.
 * \param pc_width Default address/PC bit width (defaults to 64 when 0).
 * \param big_endian True for big-endian memory/stack byte order.
 */
RZ_API RZ_OWN RZ_NULLABLE RzILAbsState *rz_il_abs_state_new(ut32 pc_width, bool big_endian) {
	RzILAbsState *st = RZ_NEW0(RzILAbsState);
	if (!st) {
		return NULL;
	}
	st->pc_width = pc_width ? pc_width : 64;
	st->big_endian = big_endian;
	st->globals = ht_up_new(NULL, abs_val_free_cb);
	st->locals = ht_up_new(NULL, abs_val_free_cb);
	st->lets = ht_up_new(NULL, abs_val_free_cb);
	if (!st->globals || !st->locals || !st->lets) {
		rz_il_abs_state_free(st);
		return NULL;
	}
	return st;
}

/**
 * \brief Free an RzIL abstract state and all owned values.
 */
RZ_API void rz_il_abs_state_free(RZ_NULLABLE RzILAbsState *st) {
	if (!st) {
		return;
	}
	ht_up_free(st->globals);
	ht_up_free(st->locals);
	ht_up_free(st->lets);
	free(st);
}

typedef struct {
	HtUP /*<RzILAbsVal *>*/ *dst;
	bool ok;
} CloneVarCtx;

static bool clone_var_table_cb(void *user, const ut64 key, const void *value) {
	CloneVarCtx *cctx = user;
	const RzILAbsVal *src = value;
	RzILAbsVal *dup = RZ_NEW0(RzILAbsVal);
	if (!dup) {
		cctx->ok = false;
		return false;
	}
	if (!rz_il_abs_val_copy(dup, src) || !ht_up_insert(cctx->dst, key, dup)) {
		rz_il_abs_val_fini(dup);
		free(dup);
		cctx->ok = false;
		return false;
	}
	return true;
}

static bool clone_var_table(HtUP /*<RzILAbsVal *>*/ *dst, HtUP /*<RzILAbsVal *>*/ *src) {
	CloneVarCtx cctx = { .dst = dst, .ok = true };
	ht_up_foreach(src, clone_var_table_cb, &cctx);
	return cctx.ok;
}

/**
 * \brief Clone an RzIL abstract state.
 */
RZ_API RZ_OWN RZ_NULLABLE RzILAbsState *rz_il_abs_state_clone(RZ_NONNULL const RzILAbsState *st) {
	rz_return_val_if_fail(st, NULL);
	RzILAbsState *c = rz_il_abs_state_new(st->pc_width, st->big_endian);
	if (!c) {
		return NULL;
	}
	c->read_ro = st->read_ro;
	c->read_ro_user = st->read_ro_user;
	if (!clone_var_table(c->globals, st->globals) ||
		!clone_var_table(c->locals, st->locals) ||
		!clone_var_table(c->lets, st->lets)) {
		rz_il_abs_state_free(c);
		return NULL;
	}
	c->n_stack_bytes = st->n_stack_bytes;
	if (st->n_stack_bytes) {
		memcpy(c->stack_bytes, st->stack_bytes, st->n_stack_bytes * sizeof(StackByteSlot));
	}
	c->n_stack_ptrs = st->n_stack_ptrs;
	if (st->n_stack_ptrs) {
		memcpy(c->stack_ptrs, st->stack_ptrs, st->n_stack_ptrs * sizeof(StackPtrSlot));
	}
	return c;
}

typedef struct {
	HtUP /*<RzILAbsVal *>*/ *other;
	bool changed;
	RzVector /*<ut64>*/ to_remove;
} JoinVarCtx;

static bool join_var_table_cb(void *user, const ut64 key, const void *value) {
	JoinVarCtx *jctx = user;
	RzILAbsVal *a = (RzILAbsVal *)value;
	const RzILAbsVal *b = ht_up_find(jctx->other, key, NULL);
	ut64 k = key;
	if (!b) {
		if (!rz_il_abs_val_is_top(a)) {
			jctx->changed = true;
		}
		val_set_top_preserve_width(a, 0);
		rz_vector_push(&jctx->to_remove, &k);
		return true;
	}
	if (rz_il_abs_val_join(a, b)) {
		jctx->changed = true;
	}
	if (rz_il_abs_val_is_top(a)) {
		val_set_top_preserve_width(a, 0);
		rz_vector_push(&jctx->to_remove, &k);
	}
	return true;
}

static bool join_var_table(HtUP /*<RzILAbsVal *>*/ *dst, HtUP /*<RzILAbsVal *>*/ *src) {
	JoinVarCtx jctx;
	jctx.other = src;
	jctx.changed = false;
	rz_vector_init(&jctx.to_remove, sizeof(ut64), NULL, NULL);
	ht_up_foreach(dst, join_var_table_cb, &jctx);
	ut64 *k;
	rz_vector_foreach (&jctx.to_remove, k) {
		ht_up_delete(dst, *k);
	}
	rz_vector_fini(&jctx.to_remove);
	return jctx.changed;
}

static const StackByteSlot *stack_find_byte(const RzILAbsState *st, st64 off) {
	size_t lo = 0;
	size_t hi = st->n_stack_bytes;
	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2;
		if (st->stack_bytes[mid].offset < off) {
			lo = mid + 1;
		} else if (st->stack_bytes[mid].offset > off) {
			hi = mid;
		} else {
			return &st->stack_bytes[mid];
		}
	}
	return NULL;
}

static void stack_insert_byte_sorted(RzILAbsState *st, StackByteSlot slot) {
	size_t lo = 0;
	size_t hi = st->n_stack_bytes;
	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2;
		if (st->stack_bytes[mid].offset < slot.offset) {
			lo = mid + 1;
		} else {
			hi = mid;
		}
	}
	if (lo < st->n_stack_bytes && st->stack_bytes[lo].offset == slot.offset) {
		st->stack_bytes[lo] = slot;
		return;
	}
	if (st->n_stack_bytes >= RZ_IL_ABS_MAX_STACK_BYTES) {
		return;
	}
	if (lo < st->n_stack_bytes) {
		memmove(&st->stack_bytes[lo + 1], &st->stack_bytes[lo],
			(st->n_stack_bytes - lo) * sizeof(StackByteSlot));
	}
	st->stack_bytes[lo] = slot;
	st->n_stack_bytes++;
}

/**
 * \brief Join \p src into \p dst in place. Returns true if \p dst changed.
 */
RZ_API bool rz_il_abs_state_join(RZ_INOUT RZ_NONNULL RzILAbsState *dst, RZ_NONNULL const RzILAbsState *src) {
	rz_return_val_if_fail(dst && src, false);
	bool changed = false;
	if (join_var_table(dst->globals, src->globals)) {
		changed = true;
	}
	if (join_var_table(dst->locals, src->locals)) {
		changed = true;
	}
	/* Join sorted byte-level stack slots in O(N + M) */
	size_t i = 0;
	size_t j = 0;
	size_t out_n = 0;
	while (i < dst->n_stack_bytes && j < src->n_stack_bytes) {
		st64 doff = dst->stack_bytes[i].offset;
		st64 soff = src->stack_bytes[j].offset;
		if (doff < soff) {
			changed = true;
			i++;
		} else if (doff > soff) {
			j++;
		} else {
			StackByteSlot slot = dst->stack_bytes[i];
			ut8 nz = slot.zeros & src->stack_bytes[j].zeros;
			ut8 no = slot.ones & src->stack_bytes[j].ones;
			if (nz != slot.zeros || no != slot.ones) {
				changed = true;
			}
			if (nz != 0 || no != 0) {
				slot.zeros = nz;
				slot.ones = no;
				dst->stack_bytes[out_n++] = slot;
			} else {
				changed = true;
			}
			i++;
			j++;
		}
	}
	if (i < dst->n_stack_bytes) {
		changed = true;
	}
	dst->n_stack_bytes = out_n;

	/* Join stack pointer slots */
	size_t out_p = 0;
	for (size_t pi = 0; pi < dst->n_stack_ptrs; pi++) {
		StackPtrSlot p = dst->stack_ptrs[pi];
		bool matched = false;
		for (size_t pj = 0; pj < src->n_stack_ptrs; pj++) {
			if (src->stack_ptrs[pj].offset == p.offset &&
				src->stack_ptrs[pj].width == p.width &&
				src->stack_ptrs[pj].stack_delta == p.stack_delta) {
				matched = true;
				break;
			}
		}
		if (matched) {
			dst->stack_ptrs[out_p++] = p;
		} else {
			changed = true;
		}
	}
	dst->n_stack_ptrs = out_p;
	return changed;
}

/**
 * \brief Configure an optional read-only memory callback for concrete loads.
 */
RZ_API void rz_il_abs_state_set_ro_mem(RZ_NONNULL RzILAbsState *st, RZ_NULLABLE RzILAbsReadRoCb cb, RZ_NULLABLE void *user) {
	rz_return_if_fail(st);
	st->read_ro = cb;
	st->read_ro_user = user;
}

static bool state_set_var_hash(HtUP /*<RzILAbsVal *>*/ *table, ut64 hash, const RzILAbsVal *val) {
	if (rz_il_abs_val_is_top(val)) {
		ht_up_delete(table, hash);
		return true;
	}
	RzILAbsVal *existing = ht_up_find(table, hash, NULL);
	if (existing) {
		if (!val_assign(existing, val)) {
			ht_up_delete(table, hash);
			return false;
		}
		return true;
	}
	if (ht_up_size(table) >= RZ_IL_ABS_MAX_VARS) {
		return false;
	}
	RzILAbsVal *dup = RZ_NEW0(RzILAbsVal);
	if (!dup) {
		return false;
	}
	if (!rz_il_abs_val_copy(dup, val) || !ht_up_insert(table, hash, dup)) {
		rz_il_abs_val_fini(dup);
		free(dup);
		return false;
	}
	return true;
}

/**
 * \brief Set global variable \p name in \p st to \p val.
 */
RZ_API bool rz_il_abs_state_set_global(RZ_NONNULL RzILAbsState *st, RZ_NONNULL const char *name, RZ_NONNULL const RzILAbsVal *val) {
	rz_return_val_if_fail(st && name && val, false);
	return state_set_var_hash(st->globals, rz_il_var_name_hash(name), val);
}

/**
 * \brief Seed stack pointer register \p sp_name as symbolic SP_0 + 0 with bit width \p width.
 */
RZ_API bool rz_il_abs_state_seed_sp(RZ_NONNULL RzILAbsState *st, RZ_NONNULL const char *sp_name, ut32 width) {
	rz_return_val_if_fail(st && sp_name, false);
	RzILAbsVal sp;
	rz_il_abs_val_init_stack_off(&sp, width ? width : st->pc_width, 0);
	return rz_il_abs_state_set_global(st, sp_name, &sp);
}

/**
 * \brief Look up global variable \p name in \p st (NULL if TOP / unset).
 */
RZ_API RZ_BORROW RZ_NULLABLE const RzILAbsVal *rz_il_abs_state_get_global(RZ_NONNULL const RzILAbsState *st, RZ_NONNULL const char *name) {
	rz_return_val_if_fail(st && name, NULL);
	const RzILAbsVal *v = ht_up_find(st->globals, rz_il_var_name_hash(name), NULL);
	return (v && !rz_il_abs_val_is_top(v)) ? v : NULL;
}

static void stack_invalidate_all(RzILAbsState *st) {
	st->n_stack_bytes = 0;
	st->n_stack_ptrs = 0;
}

static void stack_erase_range(RzILAbsState *st, st64 base, size_t nbytes, ut32 addr_width) {
	if (addr_width == 0 || addr_width > 64 || (addr_width < 64 && nbytes >= (1ULL << addr_width))) {
		stack_invalidate_all(st);
		return;
	}
	ut64 amask = width_mask(addr_width);
	ut64 ubase = (ut64)base & amask;
	size_t out_b = 0;
	for (size_t i = 0; i < st->n_stack_bytes; i++) {
		ut64 off = (ut64)st->stack_bytes[i].offset & amask;
		ut64 diff = (off - ubase) & amask;
		if (diff < nbytes) {
			continue;
		}
		st->stack_bytes[out_b++] = st->stack_bytes[i];
	}
	st->n_stack_bytes = out_b;

	size_t out_p = 0;
	for (size_t i = 0; i < st->n_stack_ptrs; i++) {
		ut64 pstart = (ut64)st->stack_ptrs[i].offset & amask;
		size_t plen = (st->stack_ptrs[i].width + 7) / 8;
		if (addr_width < 64 && plen >= (1ULL << addr_width)) {
			continue;
		}
		bool disjoint = (((pstart - ubase) & amask) >= nbytes) &&
			(((ubase - pstart) & amask) >= plen);
		if (!disjoint) {
			continue;
		}
		st->stack_ptrs[out_p++] = st->stack_ptrs[i];
	}
	st->n_stack_ptrs = out_p;
}

static void stack_store_val(RzILAbsState *st, st64 base, const RzILAbsVal *val, size_t nbytes, ut32 addr_width) {
	if (nbytes == 0 || nbytes > 64 || addr_width == 0 || addr_width > 64) {
		stack_invalidate_all(st);
		return;
	}
	st64 norm_base = sign_extend_u64((ut64)base, addr_width);
	stack_erase_range(st, norm_base, nbytes, addr_width);
	if (nbytes > 8) {
		/* Wide (e.g. 128..512-bit SIMD) store: erase overwritten slots without wiping unrelated stack */
		return;
	}
	if (val->kind == RZ_IL_ABS_STACK_OFF) {
		if (st->n_stack_ptrs < RZ_IL_ABS_MAX_STACK_PTRS) {
			StackPtrSlot slot = {
				.offset = norm_base,
				.width = (ut32)(nbytes * 8),
				.stack_delta = val->data.stack_delta
			};
			st->stack_ptrs[st->n_stack_ptrs++] = slot;
		}
		return;
	}
	if (val->kind != RZ_IL_ABS_KNOWN_BITS || val->width > 64) {
		return;
	}
	if (st->n_stack_bytes + nbytes > RZ_IL_ABS_MAX_STACK_BYTES) {
		return;
	}
	for (size_t i = 0; i < nbytes; i++) {
		size_t shift_bits = st->big_endian ? ((nbytes - 1 - i) * 8) : (i * 8);
		ut8 bz = (ut8)((val->data.bits.zeros >> shift_bits) & 0xff);
		ut8 bo = (ut8)((val->data.bits.ones >> shift_bits) & 0xff);
		if (bz == 0 && bo == 0) {
			continue;
		}
		StackByteSlot slot = {
			.offset = sign_extend_u64((ut64)norm_base + i, addr_width),
			.zeros = bz,
			.ones = bo
		};
		stack_insert_byte_sorted(st, slot);
	}
}

static void stack_load_val(const RzILAbsState *st, st64 base, size_t nbytes, ut32 addr_width, RzILAbsVal *out) {
	ut32 nbits = (ut32)(nbytes * 8);
	if (nbytes == 0 || nbytes > 8 || addr_width == 0 || addr_width > 64) {
		rz_il_abs_val_init_top(out, nbits);
		return;
	}
	st64 norm_base = sign_extend_u64((ut64)base, addr_width);
	for (size_t i = 0; i < st->n_stack_ptrs; i++) {
		if (st->stack_ptrs[i].offset == norm_base && st->stack_ptrs[i].width == nbits) {
			rz_il_abs_val_init_stack_off(out, nbits, st->stack_ptrs[i].stack_delta);
			return;
		}
	}
	ut64 zeros = 0;
	ut64 ones = 0;
	for (size_t i = 0; i < nbytes; i++) {
		st64 off = sign_extend_u64((ut64)norm_base + i, addr_width);
		const StackByteSlot *slot = stack_find_byte(st, off);
		if (!slot) {
			continue;
		}
		size_t shift_bits = st->big_endian ? ((nbytes - 1 - i) * 8) : (i * 8);
		zeros |= ((ut64)slot->zeros) << shift_bits;
		ones |= ((ut64)slot->ones) << shift_bits;
	}
	rz_il_abs_val_init_known_bits(out, nbits, zeros, ones);
}

static bool pure_struct_eq_rec(const RzILOpPure *a, const RzILOpPure *b, ut32 depth, ut32 max_depth) {
	if (!a || !b) {
		return false;
	}
	if (a == b) {
		return true;
	}
	if (a->code != b->code || depth > max_depth) {
		return false;
	}
	switch (a->code) {
	case RZ_IL_OP_VAR:
		return a->op.var.kind == b->op.var.kind &&
			a->op.var.hash == b->op.var.hash &&
			a->op.var.v && b->op.var.v &&
			RZ_STR_EQ(a->op.var.v, b->op.var.v);
	case RZ_IL_OP_B0:
	case RZ_IL_OP_B1:
		return true;
	case RZ_IL_OP_BITV:
		return a->op.bitv.value && b->op.bitv.value &&
			rz_bv_len(a->op.bitv.value) == rz_bv_len(b->op.bitv.value) &&
			rz_bv_eq(a->op.bitv.value, b->op.bitv.value);
	case RZ_IL_OP_INV:
	case RZ_IL_OP_LOGNOT:
	case RZ_IL_OP_NEG:
	case RZ_IL_OP_IS_ZERO:
	case RZ_IL_OP_LSB:
	case RZ_IL_OP_MSB:
		return pure_struct_eq_rec(a->op.unop.x, b->op.unop.x, depth + 1, max_depth);
	case RZ_IL_OP_CAST:
		return a->op.cast.length == b->op.cast.length &&
			pure_struct_eq_rec(a->op.cast.fill, b->op.cast.fill, depth + 1, max_depth) &&
			pure_struct_eq_rec(a->op.cast.val, b->op.cast.val, depth + 1, max_depth);
	case RZ_IL_OP_APPEND:
		return pure_struct_eq_rec(a->op.append.high, b->op.append.high, depth + 1, max_depth) &&
			pure_struct_eq_rec(a->op.append.low, b->op.append.low, depth + 1, max_depth);
	case RZ_IL_OP_SHIFTL:
	case RZ_IL_OP_SHIFTR:
		return pure_struct_eq_rec(a->op.shift.fill_bit, b->op.shift.fill_bit, depth + 1, max_depth) &&
			pure_struct_eq_rec(a->op.shift.x, b->op.shift.x, depth + 1, max_depth) &&
			pure_struct_eq_rec(a->op.shift.y, b->op.shift.y, depth + 1, max_depth);
	case RZ_IL_OP_AND:
	case RZ_IL_OP_OR:
	case RZ_IL_OP_XOR:
	case RZ_IL_OP_LOGAND:
	case RZ_IL_OP_LOGOR:
	case RZ_IL_OP_LOGXOR:
	case RZ_IL_OP_ADD:
	case RZ_IL_OP_SUB:
	case RZ_IL_OP_MUL:
	case RZ_IL_OP_DIV:
	case RZ_IL_OP_SDIV:
	case RZ_IL_OP_MOD:
	case RZ_IL_OP_SMOD:
	case RZ_IL_OP_EQ:
	case RZ_IL_OP_ULE:
	case RZ_IL_OP_SLE:
		return pure_struct_eq_rec(a->op.binop.x, b->op.binop.x, depth + 1, max_depth) &&
			pure_struct_eq_rec(a->op.binop.y, b->op.binop.y, depth + 1, max_depth);
	case RZ_IL_OP_ITE:
		return pure_struct_eq_rec(a->op.ite.condition, b->op.ite.condition, depth + 1, max_depth) &&
			pure_struct_eq_rec(a->op.ite.x, b->op.ite.x, depth + 1, max_depth) &&
			pure_struct_eq_rec(a->op.ite.y, b->op.ite.y, depth + 1, max_depth);
	case RZ_IL_OP_LOAD:
		return a->op.load.mem == b->op.load.mem &&
			pure_struct_eq_rec(a->op.load.key, b->op.load.key, depth + 1, max_depth);
	case RZ_IL_OP_LOADW:
		return a->op.loadw.mem == b->op.loadw.mem &&
			a->op.loadw.n_bits == b->op.loadw.n_bits &&
			pure_struct_eq_rec(a->op.loadw.key, b->op.loadw.key, depth + 1, max_depth);
	default:
		return false;
	}
}

/**
 * \brief Check bounded structural equality of two pure RzIL expressions up to \p max_depth.
 */
RZ_API bool rz_il_op_pure_struct_eq(RZ_NULLABLE const RzILOpPure *a, RZ_NULLABLE const RzILOpPure *b, ut32 max_depth) {
	return pure_struct_eq_rec(a, b, 0, max_depth);
}

static bool pure_is_bv_const_one(const RzILOpPure *op) {
	if (!op || op->code != RZ_IL_OP_BITV || !op->op.bitv.value) {
		return false;
	}
	return rz_bv_len(op->op.bitv.value) <= 64 && rz_bv_to_ut64(op->op.bitv.value) == 1ULL;
}

static bool pure_is_adjacent_to(const RzILOpPure *base, const RzILOpPure *other) {
	if (!base || !other) {
		return false;
	}
	if (other->code == RZ_IL_OP_SUB) {
		return rz_il_op_pure_struct_eq(base, other->op.binop.x, 4) &&
			pure_is_bv_const_one(other->op.binop.y);
	}
	if (other->code == RZ_IL_OP_ADD) {
		return (rz_il_op_pure_struct_eq(base, other->op.binop.x, 4) &&
			       pure_is_bv_const_one(other->op.binop.y)) ||
			(rz_il_op_pure_struct_eq(base, other->op.binop.y, 4) &&
				pure_is_bv_const_one(other->op.binop.x));
	}
	return false;
}

static bool pure_is_consecutive_mul_pair(const RzILOpPure *a, const RzILOpPure *b) {
	/* Match x * (x - 1), x * (x + 1), or x * (1 + x) -> always even (bit 0 == 0) */
	return pure_is_adjacent_to(a, b) || pure_is_adjacent_to(b, a);
}

static bool pure_is_complement_pair(const RzILOpPure *a, const RzILOpPure *b, RzILOpPureCode inv_code) {
	if (!a || !b) {
		return false;
	}
	if (b->code == inv_code && rz_il_op_pure_struct_eq(a, b->op.unop.x, 4)) {
		return true;
	}
	if (a->code == inv_code && rz_il_op_pure_struct_eq(b, a->op.unop.x, 4)) {
		return true;
	}
	return false;
}

typedef struct {
	ut32 nodes_left;
	ut32 splits_left;
	bool exhausted;
} AbsEvalBudget;

static void eval_pure_rec(RzILAbsState *st, const RzILOpPure *op, RzILAbsVal *out, ut32 depth, AbsEvalBudget *budget) {
	if (!op || depth > RZ_IL_ABS_MAX_DEPTH || budget->nodes_left == 0) {
		if (op) {
			budget->exhausted = true;
		}
		rz_il_abs_val_init_top(out, 0);
		return;
	}
	budget->nodes_left--;
	switch (op->code) {
	case RZ_IL_OP_B0:
		rz_il_abs_val_init_const_bool(out, false);
		return;
	case RZ_IL_OP_B1:
		rz_il_abs_val_init_const_bool(out, true);
		return;
	case RZ_IL_OP_BITV:
		if (!op->op.bitv.value || !rz_il_abs_val_init_bv(out, op->op.bitv.value)) {
			rz_il_abs_val_init_top(out, 0);
		}
		return;
	case RZ_IL_OP_VAR: {
		HtUP /*<RzILAbsVal *>*/ *tbl = NULL;
		if (op->op.var.kind == RZ_IL_VAR_KIND_GLOBAL) {
			tbl = st->globals;
		} else if (op->op.var.kind == RZ_IL_VAR_KIND_LOCAL) {
			tbl = st->locals;
		} else if (op->op.var.kind == RZ_IL_VAR_KIND_LOCAL_PURE) {
			tbl = st->lets;
		}
		const RzILAbsVal *v = tbl ? ht_up_find(tbl, op->op.var.hash, NULL) : NULL;
		if (!v || !rz_il_abs_val_copy(out, v)) {
			rz_il_abs_val_init_top(out, 0);
		}
		return;
	}
	case RZ_IL_OP_LET: {
		RzILAbsVal bound;
		eval_pure_rec(st, op->op.let.exp, &bound, depth + 1, budget);
		RzILAbsVal *prev = ht_up_find(st->lets, op->op.let.hash, NULL);
		RzILAbsVal saved;
		bool had_prev = false;
		if (prev && rz_il_abs_val_copy(&saved, prev)) {
			had_prev = true;
		}
		state_set_var_hash(st->lets, op->op.let.hash, &bound);
		rz_il_abs_val_fini(&bound);
		eval_pure_rec(st, op->op.let.body, out, depth + 1, budget);
		if (had_prev) {
			state_set_var_hash(st->lets, op->op.let.hash, &saved);
			rz_il_abs_val_fini(&saved);
		} else {
			ht_up_delete(st->lets, op->op.let.hash);
		}
		return;
	}
	case RZ_IL_OP_ITE: {
		RzILAbsVal cond;
		eval_pure_rec(st, op->op.ite.condition, &cond, depth + 1, budget);
		bool mt = rz_il_abs_val_may_be_bool(&cond, true);
		bool mf = rz_il_abs_val_may_be_bool(&cond, false);
		rz_il_abs_val_fini(&cond);
		if (mt && !mf) {
			eval_pure_rec(st, op->op.ite.x, out, depth + 1, budget);
		} else if (mf && !mt) {
			eval_pure_rec(st, op->op.ite.y, out, depth + 1, budget);
		} else if (budget->splits_left == 0) {
			budget->exhausted = true;
			rz_il_abs_val_init_top(out, 0);
		} else {
			budget->splits_left--;
			RzILAbsVal vy;
			eval_pure_rec(st, op->op.ite.x, out, depth + 1, budget);
			eval_pure_rec(st, op->op.ite.y, &vy, depth + 1, budget);
			rz_il_abs_val_join(out, &vy);
			rz_il_abs_val_fini(&vy);
		}
		return;
	}
	case RZ_IL_OP_INV:
	case RZ_IL_OP_LOGNOT:
	case RZ_IL_OP_NEG:
	case RZ_IL_OP_IS_ZERO:
	case RZ_IL_OP_LSB:
	case RZ_IL_OP_MSB:
		eval_pure_rec(st, op->op.unop.x, out, depth + 1, budget);
		rz_il_abs_val_eval_unop(op->code, out);
		return;
	case RZ_IL_OP_CAST: {
		RzILAbsVal fill;
		eval_pure_rec(st, op->op.cast.val, out, depth + 1, budget);
		eval_pure_rec(st, op->op.cast.fill, &fill, depth + 1, budget);
		rz_il_abs_val_eval_cast(op->op.cast.length, &fill, out);
		rz_il_abs_val_fini(&fill);
		return;
	}
	case RZ_IL_OP_SHIFTL:
	case RZ_IL_OP_SHIFTR: {
		RzILAbsVal y, fill;
		eval_pure_rec(st, op->op.shift.x, out, depth + 1, budget);
		eval_pure_rec(st, op->op.shift.y, &y, depth + 1, budget);
		eval_pure_rec(st, op->op.shift.fill_bit, &fill, depth + 1, budget);
		rz_il_abs_val_eval_shift(op->code == RZ_IL_OP_SHIFTR, out, &y, &fill);
		rz_il_abs_val_fini(&y);
		rz_il_abs_val_fini(&fill);
		return;
	}
	case RZ_IL_OP_APPEND: {
		RzILAbsVal high;
		eval_pure_rec(st, op->op.append.low, out, depth + 1, budget);
		eval_pure_rec(st, op->op.append.high, &high, depth + 1, budget);
		rz_il_abs_val_eval_binop(RZ_IL_OP_APPEND, out, &high);
		rz_il_abs_val_fini(&high);
		return;
	}
	case RZ_IL_OP_AND:
	case RZ_IL_OP_OR:
	case RZ_IL_OP_XOR:
	case RZ_IL_OP_LOGAND:
	case RZ_IL_OP_LOGOR:
	case RZ_IL_OP_LOGXOR:
	case RZ_IL_OP_ADD:
	case RZ_IL_OP_SUB:
	case RZ_IL_OP_MUL:
	case RZ_IL_OP_DIV:
	case RZ_IL_OP_MOD:
	case RZ_IL_OP_SDIV:
	case RZ_IL_OP_SMOD:
	case RZ_IL_OP_EQ:
	case RZ_IL_OP_ULE:
	case RZ_IL_OP_SLE: {
		const RzILOpPure *px = op->op.binop.x;
		const RzILOpPure *py = op->op.binop.y;
		/* Algebraic same-expression identities before falling back to value-domain transfer */
		if (rz_il_op_pure_struct_eq(px, py, 4)) {
			if (op->code == RZ_IL_OP_EQ || op->code == RZ_IL_OP_ULE || op->code == RZ_IL_OP_SLE) {
				rz_il_abs_val_init_const_bool(out, true);
				return;
			}
			if (op->code == RZ_IL_OP_XOR) {
				rz_il_abs_val_init_const_bool(out, false);
				return;
			}
			if (op->code == RZ_IL_OP_LOGXOR || op->code == RZ_IL_OP_SUB) {
				eval_pure_rec(st, px, out, depth + 1, budget);
				ut32 w = out->width;
				rz_il_abs_val_fini(out);
				val_init_const_fill(out, w, false);
				return;
			}
		}
		if (op->code == RZ_IL_OP_AND && pure_is_complement_pair(px, py, RZ_IL_OP_INV)) {
			rz_il_abs_val_init_const_bool(out, false);
			return;
		}
		if (op->code == RZ_IL_OP_OR && pure_is_complement_pair(px, py, RZ_IL_OP_INV)) {
			rz_il_abs_val_init_const_bool(out, true);
			return;
		}
		if (op->code == RZ_IL_OP_LOGAND && pure_is_complement_pair(px, py, RZ_IL_OP_LOGNOT)) {
			eval_pure_rec(st, px, out, depth + 1, budget);
			ut32 w = out->width;
			rz_il_abs_val_fini(out);
			val_init_const_fill(out, w, false);
			return;
		}
		if (op->code == RZ_IL_OP_LOGOR && pure_is_complement_pair(px, py, RZ_IL_OP_LOGNOT)) {
			eval_pure_rec(st, px, out, depth + 1, budget);
			ut32 w = out->width;
			rz_il_abs_val_fini(out);
			val_init_const_fill(out, w, true);
			return;
		}
		RzILAbsVal vy;
		eval_pure_rec(st, px, out, depth + 1, budget);
		eval_pure_rec(st, py, &vy, depth + 1, budget);
		rz_il_abs_val_eval_binop(op->code, out, &vy);
		if (op->code == RZ_IL_OP_MUL && pure_is_consecutive_mul_pair(px, py)) {
			ut32 w = out->width;
			if (w > 0 && w <= 64) {
				if (out->kind == RZ_IL_ABS_TOP) {
					rz_il_abs_val_init_known_bits(out, w, 1ULL, 0ULL);
				} else if (out->kind == RZ_IL_ABS_KNOWN_BITS) {
					out->data.bits.zeros |= 1ULL;
					val_normalize_u64(out);
				}
			}
		}
		rz_il_abs_val_fini(&vy);
		return;
	}
	case RZ_IL_OP_LOAD:
	case RZ_IL_OP_LOADW: {
		RzILMemIndex mem = op->code == RZ_IL_OP_LOAD ? op->op.load.mem : op->op.loadw.mem;
		const RzILOpPure *key = op->code == RZ_IL_OP_LOAD ? op->op.load.key : op->op.loadw.key;
		ut32 nbits = op->code == RZ_IL_OP_LOAD ? 8 : op->op.loadw.n_bits;
		if (mem != 0 || nbits == 0 || (nbits % 8) != 0) {
			rz_il_abs_val_init_top(out, nbits);
			return;
		}
		RzILAbsVal addr;
		eval_pure_rec(st, key, &addr, depth + 1, budget);
		size_t nbytes = nbits / 8;
		if (addr.kind == RZ_IL_ABS_STACK_OFF) {
			stack_load_val(st, addr.data.stack_delta, nbytes, addr.width, out);
			rz_il_abs_val_fini(&addr);
			return;
		}
		ut64 caddr = 0;
		if (st->read_ro && nbytes <= 8 && rz_il_abs_val_is_const_u64(&addr, &caddr)) {
			ut8 buf[8] = { 0 };
			if (!UT64_ADD_OVFCHK(caddr, nbytes) &&
				st->read_ro(caddr, buf, nbytes, st->read_ro_user)) {
				ut64 v = 0;
				for (size_t i = 0; i < nbytes; i++) {
					size_t shift_bits = st->big_endian ? ((nbytes - 1 - i) * 8) : (i * 8);
					v |= ((ut64)buf[i]) << shift_bits;
				}
				rz_il_abs_val_init_const(out, nbits, v);
				rz_il_abs_val_fini(&addr);
				return;
			}
		}
		rz_il_abs_val_fini(&addr);
		rz_il_abs_val_init_top(out, nbits);
		return;
	}
	default:
		rz_il_abs_val_init_top(out, 0);
		return;
	}
}

/**
 * \brief Evaluate a pure RzIL expression \p op in state \p st.
 */
RZ_API void rz_il_abs_state_eval_pure(RZ_NONNULL RzILAbsState *st, RZ_NONNULL const RzILOpPure *op, RZ_OUT RZ_NONNULL RzILAbsVal *out) {
	rz_return_if_fail(st && op && out);
	AbsEvalBudget budget = {
		.nodes_left = RZ_IL_ABS_MAX_NODES,
		.splits_left = RZ_IL_ABS_MAX_SPLITS,
		.exhausted = false,
	};
	eval_pure_rec(st, op, out, 0, &budget);
}

static bool effect_contains_jmp_rec(const RzILOpEffect *eff, ut32 depth, ut32 *nodes_left) {
	if (!eff) {
		return false;
	}
	if (depth > RZ_IL_ABS_MAX_DEPTH || *nodes_left == 0) {
		return true;
	}
	(*nodes_left)--;
	switch (eff->code) {
	case RZ_IL_OP_JMP:
		return true;
	case RZ_IL_OP_SEQ:
		return effect_contains_jmp_rec(eff->op.seq.x, depth + 1, nodes_left) ||
			effect_contains_jmp_rec(eff->op.seq.y, depth + 1, nodes_left);
	case RZ_IL_OP_BLK:
		return effect_contains_jmp_rec(eff->op.blk.data_eff, depth + 1, nodes_left) ||
			effect_contains_jmp_rec(eff->op.blk.ctrl_eff, depth + 1, nodes_left);
	case RZ_IL_OP_BRANCH:
		return effect_contains_jmp_rec(eff->op.branch.true_eff, depth + 1, nodes_left) ||
			effect_contains_jmp_rec(eff->op.branch.false_eff, depth + 1, nodes_left);
	case RZ_IL_OP_REPEAT:
		return effect_contains_jmp_rec(eff->op.repeat.data_eff, depth + 1, nodes_left);
	default:
		return false;
	}
}

static bool effect_contains_jmp(const RzILOpEffect *eff, ut32 depth) {
	ut32 nodes_left = RZ_IL_ABS_MAX_NODES;
	return effect_contains_jmp_rec(eff, depth, &nodes_left);
}

static void step_result_mark_truncated(RzILAbsStepResult *res, const RzILOpEffect *eff, ut32 depth) {
	if (!res) {
		return;
	}
	res->unmodeled = true;
	res->jmp_is_const = false;
	res->branch_known = false;
	res->branch_taken = false;
	if (eff && effect_contains_jmp(eff, depth)) {
		res->has_jmp = true;
	}
}

static void havoc_effect_targets_rec(RzILAbsState *st, const RzILOpEffect *eff, ut32 depth, ut32 *nodes_left) {
	if (!eff) {
		return;
	}
	if (depth > RZ_IL_ABS_MAX_DEPTH || *nodes_left == 0) {
		ht_up_clear(st->globals);
		ht_up_clear(st->locals);
		stack_invalidate_all(st);
		return;
	}
	(*nodes_left)--;
	switch (eff->code) {
	case RZ_IL_OP_EMPTY:
	case RZ_IL_OP_NOP:
	case RZ_IL_OP_JMP:
	case RZ_IL_OP_GOTO:
		return;
	case RZ_IL_OP_SET: {
		HtUP /*<RzILAbsVal *>*/ *tbl = eff->op.set.is_local ? st->locals : st->globals;
		ht_up_delete(tbl, eff->op.set.hash);
		return;
	}
	case RZ_IL_OP_STORE:
	case RZ_IL_OP_STOREW:
		stack_invalidate_all(st);
		return;
	case RZ_IL_OP_SEQ:
		havoc_effect_targets_rec(st, eff->op.seq.x, depth + 1, nodes_left);
		havoc_effect_targets_rec(st, eff->op.seq.y, depth + 1, nodes_left);
		return;
	case RZ_IL_OP_BLK:
		havoc_effect_targets_rec(st, eff->op.blk.data_eff, depth + 1, nodes_left);
		havoc_effect_targets_rec(st, eff->op.blk.ctrl_eff, depth + 1, nodes_left);
		return;
	case RZ_IL_OP_BRANCH:
		havoc_effect_targets_rec(st, eff->op.branch.true_eff, depth + 1, nodes_left);
		havoc_effect_targets_rec(st, eff->op.branch.false_eff, depth + 1, nodes_left);
		return;
	case RZ_IL_OP_REPEAT:
		havoc_effect_targets_rec(st, eff->op.repeat.data_eff, depth + 1, nodes_left);
		return;
	default:
		ht_up_clear(st->globals);
		ht_up_clear(st->locals);
		stack_invalidate_all(st);
		return;
	}
}

static void havoc_effect_targets(RzILAbsState *st, const RzILOpEffect *eff, ut32 depth) {
	ut32 nodes_left = RZ_IL_ABS_MAX_NODES;
	havoc_effect_targets_rec(st, eff, depth, &nodes_left);
}

static void record_jmp(RzILAbsStepResult *res, const RzILAbsVal *dst, ut32 pc_width) {
	if (!res) {
		return;
	}
	ut64 target = 0;
	bool is_c = rz_il_abs_val_is_const_u64(dst, &target);
	if (is_c && pc_width > 0 && pc_width <= 64) {
		target &= width_mask(pc_width);
	}
	if (!res->has_jmp) {
		res->has_jmp = true;
		res->jmp_is_const = is_c;
		res->jmp_target = target;
	} else if (!is_c || !res->jmp_is_const || res->jmp_target != target) {
		res->jmp_is_const = false;
	}
}

static void merge_step_results(RzILAbsStepResult *dst, const RzILAbsStepResult *src) {
	if (!dst || !src) {
		return;
	}
	if (src->has_jmp) {
		if (!dst->has_jmp) {
			dst->has_jmp = true;
			dst->jmp_is_const = src->jmp_is_const;
			dst->jmp_target = src->jmp_target;
		} else if (!dst->jmp_is_const || !src->jmp_is_const || dst->jmp_target != src->jmp_target) {
			dst->jmp_is_const = false;
		}
	}
	if (src->has_branch) {
		dst->has_branch = true;
		dst->branch_known = false;
		dst->branch_taken = false;
	}
	if (src->unmodeled) {
		dst->unmodeled = true;
	}
}

static bool eval_effect_rec(RzILAbsState *st, const RzILOpEffect *eff, RzILAbsStepResult *res, ut32 depth, AbsEvalBudget *budget) {
	if (!eff) {
		step_result_mark_truncated(res, NULL, depth);
		return false;
	}
	if (depth > RZ_IL_ABS_MAX_DEPTH || budget->nodes_left == 0) {
		budget->exhausted = true;
		havoc_effect_targets(st, eff, depth);
		step_result_mark_truncated(res, eff, depth);
		return false;
	}
	budget->nodes_left--;
	switch (eff->code) {
	case RZ_IL_OP_EMPTY:
	case RZ_IL_OP_NOP:
		return true;
	case RZ_IL_OP_SEQ:
		if (!eval_effect_rec(st, eff->op.seq.x, res, depth + 1, budget)) {
			havoc_effect_targets(st, eff->op.seq.y, depth + 1);
			step_result_mark_truncated(res, eff->op.seq.y, depth + 1);
			return false;
		}
		return eval_effect_rec(st, eff->op.seq.y, res, depth + 1, budget);
	case RZ_IL_OP_BLK:
		if (!eval_effect_rec(st, eff->op.blk.data_eff, res, depth + 1, budget)) {
			havoc_effect_targets(st, eff->op.blk.ctrl_eff, depth + 1);
			step_result_mark_truncated(res, eff->op.blk.ctrl_eff, depth + 1);
			return false;
		}
		return eval_effect_rec(st, eff->op.blk.ctrl_eff, res, depth + 1, budget);
	case RZ_IL_OP_SET: {
		RzILAbsVal val;
		eval_pure_rec(st, eff->op.set.x, &val, depth + 1, budget);
		HtUP /*<RzILAbsVal *>*/ *tbl = eff->op.set.is_local ? st->locals : st->globals;
		state_set_var_hash(tbl, eff->op.set.hash, &val);
		rz_il_abs_val_fini(&val);
		return true;
	}
	case RZ_IL_OP_JMP: {
		RzILAbsVal dst;
		eval_pure_rec(st, eff->op.jmp.dst, &dst, depth + 1, budget);
		record_jmp(res, &dst, st->pc_width);
		rz_il_abs_val_fini(&dst);
		return true;
	}
	case RZ_IL_OP_STORE:
	case RZ_IL_OP_STOREW: {
		RzILMemIndex mem = eff->code == RZ_IL_OP_STORE ? eff->op.store.mem : eff->op.storew.mem;
		if (mem != 0) {
			return true;
		}
		const RzILOpPure *key = eff->code == RZ_IL_OP_STORE ? eff->op.store.key : eff->op.storew.key;
		const RzILOpPure *pval = eff->code == RZ_IL_OP_STORE ? eff->op.store.value : eff->op.storew.value;
		RzILAbsVal addr, val;
		eval_pure_rec(st, key, &addr, depth + 1, budget);
		eval_pure_rec(st, pval, &val, depth + 1, budget);
		size_t nbytes = eff->code == RZ_IL_OP_STORE
			? 1
			: (val.width ? (((size_t)(val.width - 1) / 8) + 1) : 0);
		if (addr.kind == RZ_IL_ABS_STACK_OFF) {
			stack_store_val(st, addr.data.stack_delta, &val, nbytes, addr.width);
		} else {
			/* Any non-STACK_OFF address (including concrete constants) may alias symbolic SP_0 */
			stack_invalidate_all(st);
		}
		rz_il_abs_val_fini(&addr);
		rz_il_abs_val_fini(&val);
		return true;
	}
	case RZ_IL_OP_BRANCH: {
		RzILAbsVal cond;
		eval_pure_rec(st, eff->op.branch.condition, &cond, depth + 1, budget);
		bool mt = rz_il_abs_val_may_be_bool(&cond, true);
		bool mf = rz_il_abs_val_may_be_bool(&cond, false);
		rz_il_abs_val_fini(&cond);

		bool is_ctrl_branch = effect_contains_jmp(eff->op.branch.true_eff, 0) ||
			effect_contains_jmp(eff->op.branch.false_eff, 0);
		if (res && is_ctrl_branch) {
			if (!res->has_branch) {
				res->has_branch = true;
				if (mt != mf) {
					res->branch_known = true;
					res->branch_taken = mt;
				}
			} else {
				res->branch_known = false;
				res->branch_taken = false;
			}
		}

		if (mt && !mf) {
			return eval_effect_rec(st, eff->op.branch.true_eff, res, depth + 1, budget);
		}
		if (mf && !mt) {
			return eval_effect_rec(st, eff->op.branch.false_eff, res, depth + 1, budget);
		}
		if (budget->splits_left == 0) {
			budget->exhausted = true;
			havoc_effect_targets(st, eff->op.branch.true_eff, depth + 1);
			havoc_effect_targets(st, eff->op.branch.false_eff, depth + 1);
			step_result_mark_truncated(res, eff->op.branch.true_eff, depth + 1);
			step_result_mark_truncated(res, eff->op.branch.false_eff, depth + 1);
			return true;
		}
		budget->splits_left--;
		RzILAbsState *tstate = rz_il_abs_state_clone(st);
		if (!tstate) {
			havoc_effect_targets(st, eff->op.branch.true_eff, depth + 1);
			havoc_effect_targets(st, eff->op.branch.false_eff, depth + 1);
			step_result_mark_truncated(res, eff->op.branch.true_eff, depth + 1);
			step_result_mark_truncated(res, eff->op.branch.false_eff, depth + 1);
			return false;
		}
		RzILAbsStepResult tres = { 0 };
		bool ok_t = eval_effect_rec(tstate, eff->op.branch.true_eff, &tres, depth + 1, budget);
		bool ok_f = eval_effect_rec(st, eff->op.branch.false_eff, res, depth + 1, budget);
		rz_il_abs_state_join(st, tstate);
		rz_il_abs_state_free(tstate);
		merge_step_results(res, &tres);
		if (!ok_t || !ok_f) {
			if (res) {
				res->unmodeled = true;
				res->jmp_is_const = false;
				res->branch_known = false;
				res->branch_taken = false;
			}
			return false;
		}
		return true;
	}
	case RZ_IL_OP_REPEAT:
		havoc_effect_targets(st, eff->op.repeat.data_eff, depth + 1);
		step_result_mark_truncated(res, eff->op.repeat.data_eff, depth + 1);
		return true;
	case RZ_IL_OP_GOTO:
	default:
		step_result_mark_truncated(res, NULL, depth);
		return true;
	}
}

/**
 * \brief Evaluate a single instruction's RzIL effect \p eff on abstract state \p st.
 *
 * Clears instruction-scoped local variables after evaluation.
 */
RZ_API bool rz_il_abs_state_eval_effect(RZ_NONNULL RzILAbsState *st, RZ_NONNULL const RzILOpEffect *eff,
	RZ_NULLABLE RZ_OUT RzILAbsStepResult *res_out) {
	rz_return_val_if_fail(st && eff, false);
	RzILAbsStepResult res = { 0 };
	if (ht_up_size(st->locals) > 0) {
		ht_up_clear(st->locals);
	}
	AbsEvalBudget budget = {
		.nodes_left = RZ_IL_ABS_MAX_NODES,
		.splits_left = RZ_IL_ABS_MAX_SPLITS,
		.exhausted = false,
	};
	bool ok = eval_effect_rec(st, eff, &res, 0, &budget);
	if (budget.exhausted) {
		res.unmodeled = true;
	}
	if (ht_up_size(st->locals) > 0) {
		ht_up_clear(st->locals);
	}
	if (res_out) {
		*res_out = res;
	}
	return ok;
}
