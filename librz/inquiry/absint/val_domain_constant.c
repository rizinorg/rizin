// SPDX-FileCopyrightText: 2026 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2025-2026 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file
 * \brief Constant Value Domain
 *
 * This is the abstract domain of either a single constant value or the universal set.
 */

#include <rz_inquiry/rz_absint.h>

typedef struct {
	/**
	 * \brief Set if the abstract value represents a single constant bitvector.
	 * If set, the bit vector below is a valid concrete value.
	 * If unset it is a top value, i.e. represents the set of all bitvectors.
	 */
	bool is_const;
	/**
	 * \brief The single constant value (embedded inline to avoid a second allocation).
	 * If is_const is unset this might hold garbage.
	 */
	RzBitVector bv;
} ValueData;

/**
 * \brief Abstract data getter from the RzAbsIntVal
 */
#define AD(av) ((ValueData *)rz_absint_val_unpack(av))

static RzAbsIntVal *pack(ValueData *val) {
	return rz_absint_val_pack(val);
}

static RZ_OWN RzAbsIntVal *val_new_top() {
	ValueData *ad = RZ_NEW0(ValueData);
	if (!ad) {
		return NULL;
	}
	ad->is_const = false;
	rz_bv_init(&ad->bv, 64);
	return pack(ad);
}

static void val_free(RzAbsIntVal *val) {
	if (!val) {
		return;
	}
	ValueData *adata = AD(val);
	rz_bv_fini(&adata->bv);
	free(adata);
}

static bool val_is_top(RZ_NONNULL const RzAbsIntVal *val) {
	return !AD(val)->is_const;
}

static bool val_may_be_bool(RZ_NONNULL const RzAbsIntVal *val, bool value) {
	ValueData *ad = AD(val);
	if (!ad->is_const) {
		return true;
	}
	if (ad->bv.len <= 64) {
		return value != (ad->bv.bits.small_u == 0);
	}
	return value != rz_bv_is_zero_vector(&ad->bv);
}

static void val_set_top(RZ_NONNULL RzAbsIntVal *val) {
	AD(val)->is_const = false;
}

static void val_set_const_bool(RZ_OUT RZ_NONNULL RzAbsIntVal *dst, bool src) {
	ValueData *ad = AD(dst);
	ad->is_const = true;
	if (ad->bv.len <= 64) {
		ad->bv.len = 1;
		ad->bv.bits.small_u = src ? 1 : 0;
		return;
	}
	rz_bv_cast_inplace(&ad->bv, 1, false);
	rz_bv_set_from_ut64(&ad->bv, src ? 1 : 0);
}

static void val_set_const_bv(RZ_OUT RZ_NONNULL RzAbsIntVal *dst, RZ_IN RZ_NONNULL RzBitVector *src) {
	ValueData *ad = AD(dst);
	ad->is_const = true;
	if (ad->bv.len <= 64 && src->len <= 64) {
		ad->bv.len = src->len;
		ad->bv.bits.small_u = src->bits.small_u;
		return;
	}
	rz_bv_cast_inplace(&ad->bv, rz_bv_len(src), false);
	rz_bv_copy(&ad->bv, src);
}

static void val_copy(RzAbsIntVal *dst_val, const RzAbsIntVal *src_val) {
	ValueData *dst = AD(dst_val);
	ValueData *src = AD(src_val);
	rz_return_if_fail(dst && src);
	dst->is_const = src->is_const;
	if (!src->is_const) {
		return;
	}
	if (dst->bv.len <= 64 && src->bv.len <= 64) {
		dst->bv.len = src->bv.len;
		dst->bv.bits.small_u = src->bv.bits.small_u;
		return;
	}
	rz_bv_cast_inplace(&dst->bv, rz_bv_len(&src->bv), false);
	rz_bv_copy(&dst->bv, &src->bv);
}

/**
 * \brief Join (least upper bound) on values
 * \return True if a was changed
 */
static bool join_val(RZ_BORROW RZ_INOUT RzAbsIntVal *a, RZ_BORROW RZ_IN const RzAbsIntVal *b) {
	ValueData *ad = AD(a);
	ValueData *bd = AD(b);
	if (ad->is_const && bd->is_const) {
		if (ad->bv.len <= 64 && bd->bv.len <= 64) {
			if (ad->bv.len == bd->bv.len && ad->bv.bits.small_u == bd->bv.bits.small_u) {
				// identical values, a already has the least upper bound
				return false;
			}
		} else if (rz_bv_eq(&ad->bv, &bd->bv)) {
			// identical values, a already has the least upper bound
			return false;
		}
	}
	// for anything else, the least upper bound is top
	bool changed = ad->is_const;
	ad->is_const = false;
	return changed;
}

static bool val_as_str(RZ_NONNULL const RzAbsIntVal *val, RZ_NONNULL RZ_OUT RzStrBuf *sb) {
	rz_return_val_if_fail(val && sb, false);
	ValueData *av = AD(val);
	if (av->is_const) {
		char *s = rz_bv_as_hex_string(&av->bv, false);
		if (!s) {
			return false;
		}
		rz_strbuf_append(sb, s);
		free(s);
	} else {
		rz_strbuf_append(sb, RZ_ABSINT_STR_TOP);
	}
	return true;
}

static bool to_concrete_const(RZ_NONNULL const RzAbsIntVal *val, RZ_NULLABLE RZ_OUT RzBitVector *out) {
	ValueData *ad = AD(val);
	if (!ad->is_const) {
		return false;
	}
	if (out) {
		if (out->len <= 64 && ad->bv.len <= 64) {
			out->len = ad->bv.len;
			out->bits.small_u = ad->bv.bits.small_u;
		} else {
			rz_bv_cast_inplace(out, rz_bv_len(&ad->bv), false);
			rz_bv_copy(out, &ad->bv);
		}
	}
	return true;
}

static void eval_cast(ut32 length, RZ_NONNULL const RzAbsIntVal *fill, RZ_INOUT RZ_NONNULL RzAbsIntVal *val) {
	ValueData *ad = AD(val);
	ValueData *fd = AD(fill);
	if (!ad->is_const || !fd->is_const) {
		val_set_top(val);
		return;
	}
	bool fill_bit = fd->bv.len <= 64 ? (fd->bv.bits.small_u != 0) : !rz_bv_is_zero_vector(&fd->bv);
	rz_bv_cast_inplace(&ad->bv, length, fill_bit);
}

static void eval_shift(bool right, RZ_NONNULL RZ_INOUT RzAbsIntVal *x, RZ_NONNULL const RzAbsIntVal *y, RZ_NONNULL const RzAbsIntVal *fill_bit) {
	ValueData *xd = AD(x);
	ValueData *yd = AD(y);
	ValueData *fd = AD(fill_bit);
	if (!xd->is_const || !yd->is_const || !fd->is_const) {
		// Hint: there are some more cases that could be handled better:
		// - x is either all 1 or all 0 => any shift will produce the same result
		// - y is 0 => fill_bit may be top and the result is still known to be just x
		// but not sure if these are worth the extra control flow for practical purposes
		val_set_top(x);
		return;
	}
	bool (*shift)(RzBitVector *bv, ut32 size, bool fill_bit);
	shift = right ? rz_bv_rshift_fill : rz_bv_lshift_fill;
	bool fb = fd->bv.len <= 64 ? (fd->bv.bits.small_u != 0) : !rz_bv_is_zero_vector(&fd->bv);
	shift(&xd->bv, rz_bv_to_ut64(&yd->bv), fb);
}

static void eval_binop(RzILOpPureCode code, RZ_NONNULL RZ_INOUT RzAbsIntVal *x, RZ_NONNULL const RzAbsIntVal *y) {
	if (!AD(x)->is_const || !AD(y)->is_const) {
		val_set_top(x);
		return;
	}
	RzBitVector *xv = &AD(x)->bv;
	RzBitVector *yv = &AD(y)->bv;
	switch (code) {
	case RZ_IL_OP_APPEND:
		rz_bv_append_inplace(xv, yv);
		break;
	case RZ_IL_OP_LOGAND:
	case RZ_IL_OP_AND:
		rz_bv_and_inplace(xv, yv);
		break;
	case RZ_IL_OP_LOGOR:
	case RZ_IL_OP_OR:
		rz_bv_or_inplace(xv, yv);
		break;
	case RZ_IL_OP_LOGXOR:
	case RZ_IL_OP_XOR:
		rz_bv_xor_inplace(xv, yv);
		break;
	case RZ_IL_OP_ADD:
		rz_bv_add_inplace(xv, yv, NULL);
		break;
	case RZ_IL_OP_SUB:
		rz_bv_sub_inplace(xv, yv, NULL);
		break;
	case RZ_IL_OP_SLE:
		val_set_const_bool(x, rz_bv_sle(xv, yv));
		break;
	case RZ_IL_OP_ULE:
		val_set_const_bool(x, rz_bv_ule(xv, yv));
		break;
	case RZ_IL_OP_EQ:
		val_set_const_bool(x, rz_bv_eq(xv, yv));
		break;
	case RZ_IL_OP_MUL:
		rz_bv_mul_inplace(xv, yv);
		break;
	case RZ_IL_OP_MOD:
		rz_bv_mod_inplace(xv, yv);
		break;
	case RZ_IL_OP_DIV:
		rz_bv_div_inplace(xv, yv);
		break;
	default:
		RZ_LOG_WARN("RzAbsInt: Constant - eval_binop: Pure %u is not implemented.\n", code);
		// unimplemented
		val_set_top(x);
		break;
	}
}

static void eval_unop(RzILOpPureCode code, RZ_NONNULL RZ_INOUT RzAbsIntVal *val) {
	if (!AD(val)->is_const) {
		return;
	}
	RzBitVector *bv = &AD(val)->bv;
	switch (code) {
	case RZ_IL_OP_LOGNOT:
	case RZ_IL_OP_INV:
		rz_bv_not_inplace(bv);
		break;
	case RZ_IL_OP_IS_ZERO:
		val_set_const_bool(val, rz_bv_is_zero_vector(bv));
		break;
	case RZ_IL_OP_LSB:
		val_set_const_bool(val, rz_bv_lsb(bv));
		break;
	case RZ_IL_OP_MSB:
		val_set_const_bool(val, rz_bv_msb(bv));
		break;
	case RZ_IL_OP_NEG:
		rz_bv_neg_inplace(bv);
		break;
	default:
		RZ_LOG_WARN("RzAbsInt: Constant - eval_unop: Pure %u is not implemented.\n", code);
		// unimplemented
		val_set_top(val);
		break;
	}
}

RZ_IPI RzAbsIntValueDomain rz_absint_value_domain_const = {
	.name = "constant",
	.val_new_top = val_new_top,
	.val_free = val_free,
	.set_top = val_set_top,
	.set_const_bool = val_set_const_bool,
	.set_const_bv = val_set_const_bv,
	.is_top = val_is_top,
	.may_be_bool = val_may_be_bool,
	.to_concrete_const = to_concrete_const,
	.copy = val_copy,
	.join = join_val,
	.val_as_str = val_as_str,
	.eval_cast = eval_cast,
	.eval_shift = eval_shift,
	.eval_binop = eval_binop,
	.eval_unop = eval_unop
};
