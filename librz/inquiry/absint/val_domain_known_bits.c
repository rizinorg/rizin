// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file
 * \brief Known-Bits Value Domain for RzAbsInt backed by RzILAbsVal
 */

#include <rz_il/rz_il_abstract.h>
#include <rz_inquiry/rz_absint.h>

#define KB_AD(av) ((RzILAbsVal *)rz_absint_val_unpack(av))

static RZ_OWN RzAbsIntVal *kb_val_new_top_sized(ut32 width) {
	RzILAbsVal *v = RZ_NEW0(RzILAbsVal);
	if (!v) {
		return NULL;
	}
	rz_il_abs_val_init_top(v, width);
	return rz_absint_val_pack(v);
}

static RZ_OWN RzAbsIntVal *kb_val_new_top(void) {
	return kb_val_new_top_sized(0);
}

static void kb_val_free(RzAbsIntVal *val) {
	if (!val) {
		return;
	}
	RzILAbsVal *v = KB_AD(val);
	rz_il_abs_val_fini(v);
	free(v);
}

static bool kb_val_is_top(RZ_NONNULL const RzAbsIntVal *val) {
	return rz_il_abs_val_is_top(KB_AD(val));
}

static bool kb_val_may_be_bool(RZ_NONNULL const RzAbsIntVal *val, bool value) {
	return rz_il_abs_val_may_be_bool(KB_AD(val), value);
}

static ut32 kb_val_bit_width(RZ_NONNULL const RzAbsIntVal *val) {
	const RzILAbsVal *v = KB_AD(val);
	if (v->kind == RZ_IL_ABS_BOOL) {
		return 0;
	}
	return v->width;
}

static void kb_val_set_top_sized(RZ_OUT RZ_NONNULL RzAbsIntVal *dst, ut32 width) {
	RzILAbsVal *v = KB_AD(dst);
	rz_il_abs_val_fini(v);
	rz_il_abs_val_init_top(v, width);
}

static void kb_val_set_top(RZ_OUT RZ_NONNULL RzAbsIntVal *dst) {
	kb_val_set_top_sized(dst, 0);
}

static void kb_val_set_const_bool(RZ_OUT RZ_NONNULL RzAbsIntVal *dst, bool src) {
	RzILAbsVal *v = KB_AD(dst);
	rz_il_abs_val_fini(v);
	rz_il_abs_val_init_const_bool(v, src);
}

static void kb_val_set_const_bv(RZ_OUT RZ_NONNULL RzAbsIntVal *dst, RZ_IN RZ_NONNULL RzBitVector *src) {
	RzILAbsVal *v = KB_AD(dst);
	rz_il_abs_val_fini(v);
	if (!rz_il_abs_val_init_bv(v, src)) {
		rz_il_abs_val_init_top(v, rz_bv_len(src));
	}
}

static bool kb_to_concrete_const(RZ_NONNULL const RzAbsIntVal *val, RZ_NULLABLE RZ_OUT RzBitVector *out) {
	return rz_il_abs_val_to_bv(KB_AD(val), out);
}

static void kb_val_copy(RzAbsIntVal *dst_val, const RzAbsIntVal *src_val) {
	RzILAbsVal *dst = KB_AD(dst_val);
	const RzILAbsVal *src = KB_AD(src_val);
	if (dst == src) {
		return;
	}
	RzILAbsVal tmp;
	if (!rz_il_abs_val_copy(&tmp, src)) {
		rz_il_abs_val_fini(dst);
		rz_il_abs_val_init_top(dst, 0);
		return;
	}
	rz_il_abs_val_fini(dst);
	*dst = tmp;
}

static bool kb_join_val(RZ_BORROW RZ_INOUT RzAbsIntVal *a, RZ_BORROW RZ_IN const RzAbsIntVal *b) {
	return rz_il_abs_val_join(KB_AD(a), KB_AD(b));
}

/**
 * \brief Alignment-preserving widening for known-bits values.
 *
 * Joins \p b into \p a; if any known bits at or above bit position k = lsb(changed)
 * changed, clears all known bits at positions >= k while preserving lower known bits
 * (such as pointer stride alignment like p += 8 -> zeros & 7 == 7).
 */
static bool kb_widen_val(RZ_BORROW RZ_INOUT RzAbsIntVal *a, RZ_BORROW RZ_IN const RzAbsIntVal *b) {
	RzILAbsVal *va = KB_AD(a);
	const RzILAbsVal *vb = KB_AD(b);
	if (va->kind != RZ_IL_ABS_KNOWN_BITS || vb->kind != RZ_IL_ABS_KNOWN_BITS || va->width != vb->width) {
		return rz_il_abs_val_join(va, vb);
	}
	ut32 w = va->width;
	if (w > 64) {
		if (!rz_il_abs_val_join(va, vb)) {
			return false;
		}
		if (va->kind == RZ_IL_ABS_KNOWN_BITS) {
			rz_il_abs_val_fini(va);
			rz_il_abs_val_init_top(va, w);
		}
		return true;
	}
	ut64 old_z = va->data.bits.zeros;
	ut64 old_o = va->data.bits.ones;
	if (!rz_il_abs_val_join(va, vb)) {
		return false;
	}
	if (va->kind != RZ_IL_ABS_KNOWN_BITS) {
		return true;
	}
	ut64 diff = (old_z ^ va->data.bits.zeros) | (old_o ^ va->data.bits.ones);
	if (!diff) {
		return true;
	}
	ut64 lsb = diff & (0ULL - diff);
	ut64 keep_mask = lsb - 1ULL;
	rz_il_abs_val_init_known_bits(va, w, va->data.bits.zeros & keep_mask, va->data.bits.ones & keep_mask);
	return true;
}

static bool kb_val_as_str(RZ_NONNULL const RzAbsIntVal *val, RZ_NONNULL RZ_OUT RzStrBuf *sb) {
	if (rz_il_abs_val_is_top(KB_AD(val))) {
		return rz_strbuf_append(sb, RZ_ABSINT_STR_TOP);
	}
	return rz_il_abs_val_as_str(KB_AD(val), sb);
}

static void kb_eval_cast(ut32 length, RZ_NONNULL const RzAbsIntVal *fill, RZ_INOUT RZ_NONNULL RzAbsIntVal *val) {
	rz_il_abs_val_eval_cast(length, KB_AD(fill), KB_AD(val));
}

static void kb_eval_shift(bool right, RZ_NONNULL RZ_INOUT RzAbsIntVal *x, RZ_NONNULL const RzAbsIntVal *y, RZ_NONNULL const RzAbsIntVal *fill_bit) {
	rz_il_abs_val_eval_shift(right, KB_AD(x), KB_AD(y), KB_AD(fill_bit));
}

static void kb_eval_binop(RzILOpPureCode code, RZ_NONNULL RZ_INOUT RzAbsIntVal *x, RZ_NONNULL const RzAbsIntVal *y) {
	rz_il_abs_val_eval_binop(code, KB_AD(x), KB_AD(y));
}

static void kb_eval_unop(RzILOpPureCode code, RZ_NONNULL RZ_INOUT RzAbsIntVal *val) {
	rz_il_abs_val_eval_unop(code, KB_AD(val));
}

RZ_IPI RzAbsIntValueDomain rz_absint_value_domain_known_bits = {
	.name = "known_bits",
	.val_new_top = kb_val_new_top,
	.val_new_top_sized = kb_val_new_top_sized,
	.val_free = kb_val_free,
	.set_top = kb_val_set_top,
	.set_top_sized = kb_val_set_top_sized,
	.set_const_bool = kb_val_set_const_bool,
	.set_const_bv = kb_val_set_const_bv,
	.is_top = kb_val_is_top,
	.may_be_bool = kb_val_may_be_bool,
	.val_bit_width = kb_val_bit_width,
	.to_concrete_const = kb_to_concrete_const,
	.copy = kb_val_copy,
	.join = kb_join_val,
	.widen = kb_widen_val,
	.val_as_str = kb_val_as_str,
	.eval_cast = kb_eval_cast,
	.eval_shift = kb_eval_shift,
	.eval_binop = kb_eval_binop,
	.eval_unop = kb_eval_unop
};
