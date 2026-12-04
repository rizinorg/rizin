// SPDX-FileCopyrightText: 2021 heersin <teablearcher@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_il/rz_il_opcodes.h>
#include <rz_il/rz_il_vm.h>

extern RZ_IPI void rz_il_vm_raise_exception(RZ_NONNULL RzILVM *vm, RzILEventException exc);

void *rz_il_handler_msb(RzILVM *vm, RzILOpBitVector *op, RzILTypePure *type) {
	rz_return_val_if_fail(vm && op && type, NULL);

	RzILOpArgsMsb *op_msb = &op->op.msb;
	RzBitVector *bv = rz_il_evaluate_bitv(vm, op_msb->bv);
	RzILBool *result = bv ? rz_il_bool_new(rz_bv_msb(bv)) : NULL;
	rz_bv_free(bv);

	*type = RZ_IL_TYPE_PURE_BOOL;
	return result;
}

void *rz_il_handler_lsb(RzILVM *vm, RzILOpBitVector *op, RzILTypePure *type) {
	rz_return_val_if_fail(vm && op && type, NULL);

	RzILOpArgsLsb *op_lsb = &op->op.lsb;
	RzBitVector *bv = rz_il_evaluate_bitv(vm, op_lsb->bv);
	RzILBool *result = bv ? rz_il_bool_new(rz_bv_lsb(bv)) : NULL;
	rz_bv_free(bv);

	*type = RZ_IL_TYPE_PURE_BOOL;
	return result;
}

void *rz_il_handler_is_zero(RzILVM *vm, RzILOpBitVector *op, RzILTypePure *type) {
	rz_return_val_if_fail(vm && op && type, NULL);

	RzILOpArgsLsb *op_lsb = &op->op.lsb;
	RzBitVector *bv = rz_il_evaluate_bitv(vm, op_lsb->bv);
	RzILBool *result = bv ? rz_il_bool_new(rz_bv_is_zero_vector(bv)) : NULL;
	rz_bv_free(bv);

	*type = RZ_IL_TYPE_PURE_BOOL;
	return result;
}

void *rz_il_handler_neg(RzILVM *vm, RzILOpBitVector *op, RzILTypePure *type) {
	rz_return_val_if_fail(vm && op && type, NULL);

	RzILOpArgsNeg *neg = &op->op.neg;

	RzBitVector *bv_arg = rz_il_evaluate_bitv(vm, neg->bv);
	RzBitVector *bv_result = bv_arg && rz_bv_neg_inplace(bv_arg) ? bv_arg : NULL;
	if (!bv_result) {
		rz_bv_free(bv_arg);
	}

	*type = RZ_IL_TYPE_PURE_BITVECTOR;
	return bv_result;
}

void *rz_il_handler_logical_not(RzILVM *vm, RzILOpBitVector *op, RzILTypePure *type) {
	rz_return_val_if_fail(vm && op && type, NULL);

	RzILOpArgsLogNot *op_not = &op->op.lognot;

	RzBitVector *bv = rz_il_evaluate_bitv(vm, op_not->bv);
	RzBitVector *result = bv && rz_bv_not_inplace(bv) ? bv : NULL;
	if (!result) {
		rz_bv_free(bv);
	}

	*type = RZ_IL_TYPE_PURE_BITVECTOR;
	return result;
}

void *rz_il_handler_eq(RzILVM *vm, RzILOpBitVector *op, RzILTypePure *type) {
	rz_return_val_if_fail(vm && op && type, NULL);

	RzILOpArgsSle *op_sle = &op->op.sle;

	RzBitVector *x = rz_il_evaluate_bitv(vm, op_sle->x);
	RzBitVector *y = rz_il_evaluate_bitv(vm, op_sle->y);
	RzILBool *result = x && y ? rz_il_bool_new(rz_bv_eq(x, y)) : NULL;
	rz_bv_free(x);
	rz_bv_free(y);

	*type = RZ_IL_TYPE_PURE_BOOL;
	return result;
}

void *rz_il_handler_sle(RzILVM *vm, RzILOpBitVector *op, RzILTypePure *type) {
	rz_return_val_if_fail(vm && op && type, NULL);

	RzILOpArgsSle *op_sle = &op->op.sle;

	RzBitVector *x = rz_il_evaluate_bitv(vm, op_sle->x);
	RzBitVector *y = rz_il_evaluate_bitv(vm, op_sle->y);
	RzILBool *result = x && y ? rz_il_bool_new(rz_bv_sle(x, y)) : NULL;
	rz_bv_free(x);
	rz_bv_free(y);

	*type = RZ_IL_TYPE_PURE_BOOL;
	return result;
}

void *rz_il_handler_ule(RzILVM *vm, RzILOpBitVector *op, RzILTypePure *type) {
	rz_return_val_if_fail(vm && op && type, NULL);

	RzILOpArgsUle *op_ule = &op->op.ule;

	RzBitVector *x = rz_il_evaluate_bitv(vm, op_ule->x);
	RzBitVector *y = rz_il_evaluate_bitv(vm, op_ule->y);
	RzILBool *result = x && y ? rz_il_bool_new(rz_bv_ule(x, y)) : NULL;
	rz_bv_free(x);
	rz_bv_free(y);

	*type = RZ_IL_TYPE_PURE_BOOL;
	return result;
}

void *rz_il_handler_add(RzILVM *vm, RzILOpBitVector *op, RzILTypePure *type) {
	rz_return_val_if_fail(vm && op && type, NULL);

	RzILOpArgsAdd *op_add = &op->op.add;

	RzBitVector *x = rz_il_evaluate_bitv(vm, op_add->x);
	RzBitVector *y = rz_il_evaluate_bitv(vm, op_add->y);
	RzBitVector *result = x && y && rz_bv_add_inplace(x, y, NULL) ? x : NULL;
	if (!result) {
		rz_bv_free(x);
	}
	rz_bv_free(y);

	*type = RZ_IL_TYPE_PURE_BITVECTOR;
	return result;
}

void *rz_il_handler_append(RzILVM *vm, RzILOpBitVector *op, RzILTypePure *type) {
	rz_return_val_if_fail(vm && op && type, NULL);

	RzILOpArgsAppend *op_append = &op->op.append;

	RzBitVector *high = rz_il_evaluate_bitv(vm, op_append->high);
	RzBitVector *low = rz_il_evaluate_bitv(vm, op_append->low);
	RzBitVector *result = NULL;
	if (high && low) {
		if (rz_bv_len(low) + rz_bv_len(high) <= 64) {
			// small bitvectors: extending low cannot fail, so append into it
			rz_bv_append_inplace(low, high);
			result = low;
			low = NULL;
		} else {
			result = rz_bv_append(low, high);
		}
	}
	rz_bv_free(low);
	rz_bv_free(high);

	*type = RZ_IL_TYPE_PURE_BITVECTOR;
	return result;
}

void *rz_il_handler_logical_and(RzILVM *vm, RzILOpBitVector *op, RzILTypePure *type) {
	rz_return_val_if_fail(vm && op && type, NULL);

	RzILOpArgsLogAnd *op_and = &op->op.logand;

	RzBitVector *x = rz_il_evaluate_bitv(vm, op_and->x);
	RzBitVector *y = rz_il_evaluate_bitv(vm, op_and->y);
	RzBitVector *result = x && y && rz_bv_and_inplace(x, y) ? x : NULL;
	if (!result) {
		rz_bv_free(x);
	}
	rz_bv_free(y);

	*type = RZ_IL_TYPE_PURE_BITVECTOR;
	return result;
}

void *rz_il_handler_logical_or(RzILVM *vm, RzILOpBitVector *op, RzILTypePure *type) {
	rz_return_val_if_fail(vm && op && type, NULL);

	RzILOpArgsAdd *op_or = &op->op.logor;

	RzBitVector *x = rz_il_evaluate_bitv(vm, op_or->x);
	RzBitVector *y = rz_il_evaluate_bitv(vm, op_or->y);
	RzBitVector *result = x && y && rz_bv_or_inplace(x, y) ? x : NULL;
	if (!result) {
		rz_bv_free(x);
	}
	rz_bv_free(y);

	*type = RZ_IL_TYPE_PURE_BITVECTOR;
	return result;
}

void *rz_il_handler_logical_xor(RzILVM *vm, RzILOpBitVector *op, RzILTypePure *type) {
	rz_return_val_if_fail(vm && op && type, NULL);

	RzILOpArgsAdd *op_xor = &op->op.logxor;

	RzBitVector *x = rz_il_evaluate_bitv(vm, op_xor->x);
	RzBitVector *y = rz_il_evaluate_bitv(vm, op_xor->y);
	RzBitVector *result = x && y && rz_bv_xor_inplace(x, y) ? x : NULL;
	if (!result) {
		rz_bv_free(x);
	}
	rz_bv_free(y);

	*type = RZ_IL_TYPE_PURE_BITVECTOR;
	return result;
}

void *rz_il_handler_sub(RzILVM *vm, RzILOpBitVector *op, RzILTypePure *type) {
	rz_return_val_if_fail(vm && op && type, NULL);

	RzILOpArgsSub *op_sub = &op->op.sub;

	RzBitVector *x = rz_il_evaluate_bitv(vm, op_sub->x);
	RzBitVector *y = rz_il_evaluate_bitv(vm, op_sub->y);
	// rz_bv_sub_inplace() also negates y, which is fine since y is ours and freed below
	RzBitVector *result = x && y && x->len == y->len && rz_bv_sub_inplace(x, y, NULL) ? x : NULL;
	if (!result) {
		rz_bv_free(x);
	}
	rz_bv_free(y);

	*type = RZ_IL_TYPE_PURE_BITVECTOR;
	return result;
}

void *rz_il_handler_mul(RzILVM *vm, RzILOpBitVector *op, RzILTypePure *type) {
	rz_return_val_if_fail(vm && op && type, NULL);

	RzILOpArgsMul *op_mul = &op->op.mul;

	RzBitVector *x = rz_il_evaluate_bitv(vm, op_mul->x);
	RzBitVector *y = rz_il_evaluate_bitv(vm, op_mul->y);
	// rz_bv_mul_inplace() does not check the lengths itself, unlike rz_bv_mul()
	RzBitVector *result = x && y && x->len == y->len && rz_bv_mul_inplace(x, y) ? x : NULL;
	if (!result) {
		rz_bv_free(x);
	}
	rz_bv_free(y);

	*type = RZ_IL_TYPE_PURE_BITVECTOR;
	return result;
}

void *rz_il_handler_div(RzILVM *vm, RzILOpBitVector *op, RzILTypePure *type) {
	rz_return_val_if_fail(vm && op && type, NULL);

	RzILOpArgsDiv *op_div = &op->op.div;

	RzBitVector *x = rz_il_evaluate_bitv(vm, op_div->x);
	RzBitVector *y = rz_il_evaluate_bitv(vm, op_div->y);
	RzBitVector *result = NULL;
	if (x && y) {
		if (rz_bv_is_zero_vector(y)) {
			// all ones of y's length: y is ours, so reuse it
			rz_bv_set_all(y, true);
			result = y;
			y = NULL;
			rz_il_vm_raise_exception(vm, RZ_IL_EVENT_EXC_DIV_ZERO);
		} else if (rz_bv_div_inplace(x, y)) {
			result = x;
			x = NULL;
		}
	}

	rz_bv_free(x);
	rz_bv_free(y);

	*type = RZ_IL_TYPE_PURE_BITVECTOR;
	return result;
}

void *rz_il_handler_sdiv(RzILVM *vm, RzILOpBitVector *op, RzILTypePure *type) {
	rz_return_val_if_fail(vm && op && type, NULL);

	RzILOpArgsSdiv *op_sdiv = &op->op.sdiv;

	RzBitVector *x = rz_il_evaluate_bitv(vm, op_sdiv->x);
	RzBitVector *y = rz_il_evaluate_bitv(vm, op_sdiv->y);
	RzBitVector *result = x && y ? rz_bv_sdiv(x, y) : NULL;
	rz_bv_free(x);
	rz_bv_free(y);

	*type = RZ_IL_TYPE_PURE_BITVECTOR;
	return result;
}

void *rz_il_handler_mod(RzILVM *vm, RzILOpBitVector *op, RzILTypePure *type) {
	rz_return_val_if_fail(vm && op && type, NULL);

	RzILOpArgsMod *op_mod = &op->op.mod;

	RzBitVector *x = rz_il_evaluate_bitv(vm, op_mod->x);
	RzBitVector *y = rz_il_evaluate_bitv(vm, op_mod->y);
	RzBitVector *result = x && y && rz_bv_mod_inplace(x, y) ? x : NULL;
	if (!result) {
		rz_bv_free(x);
	}
	rz_bv_free(y);

	*type = RZ_IL_TYPE_PURE_BITVECTOR;
	return result;
}

void *rz_il_handler_smod(RzILVM *vm, RzILOpBitVector *op, RzILTypePure *type) {
	rz_return_val_if_fail(vm && op && type, NULL);

	RzILOpArgsSmod *op_smod = &op->op.smod;

	RzBitVector *x = rz_il_evaluate_bitv(vm, op_smod->x);
	RzBitVector *y = rz_il_evaluate_bitv(vm, op_smod->y);
	RzBitVector *result = x && y ? rz_bv_smod(x, y) : NULL;
	rz_bv_free(x);
	rz_bv_free(y);

	*type = RZ_IL_TYPE_PURE_BITVECTOR;
	return result;
}

void *rz_il_handler_shiftl(RzILVM *vm, RzILOpBitVector *op, RzILTypePure *type) {
	rz_return_val_if_fail(vm && op && type, NULL);

	RzILOpArgsShiftLeft *op_shiftl = &op->op.shiftl;

	RzBitVector *bv = rz_il_evaluate_bitv(vm, op_shiftl->x);
	RzBitVector *shift = rz_il_evaluate_bitv(vm, op_shiftl->y);
	RzILBool *fill_bit = rz_il_evaluate_bool(vm, op_shiftl->fill_bit);

	RzBitVector *result = NULL;
	if (bv && shift && fill_bit) {
		rz_bv_lshift_fill(bv, rz_bv_to_ut32(shift), fill_bit->b);
		result = bv;
		bv = NULL;
	}
	rz_bv_free(shift);
	rz_bv_free(bv);
	rz_il_bool_free(fill_bit);

	*type = RZ_IL_TYPE_PURE_BITVECTOR;
	return result;
}

void *rz_il_handler_shiftr(RzILVM *vm, RzILOpBitVector *op, RzILTypePure *type) {
	rz_return_val_if_fail(vm && op && type, NULL);

	RzILOpArgsShiftRight *op_shr = &op->op.shiftr;

	RzBitVector *bv = rz_il_evaluate_bitv(vm, op_shr->x);
	RzBitVector *shift = rz_il_evaluate_bitv(vm, op_shr->y);
	RzILBool *fill_bit = rz_il_evaluate_bool(vm, op_shr->fill_bit);

	RzBitVector *result = NULL;
	if (bv && shift && fill_bit) {
		rz_bv_rshift_fill(bv, rz_bv_to_ut32(shift), fill_bit->b);
		result = bv;
		bv = NULL;
	}

	rz_bv_free(shift);
	rz_bv_free(bv);
	rz_il_bool_free(fill_bit);

	*type = RZ_IL_TYPE_PURE_BITVECTOR;
	return result;
}

void *rz_il_handler_bitv(RzILVM *vm, RzILOpBitVector *op, RzILTypePure *type) {
	rz_return_val_if_fail(vm && op && type, NULL);
	RzILOpArgsBV *op_bitv = &op->op.bitv;

	RzBitVector *bv = rz_bv_dup(op_bitv->value);

	*type = RZ_IL_TYPE_PURE_BITVECTOR;
	return bv;
}

void *rz_il_handler_cast(RzILVM *vm, RzILOpBitVector *op, RzILTypePure *type) {
	rz_return_val_if_fail(vm && op && type, NULL);

	RzILOpArgsCast *op_cast = &op->op.cast;
	RzILBool *fill = rz_il_evaluate_bool(vm, op_cast->fill);
	if (!fill) {
		return NULL;
	}
	RzBitVector *bv = rz_il_evaluate_bitv(vm, op_cast->val);
	if (!bv) {
		rz_il_bool_free(fill);
		return NULL;
	}

	RzBitVector *ret;
	if (op_cast->length && op_cast->length <= 64 && bv->len <= 64) {
		// small bitvectors: resizing in place is a plain mask/fill, it cannot fail
		rz_bv_cast_inplace(bv, op_cast->length, fill->b);
		ret = bv;
	} else {
		ret = rz_bv_new(op_cast->length);
		rz_bv_set_all(ret, fill->b);
		rz_bv_copy_nbits(ret, 0, bv, 0, RZ_MIN(bv->len, ret->len));
		rz_bv_free(bv);
	}

	rz_il_bool_free(fill);

	*type = RZ_IL_TYPE_PURE_BITVECTOR;
	return ret;
}
