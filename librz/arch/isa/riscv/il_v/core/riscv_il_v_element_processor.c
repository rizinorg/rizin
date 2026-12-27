// SPDX-FileCopyrightText: 2026 Mostafa Mahmoud <ubermenchun@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "riscv_il_v_element_processor.h"
#include "riscv_il_v_base.h"

#include "analysis_private.h"
#include "../../riscv_il_base.h"

#include <rz_il/rz_il_opbuilder_begin.h>

RzILOpBitVector *rvv_elements_const(ut64 value) {
	return UN(RVV_VLEN, value);
}

RzILOpBitVector *rvv_elements_width(const char *width_varname) {
	return UNSIGNED(RVV_VLEN, VARL(width_varname));
}

/* Every element width local, with the RVV_VLEN wide locals derived from it: its lane
 * mask (the low width bits set) and its sign bit. */
static const struct {
	const char *width;
	const char *lane_mask;
	const char *sign_bit;
} rvv_element_widths[] = {
	{ "_rvv_eew", "_rvv_eew_mask", "_rvv_eew_sign_bit" },
	{ "_rvv_small_eew", "_rvv_small_eew_mask", "_rvv_small_eew_sign_bit" },
	{ "_rvv_large_eew", "_rvv_large_eew_mask", "_rvv_large_eew_sign_bit" },
	{ "_rvv_reduction_eew", "_rvv_reduction_eew_mask", "_rvv_reduction_eew_sign_bit" },
	{ "_rvv_ei16_eew", "_rvv_ei16_eew_mask", "_rvv_ei16_eew_sign_bit" },
	{ "_rvv_sew", "_rvv_sew_mask", "_rvv_sew_sign_bit" },
};

/* The locals that lifters set in pre_loop or pre_element for the operations. */
const char *const RVV_SCALAR = "_rvv_scalar";
const char *const RVV_VXRM = "_rvv_vxrm";
const char *const RVV_OPERAND_A = "_rvv_operand_a";
const char *const RVV_OPERAND_B = "_rvv_operand_b";
const char *const RVV_SHIFT_DISTANCE = "_rvv_shift_distance";
const char *const RVV_RAW_RESULT = "_rvv_raw_result";
const char *const RVV_ROUNDED_RESULT = "_rvv_rounded_result";
const char *const RVV_SATURATED = "_rvv_saturated";

static size_t rvv_element_width_index(const char *width_varname) {
	for (size_t i = 0; i < RZ_ARRAY_SIZE(rvv_element_widths); i++) {
		if (RZ_STR_EQ(rvv_element_widths[i].width, width_varname)) {
			return i;
		}
	}
	rz_warn_if_reached();
	return 0;
}

/* Set an element width local together with its lane mask and its sign bit, which
 * reads, writes and sign extensions at that width use. width is owned. */
RzILOpEffect *rvv_set_element_width(const char *width_varname, RzILOpBitVector *width) {
	size_t i = rvv_element_width_index(width_varname);
	return SEQ3(SETL(width_varname, width),
		SETL(rvv_element_widths[i].lane_mask,
			SHIFTR0(rz_il_all_ones(RVV_VLEN), SUB(rvv_elements_const(RVV_VLEN), rvv_elements_width(width_varname)))),
		SETL(rvv_element_widths[i].sign_bit,
			riscv_il_sign_bit(rvv_elements_width(width_varname), RVV_VLEN)));
}

RzILOpBitVector *rvv_elements_mask(const char *width_varname) {
	return VARL(rvv_element_widths[rvv_element_width_index(width_varname)].lane_mask);
}

RzILOpBitVector *rvv_elements_mask_to_width(RzILOpBitVector *value, const char *width_varname) {
	return LOGAND(value, rvv_elements_mask(width_varname));
}

/* 1 << (width - 1): the sign bit and signed minimum of a width-bit element. */
static RzILOpBitVector *rvv_elements_sign_bit(const char *width_varname) {
	return VARL(rvv_element_widths[rvv_element_width_index(width_varname)].sign_bit);
}

/* Sign-extend an element whose bits above width_varname are clear: flipping the
 * sign bit and subtracting it again borrows through all upper bits exactly when
 * it was set. value is owned and evaluated once. */
RzILOpBitVector *rvv_elements_sign_extend(RzILOpBitVector *value, const char *width_varname) {
	return SUB(LOGXOR(value, rvv_elements_sign_bit(width_varname)), rvv_elements_sign_bit(width_varname));
}

/* Bring a zero-extended element (owned) into the form an operation works on. */
RzILOpBitVector *rvv_elements_convert(RzILOpBitVector *value, RvvOperandForm form, const char *width_varname) {
	switch (form) {
	case RVV_FORM_SIGNED:
		return rvv_elements_sign_extend(value, width_varname);
	case RVV_FORM_SHIFT:
		return riscv_il_shift_amount(value, rvv_elements_width(width_varname), RVV_VLEN);
	default:
		return value;
	}
}

RzILOpBitVector *rvv_elements_extract(const char *source, RzILOpBitVector *offset, const char *width_varname) {
	return LOGAND(SHIFTR0(VARL(source), offset), rvv_elements_mask(width_varname));
}

/* destination with the lane_mask bits at offset replaced by those of value,
 * whose bits outside lane_mask are ignored. All trees are owned. */
RzILOpBitVector *rvv_elements_deposit(const char *destination, RzILOpBitVector *value,
	RzILOpBitVector *offset, RzILOpBitVector *lane_mask) {
	RzILOpBitVector *changed = LOGXOR(VARL(destination), SHIFTL0(value, offset));
	return LOGXOR(VARL(destination), LOGAND(changed, SHIFTL0(lane_mask, DUP(offset))));
}

/* --------------------------- two-operand operations --------------------------- */

static RzILOpBitVector *rvv_elements_add(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	return ADD(a, b);
}

static RzILOpBitVector *rvv_elements_sub(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	return SUB(a, b);
}

static RzILOpBitVector *rvv_elements_rsub(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	return SUB(b, a);
}

static RzILOpBitVector *rvv_elements_and(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	return LOGAND(a, b);
}

static RzILOpBitVector *rvv_elements_or(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	return LOGOR(a, b);
}

static RzILOpBitVector *rvv_elements_xor(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	return LOGXOR(a, b);
}

static RzILOpBitVector *rvv_elements_sll(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	return SHIFTL0(a, b);
}

static RzILOpBitVector *rvv_elements_srl(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	return SHIFTR0(a, b);
}

static RzILOpBitVector *rvv_elements_sra(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	return SHIFTRA(a, b);
}

static RzILOpBitVector *rvv_elements_minu(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	return ITE(ULT(DUP(a), DUP(b)), a, b);
}

static RzILOpBitVector *rvv_elements_min(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	return ITE(SLT(DUP(a), DUP(b)), a, b);
}

static RzILOpBitVector *rvv_elements_maxu(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	return ITE(UGT(DUP(a), DUP(b)), a, b);
}

static RzILOpBitVector *rvv_elements_max(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	return ITE(SGT(DUP(a), DUP(b)), a, b);
}

static RzILOpBitVector *rvv_elements_mul(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	return MUL(a, b);
}

static RzILOpBitVector *rvv_elements_mulh(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	return SHIFTRA(MUL(a, b), rvv_elements_width(width_varname));
}

static RzILOpBitVector *rvv_elements_mulhu(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	return SHIFTR0(MUL(a, b), rvv_elements_width(width_varname));
}

static RzILOpBitVector *rvv_elements_divu(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	return ITE(IS_ZERO(DUP(b)), rvv_elements_mask(width_varname), DIV(a, b));
}

static RzILOpBitVector *rvv_elements_div(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	return ITE(IS_ZERO(DUP(b)), rvv_elements_mask(width_varname), SDIV(a, b));
}

static RzILOpBitVector *rvv_elements_remu(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	return ITE(IS_ZERO(DUP(b)), DUP(a), MOD(a, b));
}

static RzILOpBitVector *rvv_elements_rem(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	return ITE(IS_ZERO(DUP(b)), DUP(a), SMOD(a, b));
}

/* name, function, form of a, form of b, evaluates a twice, evaluates b twice */
#define RVV_BINARY_OP(name, function, a_form, b_form, reuses_a, reuses_b) \
	const RvvBinaryOp rvv_op_##name = { rvv_elements_##function, a_form, b_form, reuses_a, reuses_b };

RVV_BINARY_OP(add, add, RVV_FORM_UNSIGNED, RVV_FORM_UNSIGNED, false, false)
RVV_BINARY_OP(sub, sub, RVV_FORM_UNSIGNED, RVV_FORM_UNSIGNED, false, false)
RVV_BINARY_OP(rsub, rsub, RVV_FORM_UNSIGNED, RVV_FORM_UNSIGNED, false, false)
RVV_BINARY_OP(and, and, RVV_FORM_UNSIGNED, RVV_FORM_UNSIGNED, false, false)
RVV_BINARY_OP(or, or, RVV_FORM_UNSIGNED, RVV_FORM_UNSIGNED, false, false)
RVV_BINARY_OP(xor, xor, RVV_FORM_UNSIGNED, RVV_FORM_UNSIGNED, false, false)
RVV_BINARY_OP(sll, sll, RVV_FORM_UNSIGNED, RVV_FORM_SHIFT, false, false)
RVV_BINARY_OP(srl, srl, RVV_FORM_UNSIGNED, RVV_FORM_SHIFT, false, false)
RVV_BINARY_OP(sra, sra, RVV_FORM_SIGNED, RVV_FORM_SHIFT, false, false)
RVV_BINARY_OP(minu, minu, RVV_FORM_UNSIGNED, RVV_FORM_UNSIGNED, true, true)
RVV_BINARY_OP(min, min, RVV_FORM_SIGNED, RVV_FORM_SIGNED, true, true)
RVV_BINARY_OP(maxu, maxu, RVV_FORM_UNSIGNED, RVV_FORM_UNSIGNED, true, true)
RVV_BINARY_OP(max, max, RVV_FORM_SIGNED, RVV_FORM_SIGNED, true, true)
RVV_BINARY_OP(mul, mul, RVV_FORM_SIGNED, RVV_FORM_SIGNED, false, false)
RVV_BINARY_OP(mulh, mulh, RVV_FORM_SIGNED, RVV_FORM_SIGNED, false, false)
RVV_BINARY_OP(mulhu, mulhu, RVV_FORM_UNSIGNED, RVV_FORM_UNSIGNED, false, false)
RVV_BINARY_OP(mulhsu, mulh, RVV_FORM_SIGNED, RVV_FORM_UNSIGNED, false, false)
RVV_BINARY_OP(divu, divu, RVV_FORM_UNSIGNED, RVV_FORM_UNSIGNED, false, true)
RVV_BINARY_OP(div, div, RVV_FORM_SIGNED, RVV_FORM_SIGNED, false, true)
RVV_BINARY_OP(remu, remu, RVV_FORM_UNSIGNED, RVV_FORM_UNSIGNED, false, true)
RVV_BINARY_OP(rem, rem, RVV_FORM_SIGNED, RVV_FORM_SIGNED, false, true)

#undef RVV_BINARY_OP

/* -------------------- operations with a third element operand -------------------- */

/* a + b + carry, where carry is a 0/1 element (the v0 bit). */
RzILOpBitVector *rvv_elements_adc(RzILOpBitVector *a, RzILOpBitVector *b, RzILOpBitVector *carry) {
	return ADD(ADD(a, b), carry);
}

/* a - b - borrow, where borrow is a 0/1 element (the v0 bit). */
RzILOpBitVector *rvv_elements_sbc(RzILOpBitVector *a, RzILOpBitVector *b, RzILOpBitVector *borrow) {
	return SUB(SUB(a, b), borrow);
}

/* select ? b : a, where select is a 0/1 element (the v0 bit). */
RzILOpBitVector *rvv_elements_merge(RzILOpBitVector *a, RzILOpBitVector *b, RzILOpBitVector *select) {
	return ITE(NON_ZERO(select), b, a);
}

RzILOpBitVector *rvv_elements_macc(RzILOpBitVector *source1, RzILOpBitVector *source2,
	RzILOpBitVector *old_destination) {
	return ADD(old_destination, MUL(source1, source2));
}

RzILOpBitVector *rvv_elements_nmsac(RzILOpBitVector *source1, RzILOpBitVector *source2,
	RzILOpBitVector *old_destination) {
	return SUB(old_destination, MUL(source1, source2));
}

RzILOpBitVector *rvv_elements_madd(RzILOpBitVector *source1, RzILOpBitVector *source2,
	RzILOpBitVector *old_destination) {
	return ADD(MUL(source1, old_destination), source2);
}

RzILOpBitVector *rvv_elements_nmsub(RzILOpBitVector *source1, RzILOpBitVector *source2,
	RzILOpBitVector *old_destination) {
	return SUB(source2, MUL(source1, old_destination));
}

/*
 * Rounding increment r for (value >> distance), per the RVV vxrm rules.
 * vxrm is the 2-bit rounding mode: 0 RNU, 1 RNE, 2 RDN, 3 ROD.
 * Every discarded-bit test is a shift, and shifting by >= the width yields 0,
 * so distance == 0 needs no special case: all of the tests read as zero.
 * Callers guarantee distance < bit_size, and pass reads of locals or
 * constants for value, distance and vxrm, because all three are duplicated.
 */
static RzILOpBitVector *rvv_elements_round_increment(RzILOpBitVector *value,
	RzILOpBitVector *distance, ut32 bit_size, RzILOpBitVector *vxrm) {
	/* v[d] and v[d-1] */
	RzILOpBool *kept_lsb = LSB(SHIFTR0(DUP(value), DUP(distance)));
	RzILOpBool *round_bit = LSB(SHIFTR0(DUP(value), SUB(DUP(distance), UN(bit_size, 1))));
	/* v[d-2:0] != 0 and v[d-1:0] != 0: shift the kept bits out of the top */
	RzILOpBool *sticky = NON_ZERO(SHIFTL0(DUP(value), SUB(UN(bit_size, bit_size + 1), DUP(distance))));
	RzILOpBool *inexact = NON_ZERO(SHIFTL0(value, SUB(UN(bit_size, bit_size), distance)));
	RzILOpBool *round_up = ITE(EQ(DUP(vxrm), UN(2, 0)), round_bit,
		ITE(EQ(DUP(vxrm), UN(2, 1)), AND(DUP(round_bit), OR(sticky, DUP(kept_lsb))),
			ITE(EQ(vxrm, UN(2, 3)), AND(INV(kept_lsb), inexact), IL_FALSE)));
	return BOOL_TO_BV(round_up, bit_size);
}

/* value >> distance, rounded as vxrm says. See rvv_elements_round_increment(). */
RzILOpBitVector *rvv_elements_round_shift(RzILOpBitVector *value,
	RzILOpBitVector *distance, bool sign, ut32 bit_size, RzILOpBitVector *vxrm) {
	RzILOpBitVector *increment = rvv_elements_round_increment(DUP(value), DUP(distance), bit_size, vxrm);
	RzILOpBitVector *shifted = sign ? SHIFTRA(value, distance) : SHIFTR0(value, distance);
	return ADD(shifted, increment);
}

/* Whether result (a read of a local, owned) does not fit a width-bit element.
 * It is the exact signed result, or the exact unsigned one, where a negative
 * difference counts as a huge number. */
static RzILOpBool *rvv_elements_overflows(RzILOpBitVector *result, const char *width_varname, bool sign) {
	if (!sign) {
		return UGT(result, rvv_elements_mask(width_varname));
	}
	RzILOpBitVector *wrapped = rvv_elements_mask_to_width(DUP(result), width_varname);
	return NE(result, rvv_elements_sign_extend(wrapped, width_varname));
}

/* The signed minimum or maximum, whichever an overflowing signed result (owned)
 * is clamped to. */
RzILOpBitVector *rvv_elements_signed_limit(RzILOpBitVector *result, const char *width_varname) {
	return ITE(SLT(result, rvv_elements_const(0)), rvv_elements_sign_bit(width_varname),
		SUB(rvv_elements_sign_bit(width_varname), rvv_elements_const(1)));
}

/* Finish the callback of a saturating operation whose pre_element leaves the
 * exact result in the local called result: write limit (owned) if that does not
 * fit a width-bit element and the result otherwise, and set vxsat accordingly. */
void rvv_saturate_result(RvvILCallback *callback, RzAnalysis *analysis, const char *result,
	const char *width_varname, bool sign, RzILOpBitVector *limit) {
	callback->pre_element = rvv_seq(callback->pre_element,
		SETL(RVV_SATURATED, rvv_elements_overflows(VARL(result), width_varname, sign)));
	callback->value = ITE(VARL(RVV_SATURATED), limit, VARL(result));
	callback->effect = rvv_set_vxsat_if(analysis, VARL(RVV_SATURATED));
}

/* ------------- mask-producing: SEW-wide inputs contract to one bit ------------- */
/* The signed comparisons take RVV_FORM_SIGNED operands, all others RVV_FORM_UNSIGNED. */

/* a == b */
RzILOpBool *rvv_elements_mseq(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	return EQ(a, b);
}

/* a != b */
RzILOpBool *rvv_elements_msne(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	return INV(EQ(a, b));
}

/* a < b, unsigned */
RzILOpBool *rvv_elements_msltu(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	return ULT(a, b);
}

/* a <= b, unsigned */
RzILOpBool *rvv_elements_msleu(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	return ULE(a, b);
}

/* a > b, unsigned */
RzILOpBool *rvv_elements_msgtu(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	return UGT(a, b);
}

/* a < b, signed */
RzILOpBool *rvv_elements_mslt(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	return SLT(a, b);
}

/* a <= b, signed */
RzILOpBool *rvv_elements_msle(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	return SLE(a, b);
}

/* a > b, signed */
RzILOpBool *rvv_elements_msgt(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	return SGT(a, b);
}

/* Bit width_varname of value: the carry or borrow out of a width-bit operation
 * computed in the wide container on zero-extended operands. */
static RzILOpBool *rvv_elements_bit_above_width(RzILOpBitVector *value, const char *width_varname) {
	return NON_ZERO(LOGAND(SHIFTR0(value, rvv_elements_width(width_varname)), rvv_elements_const(1)));
}

/* Carry out of a + b + carry, where carry is 0/1. */
RzILOpBool *rvv_elements_madc(RzILOpBitVector *a, RzILOpBitVector *b, RzILOpBitVector *carry, const char *width_varname) {
	return rvv_elements_bit_above_width(ADD(ADD(a, b), carry), width_varname);
}

/* Borrow out of a - b - borrow, where borrow is 0/1: the difference is negative
 * exactly when bit width (and every bit above it) is set. */
RzILOpBool *rvv_elements_msbc(RzILOpBitVector *a, RzILOpBitVector *b, RzILOpBitVector *borrow, const char *width_varname) {
	return rvv_elements_bit_above_width(SUB(SUB(a, b), borrow), width_varname);
}
