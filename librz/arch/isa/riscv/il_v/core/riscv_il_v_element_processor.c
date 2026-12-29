// SPDX-FileCopyrightText: 2026 Mostafa Mahmoud <ubermenchun@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "riscv_il_v_element_processor.h"
#include "riscv_il_v_base.h"

#include <rz_il/rz_il_opbuilder_begin.h>

/* Sign-extend an element whose bits above sign_bit are clear: flipping the sign
 * bit and subtracting it again borrows through all upper bits exactly when it was
 * set. value is evaluated once. */
RzILOpBitVector *rvv_elements_sign_extend(RzILOpBitVector *value, RzILOpBitVector *sign_bit) {
	return SUB(LOGXOR(value, DUP(sign_bit)), sign_bit);
}

/* A shift distance (owned) modulo the width of the shifted element. */
RzILOpBitVector *rvv_elements_shift_amount(RzILOpBitVector *distance, RzILOpBitVector *width) {
	return LOGAND(distance, SUB(width, rvv_elements_const(1)));
}

RzILOpBitVector *rvv_elements_extract(RzILOpBitVector *source, RzILOpBitVector *offset, RzILOpBitVector *lane_mask) {
	return LOGAND(SHIFTR0(source, offset), lane_mask);
}

/* destination with the lane_mask bits at offset replaced by those of value,
 * whose bits outside lane_mask are ignored. All trees are owned. */
RzILOpBitVector *rvv_elements_deposit(RzILOpBitVector *destination, RzILOpBitVector *value,
	RzILOpBitVector *offset, RzILOpBitVector *lane_mask) {
	return rz_il_blend(destination, SHIFTL0(value, offset), SHIFTL0(lane_mask, DUP(offset)));
}

/* The bit offset of element index, which may have any width. */
RzILOpBitVector *rvv_elements_index_to_bit(RzILOpBitVector *index, RzILOpBitVector *width) {
	return MUL(UNSIGNED(RVV_VLEN, index), width);
}

/* --------------------------- two-operand operations --------------------------- */
/* Results may have any bits above the element width, since the deposit drops them.
 * An operand that is evaluated more than once is bound with LET. */

static RzILOpBitVector *rvv_elements_add(RzILOpBitVector *a, RzILOpBitVector *b) {
	return ADD(a, b);
}

static RzILOpBitVector *rvv_elements_sub(RzILOpBitVector *a, RzILOpBitVector *b) {
	return SUB(a, b);
}

static RzILOpBitVector *rvv_elements_rsub(RzILOpBitVector *a, RzILOpBitVector *b) {
	return SUB(b, a);
}

static RzILOpBitVector *rvv_elements_and(RzILOpBitVector *a, RzILOpBitVector *b) {
	return LOGAND(a, b);
}

static RzILOpBitVector *rvv_elements_or(RzILOpBitVector *a, RzILOpBitVector *b) {
	return LOGOR(a, b);
}

static RzILOpBitVector *rvv_elements_xor(RzILOpBitVector *a, RzILOpBitVector *b) {
	return LOGXOR(a, b);
}

static RzILOpBitVector *rvv_elements_sll(RzILOpBitVector *a, RzILOpBitVector *b, RzILOpBitVector *width) {
	return SHIFTL0(a, rvv_elements_shift_amount(b, width));
}

static RzILOpBitVector *rvv_elements_srl(RzILOpBitVector *a, RzILOpBitVector *b, RzILOpBitVector *width) {
	return SHIFTR0(a, rvv_elements_shift_amount(b, width));
}

static RzILOpBitVector *rvv_elements_sra(RzILOpBitVector *a, RzILOpBitVector *b, RzILOpBitVector *width) {
	return SHIFTRA(a, rvv_elements_shift_amount(b, width));
}

static RzILOpBitVector *rvv_elements_minu(RzILOpBitVector *a, RzILOpBitVector *b) {
	return LET("_a", a, LET("_b", b, ITE(ULT(VARLP("_a"), VARLP("_b")), VARLP("_a"), VARLP("_b"))));
}

static RzILOpBitVector *rvv_elements_min(RzILOpBitVector *a, RzILOpBitVector *b) {
	return LET("_a", a, LET("_b", b, ITE(SLT(VARLP("_a"), VARLP("_b")), VARLP("_a"), VARLP("_b"))));
}

static RzILOpBitVector *rvv_elements_maxu(RzILOpBitVector *a, RzILOpBitVector *b) {
	return LET("_a", a, LET("_b", b, ITE(UGT(VARLP("_a"), VARLP("_b")), VARLP("_a"), VARLP("_b"))));
}

static RzILOpBitVector *rvv_elements_max(RzILOpBitVector *a, RzILOpBitVector *b) {
	return LET("_a", a, LET("_b", b, ITE(SGT(VARLP("_a"), VARLP("_b")), VARLP("_a"), VARLP("_b"))));
}

static RzILOpBitVector *rvv_elements_mul(RzILOpBitVector *a, RzILOpBitVector *b) {
	return MUL(a, b);
}

static RzILOpBitVector *rvv_elements_mulh(RzILOpBitVector *a, RzILOpBitVector *b, RzILOpBitVector *width) {
	return SHIFTRA(MUL(a, b), width);
}

static RzILOpBitVector *rvv_elements_mulhu(RzILOpBitVector *a, RzILOpBitVector *b, RzILOpBitVector *width) {
	return SHIFTR0(MUL(a, b), width);
}

static RzILOpBitVector *rvv_elements_divu(RzILOpBitVector *a, RzILOpBitVector *b) {
	return LET("_b", b, ITE(IS_ZERO(VARLP("_b")), rz_il_all_ones(RVV_VLEN), DIV(a, VARLP("_b"))));
}

static RzILOpBitVector *rvv_elements_div(RzILOpBitVector *a, RzILOpBitVector *b) {
	return LET("_b", b, ITE(IS_ZERO(VARLP("_b")), rz_il_all_ones(RVV_VLEN), SDIV(a, VARLP("_b"))));
}

static RzILOpBitVector *rvv_elements_remu(RzILOpBitVector *a, RzILOpBitVector *b) {
	return LET("_b", b, ITE(IS_ZERO(VARLP("_b")), DUP(a), MOD(a, VARLP("_b"))));
}

static RzILOpBitVector *rvv_elements_rem(RzILOpBitVector *a, RzILOpBitVector *b) {
	return LET("_b", b, ITE(IS_ZERO(VARLP("_b")), DUP(a), SMOD(a, VARLP("_b"))));
}

/* ---------------------------- whole registers ---------------------------- */

/* A register with element, which must be zero-extended, in all of its elements: the
 * quotient has a one at the start of each. */
RzILOpBitVector *rvv_register_repeat(RzILOpBitVector *element, const char *width_varname) {
	return MUL(element, DIV(rz_il_all_ones(RVV_VLEN), rvv_elements_mask(width_varname)));
}

static RzILOpBitVector *rvv_register_and(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	return LOGAND(a, b);
}

static RzILOpBitVector *rvv_register_or(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	return LOGOR(a, b);
}

static RzILOpBitVector *rvv_register_xor(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	return LOGXOR(a, b);
}

/* Only the bits below the sign bits are added, so that no carry leaves an element. Each
 * sign bit is then the xor of both sign bits and the carry that arrived in its place. */
static RzILOpBitVector *rvv_register_add(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	RzILOpBitVector *below_sign = SHIFTR0(rvv_elements_mask(width_varname), rvv_elements_const(1));
	return LET("_low", rvv_register_repeat(below_sign, width_varname),
		LOGXOR(ADD(LOGAND(a, VARLP("_low")), LOGAND(b, VARLP("_low"))),
			LOGAND(LOGXOR(DUP(a), DUP(b)), LOGNOT(VARLP("_low")))));
}

/* a - b = ~(~a + b) */
static RzILOpBitVector *rvv_register_sub(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	return LOGNOT(rvv_register_add(LOGNOT(a), b, width_varname));
}

static RzILOpBitVector *rvv_register_rsub(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	return rvv_register_sub(b, a, width_varname);
}

/* The bits of every element that are still in it after a shift right by _distance. */
static RzILOpBitVector *rvv_register_shifted_mask(const char *width_varname) {
	return rvv_register_repeat(SHIFTR0(rvv_elements_mask(width_varname), VARLP("_distance")), width_varname);
}

static RzILOpBitVector *rvv_register_sll(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	return LET("_distance", rvv_elements_shift_amount(b, rvv_elements_width(width_varname)),
		SHIFTL0(LOGAND(a, rvv_register_shifted_mask(width_varname)), VARLP("_distance")));
}

static RzILOpBitVector *rvv_register_srl(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	return LET("_distance", rvv_elements_shift_amount(b, rvv_elements_width(width_varname)),
		LOGAND(SHIFTR0(a, VARLP("_distance")), rvv_register_shifted_mask(width_varname)));
}

/* Negative elements are inverted before and after a logical shift: ~(~a >> b). */
static RzILOpBitVector *rvv_register_sra(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	RzILOpBitVector *signs = LOGAND(
		SHIFTR0(a, SUB(rvv_elements_width(width_varname), rvv_elements_const(1))),
		rvv_register_repeat(rvv_elements_const(1), width_varname));
	return LET("_negative", MUL(signs, rvv_elements_mask(width_varname)),
		LOGXOR(rvv_register_srl(LOGXOR(DUP(a), VARLP("_negative")), b, width_varname), VARLP("_negative")));
}

/* name, function, whether a is signed, whether b is signed */
#define RVV_ALU_OP(name, function, a_signed, b_signed) \
	const RvvAluOp rvv_op_##name = { rvv_elements_##function, NULL, a_signed, b_signed };
#define RVV_ALU_REGISTER_OP(name) \
	const RvvAluOp rvv_op_##name = { rvv_elements_##name, NULL, false, false, rvv_register_##name, false };
#define RVV_ALU_WIDTH_OP(name, function, a_signed, b_signed) \
	const RvvAluOp rvv_op_##name = { NULL, rvv_elements_##function, a_signed, b_signed };
#define RVV_ALU_REGISTER_SHIFT_OP(name, a_signed) \
	const RvvAluOp rvv_op_##name = { NULL, rvv_elements_##name, a_signed, false, rvv_register_##name, true };

RVV_ALU_REGISTER_OP(add)
RVV_ALU_REGISTER_OP(sub)
RVV_ALU_REGISTER_OP(rsub)
RVV_ALU_REGISTER_OP(and)
RVV_ALU_REGISTER_OP(or)
RVV_ALU_REGISTER_OP(xor)
RVV_ALU_REGISTER_SHIFT_OP(sll, false)
RVV_ALU_REGISTER_SHIFT_OP(srl, false)
RVV_ALU_REGISTER_SHIFT_OP(sra, true)
RVV_ALU_OP(minu, minu, false, false)
RVV_ALU_OP(min, min, true, true)
RVV_ALU_OP(maxu, maxu, false, false)
RVV_ALU_OP(max, max, true, true)
RVV_ALU_OP(mul, mul, true, true)
RVV_ALU_WIDTH_OP(mulh, mulh, true, true)
RVV_ALU_WIDTH_OP(mulhu, mulhu, false, false)
RVV_ALU_WIDTH_OP(mulhsu, mulh, true, false)
RVV_ALU_OP(divu, divu, false, false)
RVV_ALU_OP(div, div, true, true)
RVV_ALU_OP(remu, remu, false, false)
RVV_ALU_OP(rem, rem, true, true)

#undef RVV_ALU_OP
#undef RVV_ALU_WIDTH_OP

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
 * Callers guarantee distance < RVV_VLEN, and pass reads of locals or
 * constants for value, distance and vxrm, because all three are duplicated.
 */
static RzILOpBitVector *rvv_elements_round_increment(RzILOpBitVector *value,
	RzILOpBitVector *distance, RzILOpBitVector *vxrm) {
	/* v[d] and v[d-1] */
	RzILOpBool *kept_lsb = LSB(SHIFTR0(DUP(value), DUP(distance)));
	RzILOpBool *round_bit = LSB(SHIFTR0(DUP(value), SUB(DUP(distance), rvv_elements_const(1))));
	/* v[d-2:0] != 0 and v[d-1:0] != 0: shift the kept bits out of the top */
	RzILOpBool *sticky = NON_ZERO(SHIFTL0(DUP(value), SUB(rvv_elements_const(RVV_VLEN + 1), DUP(distance))));
	RzILOpBool *inexact = NON_ZERO(SHIFTL0(value, SUB(rvv_elements_const(RVV_VLEN), distance)));
	RzILOpBool *round_up = ITE(EQ(DUP(vxrm), UN(2, 0)), round_bit,
		ITE(EQ(DUP(vxrm), UN(2, 1)), AND(DUP(round_bit), OR(sticky, DUP(kept_lsb))),
			ITE(EQ(vxrm, UN(2, 3)), AND(INV(kept_lsb), inexact), IL_FALSE)));
	return BOOL_TO_BV(round_up, RVV_VLEN);
}

/* value >> distance, rounded as vxrm says. See rvv_elements_round_increment(). */
RzILOpBitVector *rvv_elements_round_shift(RzILOpBitVector *value,
	RzILOpBitVector *distance, bool sign, RzILOpBitVector *vxrm) {
	RzILOpBitVector *increment = rvv_elements_round_increment(DUP(value), DUP(distance), vxrm);
	return ADD(rz_il_shift_right(value, distance, sign), increment);
}

/* Whether the exact unsigned result does not fit an element, where a negative
 * difference counts as a huge number. */
RzILOpBool *rvv_elements_unsigned_overflow(RzILOpBitVector *result, RzILOpBitVector *lane_mask) {
	return UGT(result, lane_mask);
}

/* Whether the exact signed result (a read of a local) does not fit an element. */
RzILOpBool *rvv_elements_signed_overflow(RzILOpBitVector *result, RzILOpBitVector *lane_mask, RzILOpBitVector *sign_bit) {
	return NE(result, rvv_elements_sign_extend(LOGAND(DUP(result), lane_mask), sign_bit));
}

/* The signed minimum or maximum, whichever an overflowing signed result (owned)
 * is clamped to. */
RzILOpBitVector *rvv_elements_signed_limit(RzILOpBitVector *result, RzILOpBitVector *sign_bit) {
	return ITE(SLT(result, rvv_elements_const(0)), DUP(sign_bit), SUB(sign_bit, rvv_elements_const(1)));
}

/* ------------- mask-producing: SEW-wide inputs contract to one bit ------------- */
/* The signed comparisons take sign-extended operands, all others zero-extended ones. */

/* a == b */
RzILOpBool *rvv_elements_mseq(RzILOpBitVector *a, RzILOpBitVector *b) {
	return EQ(a, b);
}

/* a != b */
RzILOpBool *rvv_elements_msne(RzILOpBitVector *a, RzILOpBitVector *b) {
	return INV(EQ(a, b));
}

/* a < b, unsigned */
RzILOpBool *rvv_elements_msltu(RzILOpBitVector *a, RzILOpBitVector *b) {
	return ULT(a, b);
}

/* a <= b, unsigned */
RzILOpBool *rvv_elements_msleu(RzILOpBitVector *a, RzILOpBitVector *b) {
	return ULE(a, b);
}

/* a > b, unsigned */
RzILOpBool *rvv_elements_msgtu(RzILOpBitVector *a, RzILOpBitVector *b) {
	return UGT(a, b);
}

/* a < b, signed */
RzILOpBool *rvv_elements_mslt(RzILOpBitVector *a, RzILOpBitVector *b) {
	return SLT(a, b);
}

/* a <= b, signed */
RzILOpBool *rvv_elements_msle(RzILOpBitVector *a, RzILOpBitVector *b) {
	return SLE(a, b);
}

/* a > b, signed */
RzILOpBool *rvv_elements_msgt(RzILOpBitVector *a, RzILOpBitVector *b) {
	return SGT(a, b);
}

/* Carry out of a + b + carry, where carry is 0/1: bit width of the sum of zero-extended
 * operands. */
RzILOpBool *rvv_elements_madc(RzILOpBitVector *a, RzILOpBitVector *b, RzILOpBitVector *carry, RzILOpBitVector *width) {
	return NON_ZERO(rvv_elements_extract(rvv_elements_adc(a, b, carry), width, rvv_elements_const(1)));
}

/* Borrow out of a - b - borrow, where borrow is 0/1: the difference is negative
 * exactly when bit width (and every bit above it) is set. */
RzILOpBool *rvv_elements_msbc(RzILOpBitVector *a, RzILOpBitVector *b, RzILOpBitVector *borrow, RzILOpBitVector *width) {
	return NON_ZERO(rvv_elements_extract(rvv_elements_sbc(a, b, borrow), width, rvv_elements_const(1)));
}

/* vmsbf, vmsif and vmsof: the bits before, up to and including, and only at the first
 * set bit of a mask. first is that bit in place, or 0 if there is none, which gives
 * all ones, all ones and 0. */
RzILOpBitVector *rvv_elements_msbf(RzILOpBitVector *first) {
	return SUB(first, rvv_elements_const(1));
}

RzILOpBitVector *rvv_elements_msif(RzILOpBitVector *first) {
	return LOGOR(rvv_elements_msbf(DUP(first)), first);
}

RzILOpBitVector *rvv_elements_msof(RzILOpBitVector *first) {
	return first;
}
