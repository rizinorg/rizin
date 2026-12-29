// SPDX-FileCopyrightText: 2026 Mostafa Mahmoud <ubermenchun@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "riscv_il_v_element_processor.h"
#include "riscv_il_v_base.h"

#include <rz_il/rz_il_opbuilder_begin.h>

/* A constant as wide as the values that hold elements. */
RzILOpBitVector *rvv_elements_const(ut64 value) {
	return UN(RVV_VLEN, value);
}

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

/* Set all width bits of every element whose lowest bit is set in low_bits, which has no other
 * bits set. */
RzILOpBitVector *rvv_elements_fill(RzILOpBitVector *low_bits, RzILOpBitVector *width) {
	return SUB(SHIFTL0(low_bits, width), DUP(low_bits));
}

/* --------------------------- two-operand operations --------------------------- */
/* Results may have any bits above the element width, since the deposit drops them.
 * An operand that is evaluated more than once is bound with LET. */

RzILOpBitVector *rvv_elements_add(RzILOpBitVector *a, RzILOpBitVector *b) {
	return ADD(a, b);
}

RzILOpBitVector *rvv_elements_sub(RzILOpBitVector *a, RzILOpBitVector *b) {
	return SUB(a, b);
}

RzILOpBitVector *rvv_elements_rsub(RzILOpBitVector *a, RzILOpBitVector *b) {
	return SUB(b, a);
}

RzILOpBitVector *rvv_elements_and(RzILOpBitVector *a, RzILOpBitVector *b) {
	return LOGAND(a, b);
}

RzILOpBitVector *rvv_elements_or(RzILOpBitVector *a, RzILOpBitVector *b) {
	return LOGOR(a, b);
}

RzILOpBitVector *rvv_elements_xor(RzILOpBitVector *a, RzILOpBitVector *b) {
	return LOGXOR(a, b);
}

RzILOpBitVector *rvv_elements_sll(RzILOpBitVector *a, RzILOpBitVector *b, RzILOpBitVector *width) {
	return SHIFTL0(a, rvv_elements_shift_amount(b, width));
}

RzILOpBitVector *rvv_elements_srl(RzILOpBitVector *a, RzILOpBitVector *b, RzILOpBitVector *width) {
	return SHIFTR0(a, rvv_elements_shift_amount(b, width));
}

RzILOpBitVector *rvv_elements_sra(RzILOpBitVector *a, RzILOpBitVector *b, RzILOpBitVector *width) {
	return SHIFTRA(a, rvv_elements_shift_amount(b, width));
}

RzILOpBitVector *rvv_elements_minu(RzILOpBitVector *a, RzILOpBitVector *b) {
	return LET("_a", a, LET("_b", b, ITE(ULT(VARLP("_a"), VARLP("_b")), VARLP("_a"), VARLP("_b"))));
}

RzILOpBitVector *rvv_elements_min(RzILOpBitVector *a, RzILOpBitVector *b) {
	return LET("_a", a, LET("_b", b, ITE(SLT(VARLP("_a"), VARLP("_b")), VARLP("_a"), VARLP("_b"))));
}

RzILOpBitVector *rvv_elements_maxu(RzILOpBitVector *a, RzILOpBitVector *b) {
	return LET("_a", a, LET("_b", b, ITE(UGT(VARLP("_a"), VARLP("_b")), VARLP("_a"), VARLP("_b"))));
}

RzILOpBitVector *rvv_elements_max(RzILOpBitVector *a, RzILOpBitVector *b) {
	return LET("_a", a, LET("_b", b, ITE(SGT(VARLP("_a"), VARLP("_b")), VARLP("_a"), VARLP("_b"))));
}

RzILOpBitVector *rvv_elements_mul(RzILOpBitVector *a, RzILOpBitVector *b) {
	return MUL(a, b);
}

RzILOpBitVector *rvv_elements_mulh(RzILOpBitVector *a, RzILOpBitVector *b, RzILOpBitVector *width) {
	return SHIFTRA(MUL(a, b), width);
}

RzILOpBitVector *rvv_elements_mulhu(RzILOpBitVector *a, RzILOpBitVector *b, RzILOpBitVector *width) {
	return SHIFTR0(MUL(a, b), width);
}

RzILOpBitVector *rvv_elements_divu(RzILOpBitVector *a, RzILOpBitVector *b) {
	return LET("_b", b, ITE(IS_ZERO(VARLP("_b")), rz_il_all_ones(RVV_VLEN), DIV(a, VARLP("_b"))));
}

RzILOpBitVector *rvv_elements_div(RzILOpBitVector *a, RzILOpBitVector *b) {
	return LET("_b", b, ITE(IS_ZERO(VARLP("_b")), rz_il_all_ones(RVV_VLEN), SDIV(a, VARLP("_b"))));
}

RzILOpBitVector *rvv_elements_remu(RzILOpBitVector *a, RzILOpBitVector *b) {
	return LET("_b", b, ITE(IS_ZERO(VARLP("_b")), DUP(a), MOD(a, VARLP("_b"))));
}

RzILOpBitVector *rvv_elements_rem(RzILOpBitVector *a, RzILOpBitVector *b) {
	return LET("_b", b, ITE(IS_ZERO(VARLP("_b")), DUP(a), SMOD(a, VARLP("_b"))));
}

/* ------------------------- full physical registers ------------------------- */

/* A register with element, which must be zero-extended, in all of its elements: the
 * quotient has a one at the start of each. */
RzILOpBitVector *rvv_full_phyreg_repeat(RzILOpBitVector *element, RzILOpBitVector *lane_mask) {
	return MUL(element, DIV(rz_il_all_ones(RVV_VLEN), lane_mask));
}

/* Only the bits below the sign bits are added, so that no carry leaves an element. Each
 * sign bit is then the xor of both sign bits and the carry that arrived in its place. */
RzILOpBitVector *rvv_full_phyreg_add(RzILOpBitVector *a, RzILOpBitVector *b, RzILOpBitVector *lane_mask) {
	RzILOpBitVector *below_sign = SHIFTR0(DUP(lane_mask), rvv_elements_const(1));
	return LET("_low", rvv_full_phyreg_repeat(below_sign, lane_mask),
		LOGXOR(ADD(LOGAND(a, VARLP("_low")), LOGAND(b, VARLP("_low"))),
			LOGAND(LOGXOR(DUP(a), DUP(b)), LOGNOT(VARLP("_low")))));
}

/* a - b = ~(~a + b) */
RzILOpBitVector *rvv_full_phyreg_sub(RzILOpBitVector *a, RzILOpBitVector *b, RzILOpBitVector *lane_mask) {
	return LOGNOT(rvv_full_phyreg_add(LOGNOT(a), b, lane_mask));
}

RzILOpBitVector *rvv_full_phyreg_rsub(RzILOpBitVector *a, RzILOpBitVector *b, RzILOpBitVector *lane_mask) {
	return rvv_full_phyreg_sub(b, a, lane_mask);
}

/* The bits of every element that are still in it after a shift right by distance. */
static RzILOpBitVector *rvv_full_phyreg_shifted_mask(RzILOpBitVector *lane_mask, RzILOpBitVector *distance) {
	return rvv_full_phyreg_repeat(SHIFTR0(DUP(lane_mask), distance), lane_mask);
}

RzILOpBitVector *rvv_full_phyreg_sll(RzILOpBitVector *a, RzILOpBitVector *b, RzILOpBitVector *width, RzILOpBitVector *lane_mask) {
	return LET("_distance", rvv_elements_shift_amount(b, width),
		SHIFTL0(LOGAND(a, rvv_full_phyreg_shifted_mask(lane_mask, VARLP("_distance"))), VARLP("_distance")));
}

RzILOpBitVector *rvv_full_phyreg_srl(RzILOpBitVector *a, RzILOpBitVector *b, RzILOpBitVector *width, RzILOpBitVector *lane_mask) {
	return LET("_distance", rvv_elements_shift_amount(b, width),
		LOGAND(SHIFTR0(a, VARLP("_distance")), rvv_full_phyreg_shifted_mask(lane_mask, VARLP("_distance"))));
}

/* Negative elements are inverted before and after a logical shift: ~(~a >> b). */
RzILOpBitVector *rvv_full_phyreg_sra(RzILOpBitVector *a, RzILOpBitVector *b, RzILOpBitVector *width, RzILOpBitVector *lane_mask) {
	RzILOpBitVector *signs = LOGAND(
		SHIFTR0(a, SUB(DUP(width), rvv_elements_const(1))),
		rvv_full_phyreg_repeat(rvv_elements_const(1), DUP(lane_mask)));
	return LET("_negative", MUL(signs, DUP(lane_mask)),
		LOGXOR(rvv_full_phyreg_srl(LOGXOR(DUP(a), VARLP("_negative")), b, width, lane_mask), VARLP("_negative")));
}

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
