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

static RzILOpBitVector *rvv_elements_mask(const char *width_varname) {
	return SHIFTR0(rz_il_all_ones(RVV_VLEN), SUB(rvv_elements_const(RVV_VLEN), rvv_elements_width(width_varname)));
}

RzILOpBitVector *rvv_elements_mask_to_width(RzILOpBitVector *value, const char *width_varname) {
	return LOGAND(value, rvv_elements_mask(width_varname));
}

RzILOpBitVector *rvv_elements_sign_extend(RzILOpBitVector *value, const char *width_varname) {
	RzILOpBitVector *mask = rvv_elements_mask(width_varname);
	RzILOpBitVector *sign = riscv_il_sign_bit(rvv_elements_width(width_varname), RVV_VLEN);
	return ITE(NON_ZERO(LOGAND(DUP(value), sign)), LOGOR(DUP(value), LOGNOT(DUP(mask))), LOGAND(value, mask));
}

RzILOpBitVector *rvv_elements_extend(RzILOpBitVector *value, const char *width_varname, bool sign) {
	if (!sign) {
		return value;
	}
	return rvv_elements_sign_extend(value, width_varname);
}

/* The library routines take the field length as a 32-bit bitvector; the width locals are XLEN wide. */
static RzILOpBitVector *rvv_elements_width32(const char *width_varname) {
	return UNSIGNED(32, VARL(width_varname));
}

RzILOpBitVector *rvv_elements_extract(const char *source, RzILOpBitVector *offset, const char *width_varname) {
	return rz_il_extract(VARL(source), offset, rvv_elements_width32(width_varname), RVV_VLEN);
}

RzILOpBitVector *rvv_elements_deposit(const char *destination, RzILOpBitVector *value,
	RzILOpBitVector *offset, const char *width_varname) {
	return rz_il_deposit(VARL(destination), offset, rvv_elements_width32(width_varname), value, RVV_VLEN);
}

RzILOpBitVector *rvv_elements_add(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	return ADD(a, b);
}

RzILOpBitVector *rvv_elements_sub(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	return SUB(a, b);
}

RzILOpBitVector *rvv_elements_rsub(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	return SUB(b, a);
}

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

RzILOpBitVector *rvv_elements_and(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	return LOGAND(a, b);
}

RzILOpBitVector *rvv_elements_or(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	return LOGOR(a, b);
}

RzILOpBitVector *rvv_elements_xor(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	return LOGXOR(a, b);
}

RzILOpBitVector *rvv_elements_sll(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	return SHIFTL0(a, riscv_il_shift_amount(b, rvv_elements_width(width_varname), RVV_VLEN));
}

RzILOpBitVector *rvv_elements_srl(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	return SHIFTR0(a, riscv_il_shift_amount(b, rvv_elements_width(width_varname), RVV_VLEN));
}

RzILOpBitVector *rvv_elements_sra(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	return SHIFTRA(rvv_elements_sign_extend(a, width_varname), riscv_il_shift_amount(b, rvv_elements_width(width_varname), RVV_VLEN));
}

RzILOpBitVector *rvv_elements_minu(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	return ITE(ULT(DUP(a), DUP(b)), a, b);
}

RzILOpBitVector *rvv_elements_min(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	RzILOpBitVector *sa = rvv_elements_sign_extend(DUP(a), width_varname);
	RzILOpBitVector *sb = rvv_elements_sign_extend(DUP(b), width_varname);
	return ITE(SLT(sa, sb), a, b);
}

RzILOpBitVector *rvv_elements_maxu(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	return ITE(UGT(DUP(a), DUP(b)), a, b);
}

RzILOpBitVector *rvv_elements_max(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	RzILOpBitVector *sa = rvv_elements_sign_extend(DUP(a), width_varname);
	RzILOpBitVector *sb = rvv_elements_sign_extend(DUP(b), width_varname);
	return ITE(SGT(sa, sb), a, b);
}

RzILOpBitVector *rvv_elements_mul(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	return MUL(rvv_elements_sign_extend(a, width_varname), rvv_elements_sign_extend(b, width_varname));
}

RzILOpBitVector *rvv_elements_mulh(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	return SHIFTRA(MUL(rvv_elements_sign_extend(a, width_varname), rvv_elements_sign_extend(b, width_varname)), rvv_elements_width(width_varname));
}

RzILOpBitVector *rvv_elements_mulhu(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	return SHIFTR0(MUL(a, b), rvv_elements_width(width_varname));
}

RzILOpBitVector *rvv_elements_mulhsu(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	return SHIFTRA(MUL(rvv_elements_sign_extend(a, width_varname), b), rvv_elements_width(width_varname));
}

RzILOpBitVector *rvv_elements_divu(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	RzILOpBitVector *mask = rvv_elements_mask(width_varname);
	return ITE(IS_ZERO(DUP(b)), mask, DIV(a, b));
}

RzILOpBitVector *rvv_elements_div(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	RzILOpBitVector *mask = rvv_elements_mask(width_varname);
	RzILOpBitVector *sa = rvv_elements_sign_extend(a, width_varname);
	RzILOpBitVector *sb = rvv_elements_sign_extend(b, width_varname);
	return ITE(IS_ZERO(DUP(sb)), mask, SDIV(sa, sb));
}

RzILOpBitVector *rvv_elements_remu(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	return ITE(IS_ZERO(DUP(b)), a, MOD(DUP(a), b));
}

RzILOpBitVector *rvv_elements_rem(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	RzILOpBitVector *sa = rvv_elements_sign_extend(DUP(a), width_varname);
	RzILOpBitVector *sb = rvv_elements_sign_extend(b, width_varname);
	return ITE(IS_ZERO(DUP(sb)), a, SMOD(sa, sb));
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
 * Callers guarantee distance < bit_size.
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

static RzILOpBitVector *rvv_elements_round_shift(RzILOpBitVector *value,
	RzILOpBitVector *distance, bool sign, ut32 bit_size, RzILOpBitVector *vxrm) {
	RzILOpBitVector *increment = rvv_elements_round_increment(DUP(value), DUP(distance), bit_size, vxrm);
	RzILOpBitVector *shifted = sign ? SHIFTRA(value, distance) : SHIFTR0(value, distance);
	return ADD(shifted, increment);
}

RzILOpBitVector *rvv_elements_average(RzILOpBitVector *source1, RzILOpBitVector *source2,
	const char *width_varname, bool subtract, bool sign, RzILOpBitVector *vxrm) {
	/* Preserve the carry, borrow, or sign bit of the unrounded SEW+1 result. */
	const ut32 intermediate_size = RVV_VLEN + 1;
	source1 = rvv_elements_extend(source1, width_varname, sign);
	source2 = rvv_elements_extend(source2, width_varname, sign);
	source1 = CAST(intermediate_size, sign ? IL_TRUE : IL_FALSE, source1);
	source2 = CAST(intermediate_size, sign ? IL_TRUE : IL_FALSE, source2);
	RzILOpBitVector *value = subtract ? SUB(source1, source2) : ADD(source1, source2);
	RzILOpBitVector *rounded = rvv_elements_round_shift(value, UN(intermediate_size, 1), sign, intermediate_size, vxrm);
	return UNSIGNED(RVV_VLEN, rounded);
}

RzILOpBitVector *rvv_elements_scaling_shift(RzILOpBitVector *value, RzILOpBitVector *shift,
	const char *width_varname, bool arithmetic, RzILOpBitVector *vxrm) {
	if (arithmetic) {
		value = rvv_elements_sign_extend(value, width_varname);
	}
	RzILOpBitVector *distance = riscv_il_shift_amount(shift, rvv_elements_width(width_varname), RVV_VLEN);
	return rvv_elements_round_shift(value, distance, arithmetic, RVV_VLEN, vxrm);
}

RzILOpBool *rvv_elements_saddu_saturates(RzILOpBitVector *source1,
	RzILOpBitVector *source2, const char *width_varname) {
	RzILOpBitVector *maximum = rvv_elements_mask_to_width(
		rz_il_all_ones(RVV_VLEN), width_varname);
	return UGT(ADD(source1, source2), maximum);
}

RzILOpBool *rvv_elements_ssubu_saturates(RzILOpBitVector *source1,
	RzILOpBitVector *source2, const char *width_varname) {
	return ULT(source1, source2);
}

RzILOpBool *rvv_elements_smul_saturates(RzILOpBitVector *source1,
	RzILOpBitVector *source2, const char *width_varname) {
	RzILOpBitVector *minimum = riscv_il_sign_bit(rvv_elements_width(width_varname), RVV_VLEN);
	return AND(EQ(source1, DUP(minimum)), EQ(source2, minimum));
}

static RzILOpBool *rvv_elements_signed_add_sub_saturates(RzILOpBitVector *source1,
	RzILOpBitVector *source2, const char *width_varname, bool subtract) {
	RzILOpBitVector *signed_source1 = rvv_elements_sign_extend(source1, width_varname);
	RzILOpBitVector *signed_source2 = rvv_elements_sign_extend(source2, width_varname);
	RzILOpBitVector *raw = subtract
		? SUB(signed_source1, signed_source2)
		: ADD(signed_source1, signed_source2);
	RzILOpBitVector *truncated = rvv_elements_mask_to_width(DUP(raw), width_varname);
	return NE(raw, rvv_elements_sign_extend(truncated, width_varname));
}

RzILOpBool *rvv_elements_sadd_saturates(RzILOpBitVector *source1,
	RzILOpBitVector *source2, const char *width_varname) {
	return rvv_elements_signed_add_sub_saturates(source1, source2, width_varname, false);
}

RzILOpBool *rvv_elements_ssub_saturates(RzILOpBitVector *source1,
	RzILOpBitVector *source2, const char *width_varname) {
	return rvv_elements_signed_add_sub_saturates(source1, source2, width_varname, true);
}

RzILOpBitVector *rvv_elements_saddu(RzILOpBitVector *source1,
	RzILOpBitVector *source2, const char *width_varname) {
	RzILOpBitVector *maximum = rvv_elements_mask_to_width(
		rz_il_all_ones(RVV_VLEN), width_varname);
	RzILOpBitVector *sum = ADD(source1, source2);
	return ITE(UGT(DUP(sum), DUP(maximum)), maximum, sum);
}

RzILOpBitVector *rvv_elements_ssubu(RzILOpBitVector *source1,
	RzILOpBitVector *source2, const char *width_varname) {
	return ITE(ULT(DUP(source1), DUP(source2)),
		rvv_elements_const(0), SUB(source1, source2));
}

RzILOpBitVector *rvv_elements_smul(RzILOpBitVector *source1,
	RzILOpBitVector *source2, const char *width_varname, RzILOpBitVector *vxrm) {
	RzILOpBitVector *minimum = riscv_il_sign_bit(rvv_elements_width(width_varname), RVV_VLEN);
	RzILOpBitVector *maximum = SUB(DUP(minimum), rvv_elements_const(1));
	RzILOpBitVector *signed_source1 = rvv_elements_sign_extend(DUP(source1), width_varname);
	RzILOpBitVector *signed_source2 = rvv_elements_sign_extend(DUP(source2), width_varname);
	RzILOpBitVector *rounded = rvv_elements_round_shift(MUL(signed_source1, signed_source2),
		SUB(rvv_elements_width(width_varname), rvv_elements_const(1)), true, RVV_VLEN, vxrm);
	return ITE(AND(EQ(source1, DUP(minimum)), EQ(source2, minimum)), maximum, rounded);
}

static RzILOpBitVector *rvv_elements_signed_add_sub(RzILOpBitVector *source1,
	RzILOpBitVector *source2, const char *width_varname, bool subtract) {
	RzILOpBitVector *signed_source1 = rvv_elements_sign_extend(source1, width_varname);
	RzILOpBitVector *signed_source2 = rvv_elements_sign_extend(source2, width_varname);
	RzILOpBitVector *raw = subtract
		? SUB(DUP(signed_source1), signed_source2)
		: ADD(DUP(signed_source1), signed_source2);
	RzILOpBitVector *truncated = rvv_elements_mask_to_width(DUP(raw), width_varname);
	RzILOpBool *representable = EQ(raw,
		rvv_elements_sign_extend(DUP(truncated), width_varname));
	RzILOpBitVector *minimum = riscv_il_sign_bit(rvv_elements_width(width_varname), RVV_VLEN);
	RzILOpBitVector *maximum = SUB(DUP(minimum), rvv_elements_const(1));
	return ITE(representable, truncated,
		ITE(SLT(signed_source1, rvv_elements_const(0)), minimum, maximum));
}

RzILOpBitVector *rvv_elements_sadd(RzILOpBitVector *source1,
	RzILOpBitVector *source2, const char *width_varname) {
	return rvv_elements_signed_add_sub(source1, source2, width_varname, false);
}

RzILOpBitVector *rvv_elements_ssub(RzILOpBitVector *source1,
	RzILOpBitVector *source2, const char *width_varname) {
	return rvv_elements_signed_add_sub(source1, source2, width_varname, true);
}

RzILOpBool *rvv_elements_nclipu_saturates(RzILOpBitVector *source, RzILOpBitVector *shift,
	const char *source_width_varname, const char *result_width_varname, RzILOpBitVector *vxrm) {
	RzILOpBitVector *rounded = rvv_elements_scaling_shift(source, shift, source_width_varname, false, vxrm);
	RzILOpBitVector *maximum = rvv_elements_mask_to_width(
		rz_il_all_ones(RVV_VLEN), result_width_varname);
	return UGT(rounded, maximum);
}

RzILOpBitVector *rvv_elements_nclipu(RzILOpBitVector *source, RzILOpBitVector *shift,
	const char *source_width_varname, const char *result_width_varname, RzILOpBitVector *vxrm) {
	RzILOpBitVector *rounded = rvv_elements_scaling_shift(source, shift, source_width_varname, false, vxrm);
	RzILOpBitVector *maximum = rvv_elements_mask_to_width(
		rz_il_all_ones(RVV_VLEN), result_width_varname);
	return ITE(UGT(DUP(rounded), DUP(maximum)), maximum, rounded);
}

RzILOpBool *rvv_elements_nclip_saturates(RzILOpBitVector *source, RzILOpBitVector *shift,
	const char *source_width_varname, const char *result_width_varname, RzILOpBitVector *vxrm) {
	RzILOpBitVector *rounded = rvv_elements_scaling_shift(source, shift, source_width_varname, true, vxrm);
	RzILOpBitVector *truncated = rvv_elements_mask_to_width(DUP(rounded), result_width_varname);
	return NE(rounded, rvv_elements_sign_extend(truncated, result_width_varname));
}

RzILOpBitVector *rvv_elements_nclip(RzILOpBitVector *source, RzILOpBitVector *shift,
	const char *source_width_varname, const char *result_width_varname, RzILOpBitVector *vxrm) {
	RzILOpBitVector *rounded = rvv_elements_scaling_shift(source, shift, source_width_varname, true, vxrm);
	RzILOpBitVector *truncated = rvv_elements_mask_to_width(DUP(rounded), result_width_varname);
	RzILOpBool *representable = EQ(DUP(rounded),
		rvv_elements_sign_extend(DUP(truncated), result_width_varname));
	RzILOpBitVector *minimum = riscv_il_sign_bit(rvv_elements_width(result_width_varname), RVV_VLEN);
	RzILOpBitVector *maximum = SUB(DUP(minimum), rvv_elements_const(1));
	return ITE(representable, truncated,
		ITE(SLT(rounded, rvv_elements_const(0)), minimum, maximum));
}

RzILOpBitVector *rvv_elements_widening_add_sub(RzILOpBitVector *source1, const char *source1_width_varname,
	RzILOpBitVector *source2, const char *source2_width_varname, bool subtract, bool sign_extend) {
	source1 = rvv_elements_extend(source1, source1_width_varname, sign_extend);
	source2 = rvv_elements_extend(source2, source2_width_varname, sign_extend);
	return subtract ? SUB(source1, source2) : ADD(source1, source2);
}

RzILOpBitVector *rvv_elements_widening_mul(RzILOpBitVector *source1, const char *source1_width_varname,
	bool source1_signed, RzILOpBitVector *source2, const char *source2_width_varname, bool source2_signed) {
	source1 = rvv_elements_extend(source1, source1_width_varname, source1_signed);
	source2 = rvv_elements_extend(source2, source2_width_varname, source2_signed);
	return MUL(source1, source2);
}

RzILOpBitVector *rvv_elements_widening_macc(RzILOpBitVector *source1, const char *source1_width_varname,
	bool source1_signed, RzILOpBitVector *source2, const char *source2_width_varname, bool source2_signed,
	RzILOpBitVector *old_destination) {
	return ADD(rvv_elements_widening_mul(source1, source1_width_varname, source1_signed,
			   source2, source2_width_varname, source2_signed),
		old_destination);
}

/* ------------- mask-producing: SEW-wide inputs contract to one bit ------------- */
/* Operands arrive zero-extended from width_varname bits, so the unsigned
 * comparisons work on them directly; the signed ones sign-extend first. */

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
	return SLT(rvv_elements_sign_extend(a, width_varname), rvv_elements_sign_extend(b, width_varname));
}

/* a <= b, signed */
RzILOpBool *rvv_elements_msle(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	return SLE(rvv_elements_sign_extend(a, width_varname), rvv_elements_sign_extend(b, width_varname));
}

/* a > b, signed */
RzILOpBool *rvv_elements_msgt(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname) {
	return SGT(rvv_elements_sign_extend(a, width_varname), rvv_elements_sign_extend(b, width_varname));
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
