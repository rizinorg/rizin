// SPDX-FileCopyrightText: 2026 Mostafa Mahmoud <ubermenchun@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#ifndef RISCV_IL_V_ELEMENT_PROCESSOR_H
#define RISCV_IL_V_ELEMENT_PROCESSOR_H

#include <rz_il.h>

RzILOpBitVector *rvv_elements_const(ut64 value);
RzILOpBitVector *rvv_elements_sign_extend(RzILOpBitVector *value, RzILOpBitVector *sign_bit);
RzILOpBitVector *rvv_elements_shift_amount(RzILOpBitVector *distance, RzILOpBitVector *width);
RzILOpBitVector *rvv_elements_extract(RzILOpBitVector *source, RzILOpBitVector *offset, RzILOpBitVector *lane_mask);
RzILOpBitVector *rvv_elements_deposit(RzILOpBitVector *destination, RzILOpBitVector *value,
	RzILOpBitVector *offset, RzILOpBitVector *lane_mask);
RzILOpBitVector *rvv_elements_index_to_bit(RzILOpBitVector *index, RzILOpBitVector *width);
RzILOpBitVector *rvv_elements_fill(RzILOpBitVector *low_bits, RzILOpBitVector *width);

RzILOpBitVector *rvv_elements_add(RzILOpBitVector *a, RzILOpBitVector *b);
RzILOpBitVector *rvv_elements_sub(RzILOpBitVector *a, RzILOpBitVector *b);
RzILOpBitVector *rvv_elements_rsub(RzILOpBitVector *a, RzILOpBitVector *b);
RzILOpBitVector *rvv_elements_and(RzILOpBitVector *a, RzILOpBitVector *b);
RzILOpBitVector *rvv_elements_or(RzILOpBitVector *a, RzILOpBitVector *b);
RzILOpBitVector *rvv_elements_xor(RzILOpBitVector *a, RzILOpBitVector *b);
RzILOpBitVector *rvv_elements_sll(RzILOpBitVector *a, RzILOpBitVector *b, RzILOpBitVector *width);
RzILOpBitVector *rvv_elements_srl(RzILOpBitVector *a, RzILOpBitVector *b, RzILOpBitVector *width);
RzILOpBitVector *rvv_elements_sra(RzILOpBitVector *a, RzILOpBitVector *b, RzILOpBitVector *width);
RzILOpBitVector *rvv_elements_minu(RzILOpBitVector *a, RzILOpBitVector *b);
RzILOpBitVector *rvv_elements_min(RzILOpBitVector *a, RzILOpBitVector *b);
RzILOpBitVector *rvv_elements_maxu(RzILOpBitVector *a, RzILOpBitVector *b);
RzILOpBitVector *rvv_elements_max(RzILOpBitVector *a, RzILOpBitVector *b);
RzILOpBitVector *rvv_elements_mul(RzILOpBitVector *a, RzILOpBitVector *b);
RzILOpBitVector *rvv_elements_mulh(RzILOpBitVector *a, RzILOpBitVector *b, RzILOpBitVector *width);
RzILOpBitVector *rvv_elements_mulhu(RzILOpBitVector *a, RzILOpBitVector *b, RzILOpBitVector *width);
RzILOpBitVector *rvv_elements_divu(RzILOpBitVector *a, RzILOpBitVector *b);
RzILOpBitVector *rvv_elements_div(RzILOpBitVector *a, RzILOpBitVector *b);
RzILOpBitVector *rvv_elements_remu(RzILOpBitVector *a, RzILOpBitVector *b);
RzILOpBitVector *rvv_elements_rem(RzILOpBitVector *a, RzILOpBitVector *b);

/* All the elements of a physical register at once. */
RzILOpBitVector *rvv_full_phyreg_repeat(RzILOpBitVector *element, RzILOpBitVector *lane_mask);
RzILOpBitVector *rvv_full_phyreg_add(RzILOpBitVector *a, RzILOpBitVector *b, RzILOpBitVector *lane_mask);
RzILOpBitVector *rvv_full_phyreg_sub(RzILOpBitVector *a, RzILOpBitVector *b, RzILOpBitVector *lane_mask);
RzILOpBitVector *rvv_full_phyreg_rsub(RzILOpBitVector *a, RzILOpBitVector *b, RzILOpBitVector *lane_mask);
RzILOpBitVector *rvv_full_phyreg_sll(RzILOpBitVector *a, RzILOpBitVector *b, RzILOpBitVector *width, RzILOpBitVector *lane_mask);
RzILOpBitVector *rvv_full_phyreg_srl(RzILOpBitVector *a, RzILOpBitVector *b, RzILOpBitVector *width, RzILOpBitVector *lane_mask);
RzILOpBitVector *rvv_full_phyreg_sra(RzILOpBitVector *a, RzILOpBitVector *b, RzILOpBitVector *width, RzILOpBitVector *lane_mask);

RzILOpBitVector *rvv_elements_adc(RzILOpBitVector *a, RzILOpBitVector *b, RzILOpBitVector *carry);
RzILOpBitVector *rvv_elements_sbc(RzILOpBitVector *a, RzILOpBitVector *b, RzILOpBitVector *borrow);
RzILOpBitVector *rvv_elements_merge(RzILOpBitVector *a, RzILOpBitVector *b, RzILOpBitVector *select);

/* Mask-producing: SEW-wide inputs contract to one bit, returned as a bool. */
RzILOpBool *rvv_elements_mseq(RzILOpBitVector *a, RzILOpBitVector *b);
RzILOpBool *rvv_elements_msne(RzILOpBitVector *a, RzILOpBitVector *b);
RzILOpBool *rvv_elements_msltu(RzILOpBitVector *a, RzILOpBitVector *b);
RzILOpBool *rvv_elements_msleu(RzILOpBitVector *a, RzILOpBitVector *b);
RzILOpBool *rvv_elements_msgtu(RzILOpBitVector *a, RzILOpBitVector *b);
RzILOpBool *rvv_elements_mslt(RzILOpBitVector *a, RzILOpBitVector *b);
RzILOpBool *rvv_elements_msle(RzILOpBitVector *a, RzILOpBitVector *b);
RzILOpBool *rvv_elements_msgt(RzILOpBitVector *a, RzILOpBitVector *b);
RzILOpBool *rvv_elements_madc(RzILOpBitVector *a, RzILOpBitVector *b, RzILOpBitVector *carry, RzILOpBitVector *width);
RzILOpBool *rvv_elements_msbc(RzILOpBitVector *a, RzILOpBitVector *b, RzILOpBitVector *borrow, RzILOpBitVector *width);
RzILOpBitVector *rvv_elements_msbf(RzILOpBitVector *first);
RzILOpBitVector *rvv_elements_msif(RzILOpBitVector *first);
RzILOpBitVector *rvv_elements_msof(RzILOpBitVector *first);

RzILOpBitVector *rvv_elements_macc(RzILOpBitVector *source1, RzILOpBitVector *source2,
	RzILOpBitVector *old_destination);
RzILOpBitVector *rvv_elements_nmsac(RzILOpBitVector *source1, RzILOpBitVector *source2,
	RzILOpBitVector *old_destination);
RzILOpBitVector *rvv_elements_madd(RzILOpBitVector *source1, RzILOpBitVector *source2,
	RzILOpBitVector *old_destination);
RzILOpBitVector *rvv_elements_nmsub(RzILOpBitVector *source1, RzILOpBitVector *source2,
	RzILOpBitVector *old_destination);

RzILOpBitVector *rvv_elements_round_shift(RzILOpBitVector *value, RzILOpBitVector *distance,
	bool sign, RzILOpBitVector *vxrm);
RzILOpBool *rvv_elements_unsigned_overflow(RzILOpBitVector *result, RzILOpBitVector *lane_mask);
RzILOpBool *rvv_elements_signed_overflow(RzILOpBitVector *result, RzILOpBitVector *lane_mask, RzILOpBitVector *sign_bit);
RzILOpBitVector *rvv_elements_signed_limit(RzILOpBitVector *result, RzILOpBitVector *sign_bit);

#endif // RISCV_IL_V_ELEMENT_PROCESSOR_H
