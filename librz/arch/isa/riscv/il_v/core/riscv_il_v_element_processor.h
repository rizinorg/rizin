// SPDX-FileCopyrightText: 2026 Mostafa Mahmoud <ubermenchun@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#ifndef RISCV_IL_V_ELEMENT_PROCESSOR_H
#define RISCV_IL_V_ELEMENT_PROCESSOR_H

#include <rz_il.h>

RzILOpBitVector *rvv_elements_sign_extend(RzILOpBitVector *value, RzILOpBitVector *sign_bit);
RzILOpBitVector *rvv_elements_shift_amount(RzILOpBitVector *distance, RzILOpBitVector *width);
RzILOpBitVector *rvv_elements_extract(RzILOpBitVector *source, RzILOpBitVector *offset, RzILOpBitVector *lane_mask);
RzILOpBitVector *rvv_elements_deposit(RzILOpBitVector *destination, RzILOpBitVector *value,
	RzILOpBitVector *offset, RzILOpBitVector *lane_mask);
RzILOpBitVector *rvv_elements_index_to_bit(RzILOpBitVector *index, RzILOpBitVector *width);

/* An integer ALU operation: two elements of one width to one of the same width, with
 * no other input or effect. Equal-width instructions and reductions share these.
 * Compares are not among them, because they produce a mask bit. Signed operands are
 * to be passed sign-extended, the others zero-extended. Exactly one builder is set:
 * build_with_width if the operation depends on the element width, else build. */
typedef struct {
	RzILOpBitVector *(*build)(RzILOpBitVector *a, RzILOpBitVector *b);
	RzILOpBitVector *(*build_with_width)(RzILOpBitVector *a, RzILOpBitVector *b, RzILOpBitVector *width);
	bool a_signed;
	bool b_signed;
	/** The same for all the elements of a register at once, given the name of the element
	 * width; NULL if there is no such form. b is a register too, or, if
	 * register_needs_scalar is set, the zero-extended scalar operand. */
	RzILOpBitVector *(*build_register)(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname);
	bool register_needs_scalar;
} RvvAluOp;

RzILOpBitVector *rvv_register_repeat(RzILOpBitVector *element, const char *width_varname);

extern const RvvAluOp rvv_op_add;
extern const RvvAluOp rvv_op_sub;
extern const RvvAluOp rvv_op_rsub;
extern const RvvAluOp rvv_op_and;
extern const RvvAluOp rvv_op_or;
extern const RvvAluOp rvv_op_xor;
extern const RvvAluOp rvv_op_sll;
extern const RvvAluOp rvv_op_srl;
extern const RvvAluOp rvv_op_sra;
extern const RvvAluOp rvv_op_minu;
extern const RvvAluOp rvv_op_min;
extern const RvvAluOp rvv_op_maxu;
extern const RvvAluOp rvv_op_max;
extern const RvvAluOp rvv_op_mul;
extern const RvvAluOp rvv_op_mulh;
extern const RvvAluOp rvv_op_mulhu;
extern const RvvAluOp rvv_op_mulhsu;
extern const RvvAluOp rvv_op_divu;
extern const RvvAluOp rvv_op_div;
extern const RvvAluOp rvv_op_remu;
extern const RvvAluOp rvv_op_rem;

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
