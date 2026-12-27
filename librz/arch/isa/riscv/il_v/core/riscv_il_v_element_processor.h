// SPDX-FileCopyrightText: 2026 Mostafa Mahmoud <ubermenchun@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#ifndef RISCV_IL_V_ELEMENT_PROCESSOR_H
#define RISCV_IL_V_ELEMENT_PROCESSOR_H

#include "riscv_il_v_core_loop.h"

RzILOpBitVector *rvv_elements_const(ut64 value);
RzILOpBitVector *rvv_elements_width(const char *width_varname);
RzILOpEffect *rvv_set_element_width(const char *width_varname, RzILOpBitVector *width);
RzILOpBitVector *rvv_elements_mask(const char *width_varname);
RzILOpBitVector *rvv_elements_mask_to_width(RzILOpBitVector *value, const char *width_varname);
RzILOpBitVector *rvv_elements_sign_extend(RzILOpBitVector *value, const char *width_varname);

/* The locals that lifters set in pre_loop or pre_element for the operations. */
extern const char *const RVV_SCALAR; ///< The scalar or immediate operand, in the form that the operation takes.
extern const char *const RVV_VXRM; ///< The fixed-point rounding mode, 2 bits.
extern const char *const RVV_OPERAND_A; ///< The first operand, if it is used more than once.
extern const char *const RVV_OPERAND_B; ///< The second operand, if it is used more than once.
extern const char *const RVV_SHIFT_DISTANCE; ///< How far a fixed-point result is shifted right.
extern const char *const RVV_RAW_RESULT; ///< A fixed-point result before rounding and saturation.
extern const char *const RVV_ROUNDED_RESULT; ///< A fixed-point result before saturation.
extern const char *const RVV_SATURATED; ///< Whether the result does not fit its element, a bool.

/* What an operation expects in the bits of an operand above its element width. */
typedef enum {
	RVV_FORM_UNSIGNED, ///< zero-extended, which is how elements are read
	RVV_FORM_SIGNED, ///< sign-extended
	RVV_FORM_SHIFT, ///< a shift distance: only the low log2(width) bits are kept
} RvvOperandForm;

RzILOpBitVector *rvv_elements_convert(RzILOpBitVector *value, RvvOperandForm form, const char *width_varname);
RzILOpBitVector *rvv_elements_extract(const char *source, RzILOpBitVector *offset,
	const char *width_varname);
RzILOpBitVector *rvv_elements_deposit(const char *destination, RzILOpBitVector *value,
	RzILOpBitVector *offset, RzILOpBitVector *lane_mask);

/* An operation on two elements. Its operands are to be passed in the given forms,
 * and as reads of locals if they are evaluated more than once. */
typedef struct {
	RzILOpBitVector *(*build)(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname);
	RvvOperandForm a_form;
	RvvOperandForm b_form;
	bool reuses_a;
	bool reuses_b;
} RvvBinaryOp;

extern const RvvBinaryOp rvv_op_add;
extern const RvvBinaryOp rvv_op_sub;
extern const RvvBinaryOp rvv_op_rsub;
extern const RvvBinaryOp rvv_op_and;
extern const RvvBinaryOp rvv_op_or;
extern const RvvBinaryOp rvv_op_xor;
extern const RvvBinaryOp rvv_op_sll;
extern const RvvBinaryOp rvv_op_srl;
extern const RvvBinaryOp rvv_op_sra;
extern const RvvBinaryOp rvv_op_minu;
extern const RvvBinaryOp rvv_op_min;
extern const RvvBinaryOp rvv_op_maxu;
extern const RvvBinaryOp rvv_op_max;
extern const RvvBinaryOp rvv_op_mul;
extern const RvvBinaryOp rvv_op_mulh;
extern const RvvBinaryOp rvv_op_mulhu;
extern const RvvBinaryOp rvv_op_mulhsu;
extern const RvvBinaryOp rvv_op_divu;
extern const RvvBinaryOp rvv_op_div;
extern const RvvBinaryOp rvv_op_remu;
extern const RvvBinaryOp rvv_op_rem;

RzILOpBitVector *rvv_elements_adc(RzILOpBitVector *a, RzILOpBitVector *b, RzILOpBitVector *carry);
RzILOpBitVector *rvv_elements_sbc(RzILOpBitVector *a, RzILOpBitVector *b, RzILOpBitVector *borrow);
RzILOpBitVector *rvv_elements_merge(RzILOpBitVector *a, RzILOpBitVector *b, RzILOpBitVector *select);

/* Mask-producing: SEW-wide inputs contract to one bit, returned as a bool. */
RzILOpBool *rvv_elements_mseq(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname);
RzILOpBool *rvv_elements_msne(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname);
RzILOpBool *rvv_elements_msltu(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname);
RzILOpBool *rvv_elements_msleu(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname);
RzILOpBool *rvv_elements_msgtu(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname);
RzILOpBool *rvv_elements_mslt(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname);
RzILOpBool *rvv_elements_msle(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname);
RzILOpBool *rvv_elements_msgt(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname);
RzILOpBool *rvv_elements_madc(RzILOpBitVector *a, RzILOpBitVector *b, RzILOpBitVector *carry, const char *width_varname);
RzILOpBool *rvv_elements_msbc(RzILOpBitVector *a, RzILOpBitVector *b, RzILOpBitVector *borrow, const char *width_varname);

RzILOpBitVector *rvv_elements_macc(RzILOpBitVector *source1, RzILOpBitVector *source2,
	RzILOpBitVector *old_destination);
RzILOpBitVector *rvv_elements_nmsac(RzILOpBitVector *source1, RzILOpBitVector *source2,
	RzILOpBitVector *old_destination);
RzILOpBitVector *rvv_elements_madd(RzILOpBitVector *source1, RzILOpBitVector *source2,
	RzILOpBitVector *old_destination);
RzILOpBitVector *rvv_elements_nmsub(RzILOpBitVector *source1, RzILOpBitVector *source2,
	RzILOpBitVector *old_destination);

RzILOpBitVector *rvv_elements_round_shift(RzILOpBitVector *value, RzILOpBitVector *distance,
	bool sign, ut32 bit_size, RzILOpBitVector *vxrm);
RzILOpBitVector *rvv_elements_signed_limit(RzILOpBitVector *result, const char *width_varname);
void rvv_saturate_result(RvvILCallback *callback, RzAnalysis *analysis, const char *result,
	const char *width_varname, bool sign, RzILOpBitVector *limit);

#endif // RISCV_IL_V_ELEMENT_PROCESSOR_H
