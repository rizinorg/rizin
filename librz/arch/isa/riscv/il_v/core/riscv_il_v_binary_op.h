// SPDX-FileCopyrightText: 2026 Mostafa Mahmoud <ubermenchun@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#ifndef RISCV_IL_V_BINARY_OP_H
#define RISCV_IL_V_BINARY_OP_H

#include <rz_il.h>

/* A plain binary operation: two elements of one width to one of the same width, with no
 * other input or effect. Compares, widening and narrowing operations, and those that use
 * vxrm or vxsat also have two operands, but are not among them. Equal-width instructions
 * and reductions share these. Signed operands are to be passed sign-extended, the others
 * zero-extended. Exactly one of build and build_with_width is set: the latter if the
 * operation depends on the element width. */
typedef struct {
	RzILOpBitVector *(*build)(RzILOpBitVector *a, RzILOpBitVector *b);
	RzILOpBitVector *(*build_with_width)(RzILOpBitVector *a, RzILOpBitVector *b, RzILOpBitVector *width);
	bool a_signed;
	bool b_signed;
} RvvBinaryOp;

/* An RvvBinaryOp on all the elements of a physical register at once, for unmasked instructions.
 * Exactly one builder is set, by what the operation needs to know of an element. */
typedef struct {
	RzILOpBitVector *(*build)(RzILOpBitVector *a, RzILOpBitVector *b);
	RzILOpBitVector *(*build_with_mask)(RzILOpBitVector *a, RzILOpBitVector *b, RzILOpBitVector *lane_mask);
	/** Shifts all the elements of register a by one distance, a zero-extended scalar. */
	RzILOpBitVector *(*build_shift)(RzILOpBitVector *a, RzILOpBitVector *distance, RzILOpBitVector *width, RzILOpBitVector *lane_mask);
} RvvFullPhyregBinaryOp;

extern const RvvBinaryOp rvv_binary_op_add;
extern const RvvBinaryOp rvv_binary_op_sub;
extern const RvvBinaryOp rvv_binary_op_rsub;
extern const RvvBinaryOp rvv_binary_op_and;
extern const RvvBinaryOp rvv_binary_op_or;
extern const RvvBinaryOp rvv_binary_op_xor;
extern const RvvBinaryOp rvv_binary_op_sll;
extern const RvvBinaryOp rvv_binary_op_srl;
extern const RvvBinaryOp rvv_binary_op_sra;
extern const RvvBinaryOp rvv_binary_op_minu;
extern const RvvBinaryOp rvv_binary_op_min;
extern const RvvBinaryOp rvv_binary_op_maxu;
extern const RvvBinaryOp rvv_binary_op_max;
extern const RvvBinaryOp rvv_binary_op_mul;
extern const RvvBinaryOp rvv_binary_op_mulh;
extern const RvvBinaryOp rvv_binary_op_mulhu;
extern const RvvBinaryOp rvv_binary_op_mulhsu;
extern const RvvBinaryOp rvv_binary_op_divu;
extern const RvvBinaryOp rvv_binary_op_div;
extern const RvvBinaryOp rvv_binary_op_remu;
extern const RvvBinaryOp rvv_binary_op_rem;

extern const RvvFullPhyregBinaryOp rvv_full_phyreg_binary_op_add;
extern const RvvFullPhyregBinaryOp rvv_full_phyreg_binary_op_sub;
extern const RvvFullPhyregBinaryOp rvv_full_phyreg_binary_op_rsub;
extern const RvvFullPhyregBinaryOp rvv_full_phyreg_binary_op_and;
extern const RvvFullPhyregBinaryOp rvv_full_phyreg_binary_op_or;
extern const RvvFullPhyregBinaryOp rvv_full_phyreg_binary_op_xor;
extern const RvvFullPhyregBinaryOp rvv_full_phyreg_binary_op_sll;
extern const RvvFullPhyregBinaryOp rvv_full_phyreg_binary_op_srl;
extern const RvvFullPhyregBinaryOp rvv_full_phyreg_binary_op_sra;

#endif // RISCV_IL_V_BINARY_OP_H
