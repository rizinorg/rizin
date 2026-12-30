// SPDX-FileCopyrightText: 2026 Mostafa Mahmoud <ubermenchun@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "riscv_il_v_binary_op.h"
#include "riscv_il_v_element_processor.h"

/* name, function, whether a is signed, whether b is signed */
#define RVV_BINARY_OP(name, function, a_signed, b_signed) \
	const RvvBinaryOp rvv_binary_op_##name = { rvv_elements_##function, NULL, a_signed, b_signed };
#define RVV_BINARY_WIDTH_OP(name, function, a_signed, b_signed) \
	const RvvBinaryOp rvv_binary_op_##name = { NULL, rvv_elements_##function, a_signed, b_signed };

RVV_BINARY_OP(add, add, false, false)
RVV_BINARY_OP(sub, sub, false, false)
RVV_BINARY_OP(rsub, rsub, false, false)
RVV_BINARY_OP(and, and, false, false)
RVV_BINARY_OP(or, or, false, false)
RVV_BINARY_OP(xor, xor, false, false)
RVV_BINARY_WIDTH_OP(sll, sll, false, false)
RVV_BINARY_WIDTH_OP(srl, srl, false, false)
RVV_BINARY_WIDTH_OP(sra, sra, true, false)
RVV_BINARY_OP(minu, minu, false, false)
RVV_BINARY_OP(min, min, true, true)
RVV_BINARY_OP(maxu, maxu, false, false)
RVV_BINARY_OP(max, max, true, true)
RVV_BINARY_OP(mul, mul, true, true)
RVV_BINARY_WIDTH_OP(mulh, mulh, true, true)
RVV_BINARY_WIDTH_OP(mulhu, mulhu, false, false)
RVV_BINARY_WIDTH_OP(mulhsu, mulh, true, false)
RVV_BINARY_OP(divu, divu, false, false)
RVV_BINARY_OP(div, div, true, true)
RVV_BINARY_OP(remu, remu, false, false)
RVV_BINARY_OP(rem, rem, true, true)

#undef RVV_BINARY_OP
#undef RVV_BINARY_WIDTH_OP

/* name, the builder to set, function. The bitwise operations are the same for an element
 * and for a register. */
#define RVV_FULL_PHYREG_BINARY_OP(name, builder, function) \
	const RvvFullPhyregBinaryOp rvv_full_phyreg_binary_op_##name = { .builder = function };

RVV_FULL_PHYREG_BINARY_OP(add, build_with_mask, rvv_full_phyreg_add)
RVV_FULL_PHYREG_BINARY_OP(sub, build_with_mask, rvv_full_phyreg_sub)
RVV_FULL_PHYREG_BINARY_OP(rsub, build_with_mask, rvv_full_phyreg_rsub)
RVV_FULL_PHYREG_BINARY_OP(and, build, rvv_elements_and)
RVV_FULL_PHYREG_BINARY_OP(or, build, rvv_elements_or)
RVV_FULL_PHYREG_BINARY_OP(xor, build, rvv_elements_xor)
RVV_FULL_PHYREG_BINARY_OP(sll, build_shift, rvv_full_phyreg_sll)
RVV_FULL_PHYREG_BINARY_OP(srl, build_shift, rvv_full_phyreg_srl)
RVV_FULL_PHYREG_BINARY_OP(sra, build_shift, rvv_full_phyreg_sra)

#undef RVV_FULL_PHYREG_BINARY_OP
