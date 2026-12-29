// SPDX-FileCopyrightText: 2026 Mostafa Mahmoud <ubermenchun@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "riscv_il_v.h"
#include "core/riscv_il_v_base.h"
#include "core/riscv_il_v_element_processor.h"
#include "core/riscv_il_v_core_loop.h"

#include "analysis_private.h"
#include "capstone.h"

#include <rz_il/rz_il_opbuilder_begin.h>

/**
 * \file
 * Instructions whose SEW-wide inputs at element i contract to bit i of a single
 * mask register: the integer compares and vmadc/vmsbc. Sources are ordinary
 * equal-EEW operands paged by the engine; the destination is never paged
 * (see RVV_DESTINATION_MASK). Operands are vd, vs2, vs1/rs1/imm[, v0].
 */

/* In both lifters below, scalar is the zero-extended x register or immediate
 * operand of a .vx or .vi form, RVV_VLEN wide and owned, or NULL for a .vv form. */

typedef RzILOpBool *(*RvvCompareElementOp)(RzILOpBitVector *a, RzILOpBitVector *b);
typedef RzILOpBool *(*RvvCarryElementOp)(RzILOpBitVector *a, RzILOpBitVector *b,
	RzILOpBitVector *carry, RzILOpBitVector *width);

/* The current element of vs2 (RVV_SRC1_PHYREG) or vs1 (RVV_SRC2_PHYREG). */
static RzILOpBitVector *rvv_compare_operand(const char *source, bool sign) {
	return rvv_elements_extend(rvv_binary_operand(source), sign, RVV_EEW);
}

static RzILOpEffect *rvv_lift_to_mask(RzAnalysis *analysis, cs_insn *insn, bool masked,
	RzILOpBool *predicate, RzILOpBitVector *scalar, bool sign) {
	cs_riscv *ri = &insn->detail->riscv;
	RvvOperandLayout layout = {
		.destination_base = rvv_vreg_index(ri->operands[0].reg),
		.source1_base = rvv_vreg_index(ri->operands[1].reg),
		.source2_base = scalar ? -1 : rvv_vreg_index(ri->operands[2].reg),
		.masked = masked,
	};
	RvvILCallback callback = {
		.pre_loop = rvv_seq(sign ? rvv_set_sign_bit(RVV_EEW) : NULL,
			scalar ? SETL(RVV_SCALAR, rvv_elements_extend(scalar, sign, RVV_EEW)) : NULL),
		.value = BOOL_TO_BV(predicate, RVV_VLEN),
	};
	return rvv_lift_elementwise_to_mask(analysis, &layout, &callback);
}

/* Compares are ordinarily maskable; a masked compare may write v0. */
static RzILOpEffect *rvv_lift_compare(RzAnalysis *analysis, cs_insn *insn,
	RvvCompareElementOp op, bool sign, RzILOpBitVector *scalar) {
	RzILOpBool *predicate = op(rvv_compare_operand(RVV_SRC1_PHYREG, sign),
		scalar ? VARL(RVV_SCALAR) : rvv_compare_operand(RVV_SRC2_PHYREG, sign));
	return rvv_lift_to_mask(analysis, insn, rvv_has_mask_operand(&insn->detail->riscv, 3), predicate, scalar, sign);
}

/* vmadc and vmsbc are never masked. The .vvm/.vxm/.vim forms read v0 as the
 * carry/borrow in, and vd == v0 is allowed because the result is a mask; the
 * engine reads v0 from the global, which is only written back after the loop.
 * The .vv/.vx/.vi forms have no carry in. */
static RzILOpEffect *rvv_lift_carry(RzAnalysis *analysis, cs_insn *insn,
	RvvCarryElementOp op, bool has_carry_in, RzILOpBitVector *scalar) {
	RzILOpBool *predicate = op(rvv_binary_operand(RVV_SRC1_PHYREG),
		scalar ? VARL(RVV_SCALAR) : rvv_binary_operand(RVV_SRC2_PHYREG),
		has_carry_in ? rvv_mask_bit("v0") : rvv_elements_const(0), rvv_elements_width(RVV_EEW));
	return rvv_lift_to_mask(analysis, insn, false, predicate, scalar, false);
}

/* The scalar argument of each form. The immediate is sign-extended even for the
 * unsigned compares. */
#define RVV_SCALAR_vv NULL
#define RVV_SCALAR_vx rvv_x_element_operand(analysis->bits, insn, 2, RVV_EEW)
#define RVV_SCALAR_vi rvv_simm5_element_operand(insn, 2, RVV_EEW)

#define DEFINE_RVV_COMPARE_LIFTER(name, kind, op, sign) \
	DEFINE_RVV_LIFTER(name, rvv_lift_compare(analysis, insn, rvv_elements_##op, sign, RVV_SCALAR_##kind))
#define DEFINE_RVV_CARRY_LIFTER(name, kind, op, has_carry_in) \
	DEFINE_RVV_LIFTER(name, rvv_lift_carry(analysis, insn, rvv_elements_##op, has_carry_in, RVV_SCALAR_##kind))

DEFINE_RVV_COMPARE_LIFTER(vmseq_vv, vv, mseq, false)
DEFINE_RVV_COMPARE_LIFTER(vmseq_vx, vx, mseq, false)
DEFINE_RVV_COMPARE_LIFTER(vmseq_vi, vi, mseq, false)
DEFINE_RVV_COMPARE_LIFTER(vmsne_vv, vv, msne, false)
DEFINE_RVV_COMPARE_LIFTER(vmsne_vx, vx, msne, false)
DEFINE_RVV_COMPARE_LIFTER(vmsne_vi, vi, msne, false)
DEFINE_RVV_COMPARE_LIFTER(vmsltu_vv, vv, msltu, false)
DEFINE_RVV_COMPARE_LIFTER(vmsltu_vx, vx, msltu, false)
DEFINE_RVV_COMPARE_LIFTER(vmslt_vv, vv, mslt, true)
DEFINE_RVV_COMPARE_LIFTER(vmslt_vx, vx, mslt, true)
DEFINE_RVV_COMPARE_LIFTER(vmsleu_vv, vv, msleu, false)
DEFINE_RVV_COMPARE_LIFTER(vmsleu_vx, vx, msleu, false)
DEFINE_RVV_COMPARE_LIFTER(vmsleu_vi, vi, msleu, false)
DEFINE_RVV_COMPARE_LIFTER(vmsle_vv, vv, msle, true)
DEFINE_RVV_COMPARE_LIFTER(vmsle_vx, vx, msle, true)
DEFINE_RVV_COMPARE_LIFTER(vmsle_vi, vi, msle, true)
DEFINE_RVV_COMPARE_LIFTER(vmsgtu_vx, vx, msgtu, false)
DEFINE_RVV_COMPARE_LIFTER(vmsgtu_vi, vi, msgtu, false)
DEFINE_RVV_COMPARE_LIFTER(vmsgt_vx, vx, msgt, true)
DEFINE_RVV_COMPARE_LIFTER(vmsgt_vi, vi, msgt, true)

DEFINE_RVV_CARRY_LIFTER(vmadc_vv, vv, madc, false)
DEFINE_RVV_CARRY_LIFTER(vmadc_vx, vx, madc, false)
DEFINE_RVV_CARRY_LIFTER(vmadc_vi, vi, madc, false)
DEFINE_RVV_CARRY_LIFTER(vmadc_vvm, vv, madc, true)
DEFINE_RVV_CARRY_LIFTER(vmadc_vxm, vx, madc, true)
DEFINE_RVV_CARRY_LIFTER(vmadc_vim, vi, madc, true)
DEFINE_RVV_CARRY_LIFTER(vmsbc_vv, vv, msbc, false)
DEFINE_RVV_CARRY_LIFTER(vmsbc_vx, vx, msbc, false)
DEFINE_RVV_CARRY_LIFTER(vmsbc_vvm, vv, msbc, true)
DEFINE_RVV_CARRY_LIFTER(vmsbc_vxm, vx, msbc, true)
