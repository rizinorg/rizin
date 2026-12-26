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

typedef RzILOpBool *(*RvvCompareElementOp)(RzILOpBitVector *a, RzILOpBitVector *b,
	const char *width_varname);
typedef RzILOpBool *(*RvvCarryElementOp)(RzILOpBitVector *a, RzILOpBitVector *b,
	RzILOpBitVector *carry, const char *width_varname);

/* A negative optional_vs1 means the second operand is embedded in predicate. */
static RzILOpEffect *rvv_lift_to_mask(RzAnalysis *analysis, cs_insn *insn,
	int optional_vs1, bool masked, RzILOpBool *predicate) {
	cs_riscv *ri = &insn->detail->riscv;
	RvvOperandLayout layout = {
		.destination_base = rvv_vreg_index(ri->operands[0].reg),
		.source1_base = rvv_vreg_index(ri->operands[1].reg),
		.source2_base = optional_vs1,
		.masked = masked,
	};
	return rvv_lift_elementwise_to_mask(analysis, &layout, predicate, NULL);
}

/* ---------------------------------- compares ---------------------------------- */

/* Compares are ordinarily maskable; a masked compare may write v0. */
static RzILOpEffect *rvv_lift_vv_compare(RzAnalysis *analysis, cs_insn *insn, RvvCompareElementOp op) {
	cs_riscv *ri = &insn->detail->riscv;
	return rvv_lift_to_mask(analysis, insn, rvv_vreg_index(ri->operands[2].reg), rvv_has_mask_operand(ri, 3),
		op(rvv_binary_operand(RVV_SRC1_PHYREG), rvv_binary_operand(RVV_SRC2_PHYREG), RVV_EEW));
}

static RzILOpEffect *rvv_lift_vx_compare(RzAnalysis *analysis, cs_insn *insn, RvvCompareElementOp op) {
	return rvv_lift_to_mask(analysis, insn, -1, rvv_has_mask_operand(&insn->detail->riscv, 3),
		op(rvv_binary_operand(RVV_SRC1_PHYREG), rvv_x_element_operand(analysis, insn, 2, RVV_EEW), RVV_EEW));
}

/* The immediate is sign-extended even for the unsigned compares. */
static RzILOpEffect *rvv_lift_vi_compare(RzAnalysis *analysis, cs_insn *insn, RvvCompareElementOp op) {
	return rvv_lift_to_mask(analysis, insn, -1, rvv_has_mask_operand(&insn->detail->riscv, 3),
		op(rvv_binary_operand(RVV_SRC1_PHYREG), rvv_simm5_element_operand(insn, 2, RVV_EEW), RVV_EEW));
}

/* ------------------------------- vmadc / vmsbc -------------------------------- */

/* Never masked. The .vvm/.vxm/.vim forms read v0 as the carry/borrow in, and
 * vd == v0 is allowed because the result is a mask; the engine reads v0 from
 * the global, which is only written back after the loop. The .vv/.vx/.vi
 * forms have no carry in. */
static RzILOpBitVector *rvv_carry_in(bool has_carry_in) {
	return has_carry_in ? rvv_mask_bit("v0") : rvv_elements_const(0);
}

static RzILOpEffect *rvv_lift_vv_carry(RzAnalysis *analysis, cs_insn *insn, RvvCarryElementOp op, bool has_carry_in) {
	return rvv_lift_to_mask(analysis, insn, rvv_vreg_index(insn->detail->riscv.operands[2].reg), false,
		op(rvv_binary_operand(RVV_SRC1_PHYREG), rvv_binary_operand(RVV_SRC2_PHYREG),
			rvv_carry_in(has_carry_in), RVV_EEW));
}

static RzILOpEffect *rvv_lift_vx_carry(RzAnalysis *analysis, cs_insn *insn, RvvCarryElementOp op, bool has_carry_in) {
	return rvv_lift_to_mask(analysis, insn, -1, false,
		op(rvv_binary_operand(RVV_SRC1_PHYREG), rvv_x_element_operand(analysis, insn, 2, RVV_EEW),
			rvv_carry_in(has_carry_in), RVV_EEW));
}

static RzILOpEffect *rvv_lift_vi_carry(RzAnalysis *analysis, cs_insn *insn, RvvCarryElementOp op, bool has_carry_in) {
	return rvv_lift_to_mask(analysis, insn, -1, false,
		op(rvv_binary_operand(RVV_SRC1_PHYREG), rvv_simm5_element_operand(insn, 2, RVV_EEW),
			rvv_carry_in(has_carry_in), RVV_EEW));
}

#define DEFINE_RVV_COMPARE_LIFTER(name, kind, op) \
	DEFINE_RVV_LIFTER(name, rvv_lift_##kind##_compare(analysis, insn, rvv_elements_##op))
#define DEFINE_RVV_CARRY_LIFTER(name, kind, op, has_carry_in) \
	DEFINE_RVV_LIFTER(name, rvv_lift_##kind##_carry(analysis, insn, rvv_elements_##op, has_carry_in))

DEFINE_RVV_COMPARE_LIFTER(vmseq_vv, vv, mseq)
DEFINE_RVV_COMPARE_LIFTER(vmseq_vx, vx, mseq)
DEFINE_RVV_COMPARE_LIFTER(vmseq_vi, vi, mseq)
DEFINE_RVV_COMPARE_LIFTER(vmsne_vv, vv, msne)
DEFINE_RVV_COMPARE_LIFTER(vmsne_vx, vx, msne)
DEFINE_RVV_COMPARE_LIFTER(vmsne_vi, vi, msne)
DEFINE_RVV_COMPARE_LIFTER(vmsltu_vv, vv, msltu)
DEFINE_RVV_COMPARE_LIFTER(vmsltu_vx, vx, msltu)
DEFINE_RVV_COMPARE_LIFTER(vmslt_vv, vv, mslt)
DEFINE_RVV_COMPARE_LIFTER(vmslt_vx, vx, mslt)
DEFINE_RVV_COMPARE_LIFTER(vmsleu_vv, vv, msleu)
DEFINE_RVV_COMPARE_LIFTER(vmsleu_vx, vx, msleu)
DEFINE_RVV_COMPARE_LIFTER(vmsleu_vi, vi, msleu)
DEFINE_RVV_COMPARE_LIFTER(vmsle_vv, vv, msle)
DEFINE_RVV_COMPARE_LIFTER(vmsle_vx, vx, msle)
DEFINE_RVV_COMPARE_LIFTER(vmsle_vi, vi, msle)
DEFINE_RVV_COMPARE_LIFTER(vmsgtu_vx, vx, msgtu)
DEFINE_RVV_COMPARE_LIFTER(vmsgtu_vi, vi, msgtu)
DEFINE_RVV_COMPARE_LIFTER(vmsgt_vx, vx, msgt)
DEFINE_RVV_COMPARE_LIFTER(vmsgt_vi, vi, msgt)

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
