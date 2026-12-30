// SPDX-FileCopyrightText: 2026 Mostafa Mahmoud <ubermenchun@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "riscv_il_v.h"
#include "core/riscv_il_v_base.h"
#include "core/riscv_il_v_binary_op.h"
#include "core/riscv_il_v_element_processor.h"
#include "core/riscv_il_v_core_loop.h"

#include "analysis_private.h"
#include "capstone.h"

#include <rz_il/rz_il_opbuilder_begin.h>

/*
 * In all lifters below, scalar is the zero-extended x register or immediate
 * operand of a .vx or .vi form, RVV_VLEN wide and owned, or NULL for a .vv form.
 */

typedef RzILOpBitVector *(*RvvMacElementOp)(RzILOpBitVector *source1,
	RzILOpBitVector *source2, RzILOpBitVector *old_destination);

/* Lift an operation whose operands all have EEW = SEW. A negative vs2 or
 * optional_vs1 means that there is no such vector operand. v0 may only be the
 * predicate. */
static RzILOpEffect *rvv_lift_elementwise_eew_equals_sew(RzAnalysis *analysis,
	int vd, int vs2, int optional_vs1, bool masked, const RvvILCallback *callback) {
	RvvOperandLayout layout = {
		.destination_base = vd,
		.source1_base = vs2,
		.source2_base = optional_vs1,
		.masked = masked,
	};
	return rvv_lift_elementwise(analysis, &layout, callback);
}

/* vd, vs2, vs1/rs1/imm[, v0.t] */
static RzILOpEffect *rvv_lift_two_operands(RzAnalysis *analysis, cs_insn *insn,
	bool has_scalar, const RvvILCallback *callback) {
	cs_riscv *ri = &insn->detail->riscv;
	return rvv_lift_elementwise_eew_equals_sew(analysis,
		rvv_vreg_index(ri->operands[0].reg),
		rvv_vreg_index(ri->operands[1].reg),
		has_scalar ? -1 : rvv_vreg_index(ri->operands[2].reg),
		rvv_has_mask_operand(ri, 3), callback);
}

/* The current element of vs2. */
static RzILOpBitVector *rvv_first_operand(bool sign) {
	return rvv_elements_extend(rvv_binary_operand(RVV_SRC1_PHYREG), sign, RVV_EEW);
}

/* The current element of vs1, or the scalar that rvv_set_operands() has set. */
static RzILOpBitVector *rvv_second_operand(bool has_scalar, bool sign) {
	return has_scalar ? VARL(RVV_SCALAR)
			  : rvv_elements_extend(rvv_binary_operand(RVV_SRC2_PHYREG), sign, RVV_EEW);
}

/* The pre_loop step of the operands: sets the sign bit if any is signed, and the scalar
 * if there is one. NULL if there is nothing to set. */
static RzILOpEffect *rvv_set_operands(RzILOpBitVector *scalar, bool any_signed, bool scalar_signed) {
	return rvv_seq(any_signed ? rvv_set_sign_bit(RVV_EEW) : NULL,
		scalar ? SETL(RVV_SCALAR, rvv_elements_extend(scalar, scalar_signed, RVV_EEW)) : NULL);
}

static RzILOpEffect *rvv_lift_binary_full_phyreg(RzAnalysis *analysis, cs_insn *insn,
	const RvvFullPhyregBinaryOp *op, RzILOpBitVector *scalar) {
	RzILOpBitVector *a = VARL(RVV_SRC1_PHYREG);
	RzILOpBitVector *b = VARL(scalar ? RVV_SCALAR : RVV_SRC2_PHYREG);
	if (scalar && !op->build_shift) {
		scalar = rvv_full_phyreg_repeat(scalar, rvv_elements_mask(RVV_EEW));
	}
	RvvILCallback callback = {
		.effect_size = RVV_LANEWISE_EFFECT_FULL_PHYREG,
		.pre_loop = scalar ? SETL(RVV_SCALAR, scalar) : NULL,
		.value = op->build            ? op->build(a, b)
			: op->build_with_mask ? op->build_with_mask(a, b, rvv_elements_mask(RVV_EEW))
					      : op->build_shift(a, b, rvv_elements_width(RVV_EEW), rvv_elements_mask(RVV_EEW)),
	};
	return rvv_lift_two_operands(analysis, insn, scalar, &callback);
}

/* full_phyreg_op is the form of op for full registers, or NULL if there is none for these
 * operands. */
static RzILOpEffect *rvv_lift_binary(RzAnalysis *analysis, cs_insn *insn,
	const RvvBinaryOp *op, const RvvFullPhyregBinaryOp *full_phyreg_op, RzILOpBitVector *scalar) {
	if (full_phyreg_op && !rvv_has_mask_operand(&insn->detail->riscv, 3)) {
		return rvv_lift_binary_full_phyreg(analysis, insn, full_phyreg_op, scalar);
	}
	RzILOpBitVector *a = rvv_first_operand(op->a_signed);
	RzILOpBitVector *b = rvv_second_operand(scalar, op->b_signed);
	RvvILCallback callback = {
		.pre_loop = rvv_set_operands(scalar, op->a_signed || op->b_signed, op->b_signed),
		.value = op->build ? op->build(a, b) : op->build_with_width(a, b, rvv_elements_width(RVV_EEW)),
	};
	return rvv_lift_two_operands(analysis, insn, scalar, &callback);
}

/* vd, vs1/rs1, vs2[, v0.t]: unlike elsewhere, the scalar is operand 1. */
static RzILOpEffect *rvv_lift_mac(RzAnalysis *analysis, cs_insn *insn,
	RvvMacElementOp op, RzILOpBitVector *scalar) {
	cs_riscv *ri = &insn->detail->riscv;
	RzILOpBitVector *old_destination = rvv_binary_operand(RVV_DST_PHYREG);
	RvvILCallback callback = {
		.pre_loop = rvv_set_operands(scalar, false, false),
		.value = scalar
			? op(VARL(RVV_SCALAR), rvv_binary_operand(RVV_SRC1_PHYREG), old_destination)
			: op(rvv_binary_operand(RVV_SRC1_PHYREG), rvv_binary_operand(RVV_SRC2_PHYREG), old_destination),
	};
	return rvv_lift_elementwise_eew_equals_sew(analysis,
		rvv_vreg_index(ri->operands[0].reg),
		rvv_vreg_index(ri->operands[scalar ? 2 : 1].reg),
		scalar ? -1 : rvv_vreg_index(ri->operands[2].reg),
		rvv_has_mask_operand(ri, 3), &callback);
}

static RzILOpEffect *rvv_lift_average(RzAnalysis *analysis, cs_insn *insn,
	bool subtract, bool sign, RzILOpBitVector *scalar) {
	/* The carry, borrow or sign bit of the SEW+1 bit result is kept above the element. */
	RzILOpBitVector *a = rvv_first_operand(sign);
	RzILOpBitVector *b = rvv_second_operand(scalar, sign);
	RvvILCallback callback = {
		.pre_loop = rvv_seq(rvv_set_operands(scalar, sign, sign), SETL(RVV_VXRM, rvv_vxrm(analysis->bits))),
		.pre_element = SETL(RVV_RAW_RESULT, subtract ? SUB(a, b) : ADD(a, b)),
		.value = rvv_elements_round_shift(VARL(RVV_RAW_RESULT), rvv_elements_const(1), sign, VARL(RVV_VXRM)),
	};
	return rvv_lift_two_operands(analysis, insn, scalar, &callback);
}

static RzILOpEffect *rvv_lift_scaling_shift(RzAnalysis *analysis, cs_insn *insn,
	bool arithmetic, RzILOpBitVector *scalar) {
	RvvILCallback callback = {
		.pre_loop = rvv_seq(rvv_set_operands(scalar, arithmetic, false), SETL(RVV_VXRM, rvv_vxrm(analysis->bits))),
		.pre_element = SEQ2(SETL(RVV_RAW_RESULT, rvv_first_operand(arithmetic)),
			SETL(RVV_SHIFT_DISTANCE, rvv_elements_shift_amount(rvv_second_operand(scalar, false), rvv_elements_width(RVV_EEW)))),
		.value = rvv_elements_round_shift(VARL(RVV_RAW_RESULT),
			VARL(RVV_SHIFT_DISTANCE), arithmetic, VARL(RVV_VXRM)),
	};
	return rvv_lift_two_operands(analysis, insn, scalar, &callback);
}

static RzILOpEffect *rvv_lift_saturating_add_sub(RzAnalysis *analysis, cs_insn *insn,
	bool subtract, bool sign, RzILOpBitVector *scalar) {
	RzILOpBitVector *a = rvv_first_operand(sign);
	RzILOpBitVector *b = rvv_second_operand(scalar, sign);
	RvvILCallback callback = {
		.pre_loop = rvv_set_operands(scalar, sign, sign),
		.pre_element = SETL(RVV_RAW_RESULT, subtract ? SUB(a, b) : ADD(a, b)),
	};
	rvv_saturate_result(&callback, analysis, RVV_RAW_RESULT, RVV_EEW, sign, subtract);
	return rvv_lift_two_operands(analysis, insn, scalar, &callback);
}

/* vsmul: the signed product shifted right by SEW - 1, rounded and saturated. */
static RzILOpEffect *rvv_lift_saturating_multiply(RzAnalysis *analysis, cs_insn *insn, RzILOpBitVector *scalar) {
	RzILOpBitVector *product = MUL(rvv_first_operand(true), rvv_second_operand(scalar, true));
	RzILOpBitVector *rounded = rvv_elements_round_shift(VARL(RVV_RAW_RESULT),
		VARL(RVV_SHIFT_DISTANCE), true, VARL(RVV_VXRM));
	RvvILCallback callback = {
		.pre_loop = rvv_seq(rvv_set_operands(scalar, true, true),
			SEQ2(SETL(RVV_VXRM, rvv_vxrm(analysis->bits)),
				SETL(RVV_SHIFT_DISTANCE, SUB(rvv_elements_width(RVV_EEW), rvv_elements_const(1))))),
		.pre_element = SEQ2(SETL(RVV_RAW_RESULT, product), SETL(RVV_ROUNDED_RESULT, rounded)),
	};
	rvv_saturate_result(&callback, analysis, RVV_ROUNDED_RESULT, RVV_EEW, true, false);
	return rvv_lift_two_operands(analysis, insn, scalar, &callback);
}

/* The scalar argument of each form, for the ordinary operand order. */
#define RVV_SCALAR_VV    NULL
#define RVV_SCALAR_VX    rvv_x_element_operand(analysis->bits, insn, 2, RVV_EEW)
#define RVV_SCALAR_SIMM5 rvv_simm5_element_operand(insn, 2, RVV_EEW)
#define RVV_SCALAR_UIMM5 rvv_uimm5_element_operand(insn, 2, RVV_EEW)

#define DEFINE_RVV_BINARY_LIFTER(lifter_name, operation_name, scalar) \
	DEFINE_RVV_LIFTER(lifter_name, rvv_lift_binary(analysis, insn, &rvv_binary_op_##operation_name, NULL, scalar))
#define DEFINE_RVV_BINARY_FULL_PHYREG_LIFTER(lifter_name, operation_name, scalar) \
	DEFINE_RVV_LIFTER(lifter_name, rvv_lift_binary(analysis, insn, &rvv_binary_op_##operation_name, &rvv_full_phyreg_binary_op_##operation_name, scalar))

DEFINE_RVV_BINARY_FULL_PHYREG_LIFTER(vadd_vv, add, RVV_SCALAR_VV)
DEFINE_RVV_BINARY_FULL_PHYREG_LIFTER(vadd_vx, add, RVV_SCALAR_VX)
DEFINE_RVV_BINARY_FULL_PHYREG_LIFTER(vadd_vi, add, RVV_SCALAR_SIMM5)
DEFINE_RVV_BINARY_FULL_PHYREG_LIFTER(vsub_vv, sub, RVV_SCALAR_VV)
DEFINE_RVV_BINARY_FULL_PHYREG_LIFTER(vsub_vx, sub, RVV_SCALAR_VX)
DEFINE_RVV_BINARY_FULL_PHYREG_LIFTER(vrsub_vx, rsub, RVV_SCALAR_VX)
DEFINE_RVV_BINARY_FULL_PHYREG_LIFTER(vrsub_vi, rsub, RVV_SCALAR_SIMM5)
DEFINE_RVV_BINARY_FULL_PHYREG_LIFTER(vand_vv, and, RVV_SCALAR_VV)
DEFINE_RVV_BINARY_FULL_PHYREG_LIFTER(vand_vx, and, RVV_SCALAR_VX)
DEFINE_RVV_BINARY_FULL_PHYREG_LIFTER(vand_vi, and, RVV_SCALAR_SIMM5)
DEFINE_RVV_BINARY_FULL_PHYREG_LIFTER(vor_vv, or, RVV_SCALAR_VV)
DEFINE_RVV_BINARY_FULL_PHYREG_LIFTER(vor_vx, or, RVV_SCALAR_VX)
DEFINE_RVV_BINARY_FULL_PHYREG_LIFTER(vor_vi, or, RVV_SCALAR_SIMM5)
DEFINE_RVV_BINARY_FULL_PHYREG_LIFTER(vxor_vv, xor, RVV_SCALAR_VV)
DEFINE_RVV_BINARY_FULL_PHYREG_LIFTER(vxor_vx, xor, RVV_SCALAR_VX)
DEFINE_RVV_BINARY_FULL_PHYREG_LIFTER(vxor_vi, xor, RVV_SCALAR_SIMM5)
DEFINE_RVV_BINARY_LIFTER(vsll_vv, sll, RVV_SCALAR_VV)
DEFINE_RVV_BINARY_FULL_PHYREG_LIFTER(vsll_vx, sll, RVV_SCALAR_VX)
DEFINE_RVV_BINARY_FULL_PHYREG_LIFTER(vsll_vi, sll, RVV_SCALAR_UIMM5)
DEFINE_RVV_BINARY_LIFTER(vsrl_vv, srl, RVV_SCALAR_VV)
DEFINE_RVV_BINARY_FULL_PHYREG_LIFTER(vsrl_vx, srl, RVV_SCALAR_VX)
DEFINE_RVV_BINARY_FULL_PHYREG_LIFTER(vsrl_vi, srl, RVV_SCALAR_UIMM5)
DEFINE_RVV_BINARY_LIFTER(vsra_vv, sra, RVV_SCALAR_VV)
DEFINE_RVV_BINARY_FULL_PHYREG_LIFTER(vsra_vx, sra, RVV_SCALAR_VX)
DEFINE_RVV_BINARY_FULL_PHYREG_LIFTER(vsra_vi, sra, RVV_SCALAR_UIMM5)
DEFINE_RVV_BINARY_LIFTER(vminu_vv, minu, RVV_SCALAR_VV)
DEFINE_RVV_BINARY_LIFTER(vminu_vx, minu, RVV_SCALAR_VX)
DEFINE_RVV_BINARY_LIFTER(vmin_vv, min, RVV_SCALAR_VV)
DEFINE_RVV_BINARY_LIFTER(vmin_vx, min, RVV_SCALAR_VX)
DEFINE_RVV_BINARY_LIFTER(vmaxu_vv, maxu, RVV_SCALAR_VV)
DEFINE_RVV_BINARY_LIFTER(vmaxu_vx, maxu, RVV_SCALAR_VX)
DEFINE_RVV_BINARY_LIFTER(vmax_vv, max, RVV_SCALAR_VV)
DEFINE_RVV_BINARY_LIFTER(vmax_vx, max, RVV_SCALAR_VX)
DEFINE_RVV_BINARY_LIFTER(vmul_vv, mul, RVV_SCALAR_VV)
DEFINE_RVV_BINARY_LIFTER(vmul_vx, mul, RVV_SCALAR_VX)
DEFINE_RVV_BINARY_LIFTER(vmulh_vv, mulh, RVV_SCALAR_VV)
DEFINE_RVV_BINARY_LIFTER(vmulh_vx, mulh, RVV_SCALAR_VX)
DEFINE_RVV_BINARY_LIFTER(vmulhu_vv, mulhu, RVV_SCALAR_VV)
DEFINE_RVV_BINARY_LIFTER(vmulhu_vx, mulhu, RVV_SCALAR_VX)
DEFINE_RVV_BINARY_LIFTER(vmulhsu_vv, mulhsu, RVV_SCALAR_VV)
DEFINE_RVV_BINARY_LIFTER(vmulhsu_vx, mulhsu, RVV_SCALAR_VX)
DEFINE_RVV_BINARY_LIFTER(vdivu_vv, divu, RVV_SCALAR_VV)
DEFINE_RVV_BINARY_LIFTER(vdivu_vx, divu, RVV_SCALAR_VX)
DEFINE_RVV_BINARY_LIFTER(vdiv_vv, div, RVV_SCALAR_VV)
DEFINE_RVV_BINARY_LIFTER(vdiv_vx, div, RVV_SCALAR_VX)
DEFINE_RVV_BINARY_LIFTER(vremu_vv, remu, RVV_SCALAR_VV)
DEFINE_RVV_BINARY_LIFTER(vremu_vx, remu, RVV_SCALAR_VX)
DEFINE_RVV_BINARY_LIFTER(vrem_vv, rem, RVV_SCALAR_VV)
DEFINE_RVV_BINARY_LIFTER(vrem_vx, rem, RVV_SCALAR_VX)
DEFINE_RVV_LIFTER(vmacc_vv, rvv_lift_mac(analysis, insn, rvv_elements_macc, NULL))
DEFINE_RVV_LIFTER(vmacc_vx, rvv_lift_mac(analysis, insn, rvv_elements_macc, rvv_x_element_operand(analysis->bits, insn, 1, RVV_EEW)))
DEFINE_RVV_LIFTER(vnmsac_vv, rvv_lift_mac(analysis, insn, rvv_elements_nmsac, NULL))
DEFINE_RVV_LIFTER(vnmsac_vx, rvv_lift_mac(analysis, insn, rvv_elements_nmsac, rvv_x_element_operand(analysis->bits, insn, 1, RVV_EEW)))
DEFINE_RVV_LIFTER(vmadd_vv, rvv_lift_mac(analysis, insn, rvv_elements_madd, NULL))
DEFINE_RVV_LIFTER(vmadd_vx, rvv_lift_mac(analysis, insn, rvv_elements_madd, rvv_x_element_operand(analysis->bits, insn, 1, RVV_EEW)))
DEFINE_RVV_LIFTER(vnmsub_vv, rvv_lift_mac(analysis, insn, rvv_elements_nmsub, NULL))
DEFINE_RVV_LIFTER(vnmsub_vx, rvv_lift_mac(analysis, insn, rvv_elements_nmsub, rvv_x_element_operand(analysis->bits, insn, 1, RVV_EEW)))
DEFINE_RVV_LIFTER(vaaddu_vv, rvv_lift_average(analysis, insn, false, false, RVV_SCALAR_VV))
DEFINE_RVV_LIFTER(vaaddu_vx, rvv_lift_average(analysis, insn, false, false, RVV_SCALAR_VX))
DEFINE_RVV_LIFTER(vaadd_vv, rvv_lift_average(analysis, insn, false, true, RVV_SCALAR_VV))
DEFINE_RVV_LIFTER(vaadd_vx, rvv_lift_average(analysis, insn, false, true, RVV_SCALAR_VX))
DEFINE_RVV_LIFTER(vasubu_vv, rvv_lift_average(analysis, insn, true, false, RVV_SCALAR_VV))
DEFINE_RVV_LIFTER(vasubu_vx, rvv_lift_average(analysis, insn, true, false, RVV_SCALAR_VX))
DEFINE_RVV_LIFTER(vasub_vv, rvv_lift_average(analysis, insn, true, true, RVV_SCALAR_VV))
DEFINE_RVV_LIFTER(vasub_vx, rvv_lift_average(analysis, insn, true, true, RVV_SCALAR_VX))
DEFINE_RVV_LIFTER(vssrl_vv, rvv_lift_scaling_shift(analysis, insn, false, RVV_SCALAR_VV))
DEFINE_RVV_LIFTER(vssrl_vx, rvv_lift_scaling_shift(analysis, insn, false, RVV_SCALAR_VX))
DEFINE_RVV_LIFTER(vssrl_vi, rvv_lift_scaling_shift(analysis, insn, false, RVV_SCALAR_UIMM5))
DEFINE_RVV_LIFTER(vssra_vv, rvv_lift_scaling_shift(analysis, insn, true, RVV_SCALAR_VV))
DEFINE_RVV_LIFTER(vssra_vx, rvv_lift_scaling_shift(analysis, insn, true, RVV_SCALAR_VX))
DEFINE_RVV_LIFTER(vssra_vi, rvv_lift_scaling_shift(analysis, insn, true, RVV_SCALAR_UIMM5))
DEFINE_RVV_LIFTER(vsaddu_vv, rvv_lift_saturating_add_sub(analysis, insn, false, false, RVV_SCALAR_VV))
DEFINE_RVV_LIFTER(vsaddu_vx, rvv_lift_saturating_add_sub(analysis, insn, false, false, RVV_SCALAR_VX))
DEFINE_RVV_LIFTER(vsaddu_vi, rvv_lift_saturating_add_sub(analysis, insn, false, false, RVV_SCALAR_SIMM5))
DEFINE_RVV_LIFTER(vsadd_vv, rvv_lift_saturating_add_sub(analysis, insn, false, true, RVV_SCALAR_VV))
DEFINE_RVV_LIFTER(vsadd_vx, rvv_lift_saturating_add_sub(analysis, insn, false, true, RVV_SCALAR_VX))
DEFINE_RVV_LIFTER(vsadd_vi, rvv_lift_saturating_add_sub(analysis, insn, false, true, RVV_SCALAR_SIMM5))
DEFINE_RVV_LIFTER(vssubu_vv, rvv_lift_saturating_add_sub(analysis, insn, true, false, RVV_SCALAR_VV))
DEFINE_RVV_LIFTER(vssubu_vx, rvv_lift_saturating_add_sub(analysis, insn, true, false, RVV_SCALAR_VX))
DEFINE_RVV_LIFTER(vssub_vv, rvv_lift_saturating_add_sub(analysis, insn, true, true, RVV_SCALAR_VV))
DEFINE_RVV_LIFTER(vssub_vx, rvv_lift_saturating_add_sub(analysis, insn, true, true, RVV_SCALAR_VX))
DEFINE_RVV_LIFTER(vsmul_vv, rvv_lift_saturating_multiply(analysis, insn, RVV_SCALAR_VV))
DEFINE_RVV_LIFTER(vsmul_vx, rvv_lift_saturating_multiply(analysis, insn, RVV_SCALAR_VX))

/* vid.v vd[, v0.t]: vd[i] = i. There are no vector sources, so the layout has
 * only a destination; it sits here for convenience. The XLEN-wide index is
 * truncated to SEW by the deposit's field mask. */
static RzILOpEffect *rvv_lift_vid(RzAnalysis *analysis, cs_insn *insn) {
	cs_riscv *ri = &insn->detail->riscv;
	RvvILCallback callback = { .value = UNSIGNED(RVV_VLEN, VARL(RVV_ELEM_INDEX)) };
	return rvv_lift_elementwise_eew_equals_sew(analysis,
		rvv_vreg_index(ri->operands[0].reg), -1, -1, rvv_has_mask_operand(ri, 1), &callback);
}

DEFINE_RVV_LIFTER(vid_v, rvv_lift_vid(analysis, insn))

static const char *const RVV_IOTA_COUNT = "_rvv_iota_count";

/* viota.m vd, vs2[, v0.t]: vd[i] = number of set bits of vs2 at active
 * indices below i. Like vid.v the layout has only a destination; the running
 * count is a local that the callback's effect, which runs only for active
 * elements, advances after the write. vstart must be 0, and vd's group may not
 * contain vs2 (which depends on LMUL); overlap with v0 when masked is rejected
 * by rvv_layout_legal(). */
static RzILOpEffect *rvv_lift_viota(RzAnalysis *analysis, cs_insn *insn) {
	cs_riscv *ri = &insn->detail->riscv;
	int vd = rvv_vreg_index(ri->operands[0].reg);
	int vs2 = rvv_vreg_index(ri->operands[1].reg);
	RzILOpBitVector *bit = UNSIGNED(analysis->bits, rvv_mask_bit(rvv_vreg_name(vs2)));
	RvvILCallback callback = {
		.pre_loop = SETL(RVV_IOTA_COUNT, UN(analysis->bits, 0)),
		.value = UNSIGNED(RVV_VLEN, VARL(RVV_IOTA_COUNT)),
		.effect = SETL(RVV_IOTA_COUNT, ADD(VARL(RVV_IOTA_COUNT), bit)),
	};
	return BRANCH(AND(IS_ZERO(VARG("vstart")), rvv_group_excludes_register(vd, vs2)),
		rvv_lift_elementwise_eew_equals_sew(analysis, vd, -1, -1, rvv_has_mask_operand(ri, 2), &callback),
		NOP());
}

DEFINE_RVV_LIFTER(viota_m, rvv_lift_viota(analysis, insn))

typedef RzILOpBitVector *(*RvvV0DataElementOp)(RzILOpBitVector *a, RzILOpBitVector *b,
	RzILOpBitVector *v0_bit);

/* vadc, vsbc and vmerge: vd, vs2, vs1/rs1/imm, v0. v0 is data (the carry,
 * borrow or select bit), not a predicate, so every body element is active and
 * the layout is unmasked. vd == v0 is reserved, and QEMU also rejects v0 as
 * another source of vmerge; the registers are known at lift time, so the
 * reserved forms are rejected here rather than in rvv_layout_legal(). */
static RzILOpEffect *rvv_lift_v0_data(RzAnalysis *analysis, cs_insn *insn,
	RvvV0DataElementOp op, RzILOpBitVector *scalar) {
	cs_riscv *ri = &insn->detail->riscv;
	int vd = rvv_vreg_index(ri->operands[0].reg);
	int vs2 = rvv_vreg_index(ri->operands[1].reg);
	int vs1 = scalar ? -1 : rvv_vreg_index(ri->operands[2].reg);
	if (vd == 0 || (op == rvv_elements_merge && (vs2 == 0 || vs1 == 0))) {
		rz_il_op_pure_free(scalar);
		return NOP();
	}
	RvvILCallback callback = {
		.pre_loop = rvv_set_operands(scalar, false, false),
		.value = op(rvv_first_operand(false), rvv_second_operand(scalar, false), rvv_mask_bit("v0")),
	};
	return rvv_lift_elementwise_eew_equals_sew(analysis, vd, vs2, vs1, false, &callback);
}

DEFINE_RVV_LIFTER(vadc_vvm, rvv_lift_v0_data(analysis, insn, rvv_elements_adc, RVV_SCALAR_VV))
DEFINE_RVV_LIFTER(vadc_vxm, rvv_lift_v0_data(analysis, insn, rvv_elements_adc, RVV_SCALAR_VX))
DEFINE_RVV_LIFTER(vadc_vim, rvv_lift_v0_data(analysis, insn, rvv_elements_adc, RVV_SCALAR_SIMM5))
DEFINE_RVV_LIFTER(vsbc_vvm, rvv_lift_v0_data(analysis, insn, rvv_elements_sbc, RVV_SCALAR_VV))
DEFINE_RVV_LIFTER(vsbc_vxm, rvv_lift_v0_data(analysis, insn, rvv_elements_sbc, RVV_SCALAR_VX))
DEFINE_RVV_LIFTER(vmerge_vvm, rvv_lift_v0_data(analysis, insn, rvv_elements_merge, RVV_SCALAR_VV))
DEFINE_RVV_LIFTER(vmerge_vxm, rvv_lift_v0_data(analysis, insn, rvv_elements_merge, RVV_SCALAR_VX))
DEFINE_RVV_LIFTER(vmerge_vim, rvv_lift_v0_data(analysis, insn, rvv_elements_merge, RVV_SCALAR_SIMM5))
