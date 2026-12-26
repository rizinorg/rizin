// SPDX-FileCopyrightText: 2026 Mostafa Mahmoud <ubermenchun@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "riscv_il_v.h"
#include "core/riscv_il_v_base.h"
#include "core/riscv_il_v_element_processor.h"
#include "core/riscv_il_v_core_loop.h"

#include "analysis_private.h"
#include "capstone.h"

#include <rz_il/rz_il_opbuilder_begin.h>

typedef RzILOpBool *(*RvvSaturationCondition)(RzILOpBitVector *source1,
	RzILOpBitVector *source2, const char *width_varname);
typedef RzILOpBitVector *(*RvvBinaryElementOp)(RzILOpBitVector *source1,
	RzILOpBitVector *source2, const char *width_varname);
typedef RzILOpBitVector *(*RvvMacElementOp)(RzILOpBitVector *source1,
	RzILOpBitVector *source2, RzILOpBitVector *old_destination);
typedef RzILOpBitVector *(*RvvImmediateOperand)(cs_insn *insn,
	unsigned operand_index, const char *width_varname);
/* Only vsmul rounds, so only it is handed a vxrm tree. */
typedef RzILOpBitVector *(*RvvRoundingSaturatingValue)(RzILOpBitVector *source1,
	RzILOpBitVector *source2, const char *width_varname, RzILOpBitVector *vxrm);

/* Exactly one of saturating_value and rounding_saturating_value is non-NULL. */
static RvvSaturatingResult rvv_binary_saturating(RzAnalysis *analysis,
	RvvSaturationCondition saturation_condition, RvvBinaryElementOp saturating_value,
	RvvRoundingSaturatingValue rounding_saturating_value,
	RzILOpBitVector *source1, RzILOpBitVector *source2, const char *width_varname) {
	RzILOpBool *saturated = saturation_condition(DUP(source1), DUP(source2), width_varname);
	RvvSaturatingResult result = {
		.value = rounding_saturating_value
			? rounding_saturating_value(source1, source2, width_varname, rvv_vxrm(analysis))
			: saturating_value(source1, source2, width_varname),
		.set_vxsat = rvv_set_vxsat_if(analysis, saturated),
	};
	return result;
}

/**
 * Lift an equal-EEW elementwise operation with ordinary vector data in vd and
 * vs2, plus an optional vector in vs1. A negative optional_vs1 denotes a
 * scalar or immediate expression embedded directly in result. The operands
 * all have EEW = SEW, the destination is not a packed mask, and v0 may only be
 * the optional predicate. The result expression and optional effect are
 * evaluated once per active lane and may reference locals prepared by
 * foreach_vec_element_lanewise(). The effect runs after depositing the lane
 * result.
 */
static RzILOpEffect *rvv_lift_elementwise_eew_equals_sew(RzAnalysis *analysis,
	int vd, int vs2, int optional_vs1, bool masked,
	RzILOpBitVector *result, RzILOpEffect *effect) {
	RvvOperandLayout layout = {
		.destination_base = vd,
		.source1_base = vs2,
		.source2_base = optional_vs1,
		.masked = masked,
	};
	return rvv_lift_elementwise(analysis, &layout, result, effect);
}

static RzILOpEffect *rvv_lift_vv_elementwise_eew_equals_sew(RzAnalysis *analysis, cs_insn *insn,
	RzILOpBitVector *result, RzILOpEffect *effect) {
	cs_riscv *ri = &insn->detail->riscv;
	return rvv_lift_elementwise_eew_equals_sew(analysis,
		rvv_vreg_index(ri->operands[0].reg),
		rvv_vreg_index(ri->operands[1].reg),
		rvv_vreg_index(ri->operands[2].reg),
		rvv_has_mask_operand(ri, 3), result, effect);
}

/* .vx and .vi forms: one vector source, plus a scalar or immediate embedded in
 * result. Ordinary forms use vd, vs2, rs1/imm. MAC forms use vd, rs1, vs2,
 * hence vector_operand is explicit rather than assumed to be operand 1. */
static RzILOpEffect *rvv_lift_vx_vi_elementwise_eew_equals_sew(RzAnalysis *analysis, cs_insn *insn,
	unsigned vector_operand, RzILOpBitVector *result, RzILOpEffect *effect) {
	cs_riscv *ri = &insn->detail->riscv;
	return rvv_lift_elementwise_eew_equals_sew(analysis,
		rvv_vreg_index(ri->operands[0].reg),
		rvv_vreg_index(ri->operands[vector_operand].reg), -1,
		rvv_has_mask_operand(ri, 3), result, effect);
}

static RzILOpEffect *rvv_lift_elementwise_splat(RzAnalysis *analysis, cs_insn *insn,
	RzILOpBitVector *value) {
	cs_riscv *ri = &insn->detail->riscv;
	return rvv_lift_elementwise_eew_equals_sew(analysis,
		rvv_vreg_index(ri->operands[0].reg), -1, -1, false, value, NULL);
}

static RzILOpEffect *rvv_lift_vv_saturating(RzAnalysis *analysis, cs_insn *insn,
	RvvSaturationCondition saturation_condition, RvvBinaryElementOp saturating_value,
	RvvRoundingSaturatingValue rounding_saturating_value) {
	RvvSaturatingResult result = rvv_binary_saturating(analysis,
		saturation_condition, saturating_value, rounding_saturating_value,
		rvv_binary_operand(RVV_SRC1_PHYREG), rvv_binary_operand(RVV_SRC2_PHYREG),
		RVV_EEW);
	return rvv_lift_vv_elementwise_eew_equals_sew(analysis, insn,
		result.value, result.set_vxsat);
}

static RzILOpEffect *rvv_lift_vx_saturating(RzAnalysis *analysis, cs_insn *insn,
	RvvSaturationCondition saturation_condition, RvvBinaryElementOp saturating_value,
	RvvRoundingSaturatingValue rounding_saturating_value) {
	RvvSaturatingResult result = rvv_binary_saturating(analysis,
		saturation_condition, saturating_value, rounding_saturating_value,
		rvv_binary_operand(RVV_SRC1_PHYREG),
		rvv_x_element_operand(analysis, insn, 2, RVV_EEW),
		RVV_EEW);
	return rvv_lift_vx_vi_elementwise_eew_equals_sew(analysis, insn, 1,
		result.value, result.set_vxsat);
}

static RzILOpEffect *rvv_lift_vi_saturating(RzAnalysis *analysis, cs_insn *insn,
	RvvSaturationCondition saturation_condition, RvvBinaryElementOp saturating_value) {
	RvvSaturatingResult result = rvv_binary_saturating(analysis,
		saturation_condition, saturating_value, NULL,
		rvv_binary_operand(RVV_SRC1_PHYREG),
		rvv_simm5_element_operand(insn, 2, RVV_EEW),
		RVV_EEW);
	return rvv_lift_vx_vi_elementwise_eew_equals_sew(analysis, insn, 1,
		result.value, result.set_vxsat);
}

static RzILOpEffect *rvv_lift_vv_binary(RzAnalysis *analysis, cs_insn *insn, RvvBinaryElementOp op) {
	return rvv_lift_vv_elementwise_eew_equals_sew(analysis, insn,
		op(rvv_binary_operand(RVV_SRC1_PHYREG), rvv_binary_operand(RVV_SRC2_PHYREG), RVV_EEW), NULL);
}

static RzILOpEffect *rvv_lift_vx_binary(RzAnalysis *analysis, cs_insn *insn, RvvBinaryElementOp op) {
	return rvv_lift_vx_vi_elementwise_eew_equals_sew(analysis, insn, 1,
		op(rvv_binary_operand(RVV_SRC1_PHYREG), rvv_x_element_operand(analysis, insn, 2, RVV_EEW), RVV_EEW), NULL);
}

static RzILOpEffect *rvv_lift_vi_binary(RzAnalysis *analysis, cs_insn *insn, RvvBinaryElementOp op,
	RvvImmediateOperand immediate_operand) {
	return rvv_lift_vx_vi_elementwise_eew_equals_sew(analysis, insn, 1,
		op(rvv_binary_operand(RVV_SRC1_PHYREG), immediate_operand(insn, 2, RVV_EEW), RVV_EEW), NULL);
}

static RzILOpEffect *rvv_lift_vv_mac(RzAnalysis *analysis, cs_insn *insn, RvvMacElementOp op) {
	return rvv_lift_vv_elementwise_eew_equals_sew(analysis, insn,
		op(rvv_binary_operand(RVV_SRC1_PHYREG), rvv_binary_operand(RVV_SRC2_PHYREG),
			rvv_binary_operand(RVV_DST_PHYREG)),
		NULL);
}

/* MAC .vx forms are vd, rs1, vs2: the scalar is operand 1, the vector operand 2. */
static RzILOpEffect *rvv_lift_vx_mac(RzAnalysis *analysis, cs_insn *insn, RvvMacElementOp op) {
	return rvv_lift_vx_vi_elementwise_eew_equals_sew(analysis, insn, 2,
		op(rvv_x_element_operand(analysis, insn, 1, RVV_EEW), rvv_binary_operand(RVV_SRC1_PHYREG),
			rvv_binary_operand(RVV_DST_PHYREG)),
		NULL);
}

static RzILOpEffect *rvv_lift_vv_average(RzAnalysis *analysis, cs_insn *insn, bool subtract, bool sign) {
	return rvv_lift_vv_elementwise_eew_equals_sew(analysis, insn,
		rvv_elements_average(rvv_binary_operand(RVV_SRC1_PHYREG), rvv_binary_operand(RVV_SRC2_PHYREG),
			RVV_EEW, subtract, sign, rvv_vxrm(analysis)),
		NULL);
}

static RzILOpEffect *rvv_lift_vx_average(RzAnalysis *analysis, cs_insn *insn, bool subtract, bool sign) {
	return rvv_lift_vx_vi_elementwise_eew_equals_sew(analysis, insn, 1,
		rvv_elements_average(rvv_binary_operand(RVV_SRC1_PHYREG), rvv_x_element_operand(analysis, insn, 2, RVV_EEW),
			RVV_EEW, subtract, sign, rvv_vxrm(analysis)),
		NULL);
}

static RzILOpEffect *rvv_lift_vv_scaling_shift(RzAnalysis *analysis, cs_insn *insn, bool arithmetic) {
	return rvv_lift_vv_elementwise_eew_equals_sew(analysis, insn,
		rvv_elements_scaling_shift(rvv_binary_operand(RVV_SRC1_PHYREG), rvv_binary_operand(RVV_SRC2_PHYREG),
			RVV_EEW, arithmetic, rvv_vxrm(analysis)),
		NULL);
}

static RzILOpEffect *rvv_lift_vx_scaling_shift(RzAnalysis *analysis, cs_insn *insn, bool arithmetic) {
	return rvv_lift_vx_vi_elementwise_eew_equals_sew(analysis, insn, 1,
		rvv_elements_scaling_shift(rvv_binary_operand(RVV_SRC1_PHYREG), rvv_x_element_operand(analysis, insn, 2, RVV_EEW),
			RVV_EEW, arithmetic, rvv_vxrm(analysis)),
		NULL);
}

static RzILOpEffect *rvv_lift_vi_scaling_shift(RzAnalysis *analysis, cs_insn *insn, bool arithmetic) {
	return rvv_lift_vx_vi_elementwise_eew_equals_sew(analysis, insn, 1,
		rvv_elements_scaling_shift(rvv_binary_operand(RVV_SRC1_PHYREG), rvv_uimm5_element_operand(insn, 2, RVV_EEW),
			RVV_EEW, arithmetic, rvv_vxrm(analysis)),
		NULL);
}

#define DEFINE_RVV_VV_BINARY_LIFTER(lifter_name, operation_name) \
	DEFINE_RVV_LIFTER(lifter_name, rvv_lift_vv_binary(analysis, insn, rvv_elements_##operation_name))
#define DEFINE_RVV_VX_BINARY_LIFTER(lifter_name, operation_name) \
	DEFINE_RVV_LIFTER(lifter_name, rvv_lift_vx_binary(analysis, insn, rvv_elements_##operation_name))
#define DEFINE_RVV_VI_BINARY_LIFTER(lifter_name, operation_name, immediate_operand) \
	DEFINE_RVV_LIFTER(lifter_name, rvv_lift_vi_binary(analysis, insn, rvv_elements_##operation_name, immediate_operand))

#define DEFINE_RVV_VV_SATURATING_LIFTER(lifter_name, operation_name) \
	DEFINE_RVV_LIFTER(lifter_name, rvv_lift_vv_saturating(analysis, insn, rvv_elements_##operation_name##_saturates, rvv_elements_##operation_name, NULL))
#define DEFINE_RVV_VX_SATURATING_LIFTER(lifter_name, operation_name) \
	DEFINE_RVV_LIFTER(lifter_name, rvv_lift_vx_saturating(analysis, insn, rvv_elements_##operation_name##_saturates, rvv_elements_##operation_name, NULL))
#define DEFINE_RVV_VI_SATURATING_LIFTER(lifter_name, operation_name) \
	DEFINE_RVV_LIFTER(lifter_name, rvv_lift_vi_saturating(analysis, insn, rvv_elements_##operation_name##_saturates, rvv_elements_##operation_name))
#define DEFINE_RVV_VV_ROUNDING_SATURATING_LIFTER(lifter_name, operation_name) \
	DEFINE_RVV_LIFTER(lifter_name, rvv_lift_vv_saturating(analysis, insn, rvv_elements_##operation_name##_saturates, NULL, rvv_elements_##operation_name))
#define DEFINE_RVV_VX_ROUNDING_SATURATING_LIFTER(lifter_name, operation_name) \
	DEFINE_RVV_LIFTER(lifter_name, rvv_lift_vx_saturating(analysis, insn, rvv_elements_##operation_name##_saturates, NULL, rvv_elements_##operation_name))

#define DEFINE_RVV_VV_MAC_LIFTER(lifter_name, operation_name) \
	DEFINE_RVV_LIFTER(lifter_name, rvv_lift_vv_mac(analysis, insn, rvv_elements_##operation_name))
#define DEFINE_RVV_VX_MAC_LIFTER(lifter_name, operation_name) \
	DEFINE_RVV_LIFTER(lifter_name, rvv_lift_vx_mac(analysis, insn, rvv_elements_##operation_name))

#define DEFINE_RVV_VV_AVERAGE_LIFTER(lifter_name, subtract, sign) \
	DEFINE_RVV_LIFTER(lifter_name, rvv_lift_vv_average(analysis, insn, subtract, sign))
#define DEFINE_RVV_VX_AVERAGE_LIFTER(lifter_name, subtract, sign) \
	DEFINE_RVV_LIFTER(lifter_name, rvv_lift_vx_average(analysis, insn, subtract, sign))

#define DEFINE_RVV_VV_SCALING_SHIFT_LIFTER(lifter_name, arithmetic) \
	DEFINE_RVV_LIFTER(lifter_name, rvv_lift_vv_scaling_shift(analysis, insn, arithmetic))
#define DEFINE_RVV_VX_SCALING_SHIFT_LIFTER(lifter_name, arithmetic) \
	DEFINE_RVV_LIFTER(lifter_name, rvv_lift_vx_scaling_shift(analysis, insn, arithmetic))
#define DEFINE_RVV_VI_SCALING_SHIFT_LIFTER(lifter_name, arithmetic) \
	DEFINE_RVV_LIFTER(lifter_name, rvv_lift_vi_scaling_shift(analysis, insn, arithmetic))

DEFINE_RVV_VV_BINARY_LIFTER(vadd_vv, add)
DEFINE_RVV_VX_BINARY_LIFTER(vadd_vx, add)
DEFINE_RVV_VI_BINARY_LIFTER(vadd_vi, add, rvv_simm5_element_operand)
DEFINE_RVV_VV_BINARY_LIFTER(vsub_vv, sub)
DEFINE_RVV_VX_BINARY_LIFTER(vsub_vx, sub)
DEFINE_RVV_VX_BINARY_LIFTER(vrsub_vx, rsub)
DEFINE_RVV_VI_BINARY_LIFTER(vrsub_vi, rsub, rvv_simm5_element_operand)
DEFINE_RVV_VV_BINARY_LIFTER(vand_vv, and)
DEFINE_RVV_VX_BINARY_LIFTER(vand_vx, and)
DEFINE_RVV_VI_BINARY_LIFTER(vand_vi, and, rvv_simm5_element_operand)
DEFINE_RVV_VV_BINARY_LIFTER(vor_vv, or)
DEFINE_RVV_VX_BINARY_LIFTER(vor_vx, or)
DEFINE_RVV_VI_BINARY_LIFTER(vor_vi, or, rvv_simm5_element_operand)
DEFINE_RVV_VV_BINARY_LIFTER(vxor_vv, xor)
DEFINE_RVV_VX_BINARY_LIFTER(vxor_vx, xor)
DEFINE_RVV_VI_BINARY_LIFTER(vxor_vi, xor, rvv_simm5_element_operand)
DEFINE_RVV_VV_BINARY_LIFTER(vsll_vv, sll)
DEFINE_RVV_VX_BINARY_LIFTER(vsll_vx, sll)
DEFINE_RVV_VI_BINARY_LIFTER(vsll_vi, sll, rvv_uimm5_element_operand)
DEFINE_RVV_VV_BINARY_LIFTER(vsrl_vv, srl)
DEFINE_RVV_VX_BINARY_LIFTER(vsrl_vx, srl)
DEFINE_RVV_VI_BINARY_LIFTER(vsrl_vi, srl, rvv_uimm5_element_operand)
DEFINE_RVV_VV_BINARY_LIFTER(vsra_vv, sra)
DEFINE_RVV_VX_BINARY_LIFTER(vsra_vx, sra)
DEFINE_RVV_VI_BINARY_LIFTER(vsra_vi, sra, rvv_uimm5_element_operand)
DEFINE_RVV_VV_BINARY_LIFTER(vminu_vv, minu)
DEFINE_RVV_VX_BINARY_LIFTER(vminu_vx, minu)
DEFINE_RVV_VV_BINARY_LIFTER(vmin_vv, min)
DEFINE_RVV_VX_BINARY_LIFTER(vmin_vx, min)
DEFINE_RVV_VV_BINARY_LIFTER(vmaxu_vv, maxu)
DEFINE_RVV_VX_BINARY_LIFTER(vmaxu_vx, maxu)
DEFINE_RVV_VV_BINARY_LIFTER(vmax_vv, max)
DEFINE_RVV_VX_BINARY_LIFTER(vmax_vx, max)
DEFINE_RVV_VV_BINARY_LIFTER(vmul_vv, mul)
DEFINE_RVV_VX_BINARY_LIFTER(vmul_vx, mul)
DEFINE_RVV_VV_BINARY_LIFTER(vmulh_vv, mulh)
DEFINE_RVV_VX_BINARY_LIFTER(vmulh_vx, mulh)
DEFINE_RVV_VV_BINARY_LIFTER(vmulhu_vv, mulhu)
DEFINE_RVV_VX_BINARY_LIFTER(vmulhu_vx, mulhu)
DEFINE_RVV_VV_BINARY_LIFTER(vmulhsu_vv, mulhsu)
DEFINE_RVV_VX_BINARY_LIFTER(vmulhsu_vx, mulhsu)
DEFINE_RVV_VV_BINARY_LIFTER(vdivu_vv, divu)
DEFINE_RVV_VX_BINARY_LIFTER(vdivu_vx, divu)
DEFINE_RVV_VV_BINARY_LIFTER(vdiv_vv, div)
DEFINE_RVV_VX_BINARY_LIFTER(vdiv_vx, div)
DEFINE_RVV_VV_BINARY_LIFTER(vremu_vv, remu)
DEFINE_RVV_VX_BINARY_LIFTER(vremu_vx, remu)
DEFINE_RVV_VV_BINARY_LIFTER(vrem_vv, rem)
DEFINE_RVV_VX_BINARY_LIFTER(vrem_vx, rem)
DEFINE_RVV_VV_MAC_LIFTER(vmacc_vv, macc)
DEFINE_RVV_VX_MAC_LIFTER(vmacc_vx, macc)
DEFINE_RVV_VV_MAC_LIFTER(vnmsac_vv, nmsac)
DEFINE_RVV_VX_MAC_LIFTER(vnmsac_vx, nmsac)
DEFINE_RVV_VV_MAC_LIFTER(vmadd_vv, madd)
DEFINE_RVV_VX_MAC_LIFTER(vmadd_vx, madd)
DEFINE_RVV_VV_MAC_LIFTER(vnmsub_vv, nmsub)
DEFINE_RVV_VX_MAC_LIFTER(vnmsub_vx, nmsub)
DEFINE_RVV_VV_AVERAGE_LIFTER(vaaddu_vv, false, false)
DEFINE_RVV_VX_AVERAGE_LIFTER(vaaddu_vx, false, false)
DEFINE_RVV_VV_AVERAGE_LIFTER(vaadd_vv, false, true)
DEFINE_RVV_VX_AVERAGE_LIFTER(vaadd_vx, false, true)
DEFINE_RVV_VV_AVERAGE_LIFTER(vasubu_vv, true, false)
DEFINE_RVV_VX_AVERAGE_LIFTER(vasubu_vx, true, false)
DEFINE_RVV_VV_AVERAGE_LIFTER(vasub_vv, true, true)
DEFINE_RVV_VX_AVERAGE_LIFTER(vasub_vx, true, true)
DEFINE_RVV_VV_SCALING_SHIFT_LIFTER(vssrl_vv, false)
DEFINE_RVV_VX_SCALING_SHIFT_LIFTER(vssrl_vx, false)
DEFINE_RVV_VI_SCALING_SHIFT_LIFTER(vssrl_vi, false)
DEFINE_RVV_VV_SCALING_SHIFT_LIFTER(vssra_vv, true)
DEFINE_RVV_VX_SCALING_SHIFT_LIFTER(vssra_vx, true)
DEFINE_RVV_VI_SCALING_SHIFT_LIFTER(vssra_vi, true)
DEFINE_RVV_VV_SATURATING_LIFTER(vsaddu_vv, saddu)
DEFINE_RVV_VX_SATURATING_LIFTER(vsaddu_vx, saddu)
DEFINE_RVV_VI_SATURATING_LIFTER(vsaddu_vi, saddu)
DEFINE_RVV_VV_SATURATING_LIFTER(vsadd_vv, sadd)
DEFINE_RVV_VX_SATURATING_LIFTER(vsadd_vx, sadd)
DEFINE_RVV_VI_SATURATING_LIFTER(vsadd_vi, sadd)
DEFINE_RVV_VV_SATURATING_LIFTER(vssubu_vv, ssubu)
DEFINE_RVV_VX_SATURATING_LIFTER(vssubu_vx, ssubu)
DEFINE_RVV_VV_SATURATING_LIFTER(vssub_vv, ssub)
DEFINE_RVV_VX_SATURATING_LIFTER(vssub_vx, ssub)
DEFINE_RVV_VV_ROUNDING_SATURATING_LIFTER(vsmul_vv, smul)
DEFINE_RVV_VX_ROUNDING_SATURATING_LIFTER(vsmul_vx, smul)

DEFINE_RVV_LIFTER(vmv_v_x, rvv_lift_elementwise_splat(analysis, insn, rvv_x_element_operand(analysis, insn, 1, RVV_EEW)))
DEFINE_RVV_LIFTER(vmv_v_i, rvv_lift_elementwise_splat(analysis, insn, rvv_simm5_element_operand(insn, 1, RVV_EEW)))

/* vid.v vd[, v0.t]: vd[i] = i. There are no vector sources, so the layout has
 * only a destination; it sits here for convenience. The XLEN-wide index is
 * truncated to SEW by the deposit's field mask. */
static RzILOpEffect *rvv_lift_vid(RzAnalysis *analysis, cs_insn *insn) {
	cs_riscv *ri = &insn->detail->riscv;
	return rvv_lift_elementwise_eew_equals_sew(analysis,
		rvv_vreg_index(ri->operands[0].reg), -1, -1, rvv_has_mask_operand(ri, 1),
		UNSIGNED(RVV_VLEN, VARL(RVV_ELEM_INDEX)), NULL);
}

DEFINE_RVV_LIFTER(vid_v, rvv_lift_vid(analysis, insn))

static const char *const RVV_IOTA_COUNT = "_rvv_iota_count";

/* viota.m vd, vs2[, v0.t]: vd[i] = number of set bits of vs2 at active
 * indices below i. Like vid.v the layout has only a destination; the running
 * count is a local that the per-element effect, which the engine runs only for
 * active elements, advances after the deposit. Initializing it before the
 * legality branch is harmless, as it is not architectural state. vstart must
 * be 0, and vd's group may not contain vs2 (which depends on LMUL); overlap
 * with v0 when masked is rejected by rvv_layout_legal(). */
static RzILOpEffect *rvv_lift_viota(RzAnalysis *analysis, cs_insn *insn) {
	cs_riscv *ri = &insn->detail->riscv;
	int vd = rvv_vreg_index(ri->operands[0].reg);
	int vs2 = rvv_vreg_index(ri->operands[1].reg);
	RzILOpEffect *count = SETL(RVV_IOTA_COUNT, ADD(VARL(RVV_IOTA_COUNT), UNSIGNED(analysis->bits, rvv_mask_bit(rvv_vreg_name(vs2)))));
	RzILOpEffect *body = rvv_lift_elementwise_eew_equals_sew(analysis, vd, -1, -1,
		rvv_has_mask_operand(ri, 2), UNSIGNED(RVV_VLEN, VARL(RVV_IOTA_COUNT)), count);
	return SEQ2(SETL(RVV_IOTA_COUNT, UN(analysis->bits, 0)),
		BRANCH(AND(IS_ZERO(VARG("vstart")), rvv_group_excludes_register(vd, vs2)), body, NOP()));
}

DEFINE_RVV_LIFTER(viota_m, rvv_lift_viota(analysis, insn))

/* vadc, vsbc and vmerge: vd, vs2, vs1/rs1/imm, v0. v0 is data (the carry,
 * borrow or select bit), not a predicate, so every body element is active and
 * the layout is unmasked. vd == v0 is reserved; vd is known at lift time, so
 * the reserved form is rejected here rather than in rvv_layout_legal().
 * A negative optional_vs1 means the second operand is embedded in result. */
static RzILOpEffect *rvv_lift_v0_data_elementwise(RzAnalysis *analysis, cs_insn *insn,
	int optional_vs1, RzILOpBitVector *result) {
	cs_riscv *ri = &insn->detail->riscv;
	int vd = rvv_vreg_index(ri->operands[0].reg);
	if (vd == 0) {
		rz_il_op_pure_free(result);
		return NOP();
	}
	return rvv_lift_elementwise_eew_equals_sew(analysis, vd,
		rvv_vreg_index(ri->operands[1].reg), optional_vs1, false, result, NULL);
}

typedef RzILOpBitVector *(*RvvV0DataElementOp)(RzILOpBitVector *a, RzILOpBitVector *b,
	RzILOpBitVector *v0_bit);

static RzILOpEffect *rvv_lift_vvm(RzAnalysis *analysis, cs_insn *insn, RvvV0DataElementOp op) {
	return rvv_lift_v0_data_elementwise(analysis, insn,
		rvv_vreg_index(insn->detail->riscv.operands[2].reg),
		op(rvv_binary_operand(RVV_SRC1_PHYREG), rvv_binary_operand(RVV_SRC2_PHYREG), rvv_mask_bit("v0")));
}

static RzILOpEffect *rvv_lift_vxm(RzAnalysis *analysis, cs_insn *insn, RvvV0DataElementOp op) {
	return rvv_lift_v0_data_elementwise(analysis, insn, -1,
		op(rvv_binary_operand(RVV_SRC1_PHYREG), rvv_x_element_operand(analysis, insn, 2, RVV_EEW),
			rvv_mask_bit("v0")));
}

static RzILOpEffect *rvv_lift_vim(RzAnalysis *analysis, cs_insn *insn, RvvV0DataElementOp op) {
	return rvv_lift_v0_data_elementwise(analysis, insn, -1,
		op(rvv_binary_operand(RVV_SRC1_PHYREG), rvv_simm5_element_operand(insn, 2, RVV_EEW),
			rvv_mask_bit("v0")));
}

DEFINE_RVV_LIFTER(vadc_vvm, rvv_lift_vvm(analysis, insn, rvv_elements_adc))
DEFINE_RVV_LIFTER(vadc_vxm, rvv_lift_vxm(analysis, insn, rvv_elements_adc))
DEFINE_RVV_LIFTER(vadc_vim, rvv_lift_vim(analysis, insn, rvv_elements_adc))
DEFINE_RVV_LIFTER(vsbc_vvm, rvv_lift_vvm(analysis, insn, rvv_elements_sbc))
DEFINE_RVV_LIFTER(vsbc_vxm, rvv_lift_vxm(analysis, insn, rvv_elements_sbc))
DEFINE_RVV_LIFTER(vmerge_vvm, rvv_lift_vvm(analysis, insn, rvv_elements_merge))
DEFINE_RVV_LIFTER(vmerge_vxm, rvv_lift_vxm(analysis, insn, rvv_elements_merge))
DEFINE_RVV_LIFTER(vmerge_vim, rvv_lift_vim(analysis, insn, rvv_elements_merge))
