// SPDX-FileCopyrightText: 2026 Mostafa Mahmoud <ubermenchun@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "riscv_il_v.h"
#include "core/riscv_il_v_base.h"
#include "core/riscv_il_v_element_processor.h"
#include "core/riscv_il_v_core_loop.h"

#include "analysis_private.h"
#include "capstone.h"

#include <rz_il/rz_il_opbuilder_begin.h>

typedef enum {
	RVV_BINARY_WIDEN,
	RVV_BINARY_WIDEN_WIDE_SOURCE,
	RVV_BINARY_NARROW,
} RvvMixedWidthBinaryLayout;

static bool rvv_mixed_width_operand_is_large(RvvMixedWidthBinaryLayout width_layout, RvvOperandRole operand) {
	switch (width_layout) {
	case RVV_BINARY_WIDEN:
		return operand == RVV_OPERAND_DST;
	case RVV_BINARY_WIDEN_WIDE_SOURCE:
		return operand == RVV_OPERAND_DST || operand == RVV_OPERAND_SRC1;
	case RVV_BINARY_NARROW:
		return operand == RVV_OPERAND_SRC1;
	}
	return false;
}

static const char *rvv_mixed_width_operand_width_varname(RvvMixedWidthBinaryLayout width_layout, RvvOperandRole operand) {
	return rvv_mixed_width_operand_is_large(width_layout, operand) ? RVV_LARGE_EEW : RVV_SMALL_EEW;
}

static RzILOpBitVector *rvv_mixed_width_operand_offset(RvvMixedWidthBinaryLayout width_layout, RvvOperandRole operand) {
	return VARL(rvv_mixed_width_operand_is_large(width_layout, operand) ? RVV_LARGE_EEW_BIT_OFFSET : RVV_SMALL_EEW_BIT_OFFSET);
}

static RzILOpBitVector *rvv_mixed_width_binary_operand(RvvMixedWidthBinaryLayout width_layout,
	RvvOperandRole operand, const char *source) {
	return rvv_elements_extract(source,
		rvv_mixed_width_operand_offset(width_layout, operand),
		rvv_mixed_width_operand_width_varname(width_layout, operand));
}

static RzILOpBitVector *rvv_mixed_width_add_sub(RvvMixedWidthBinaryLayout width_layout,
	RzILOpBitVector *source1, RzILOpBitVector *source2, bool subtract, bool sign_extend) {
	return rvv_elements_widening_add_sub(
		source1, rvv_mixed_width_operand_width_varname(width_layout, RVV_OPERAND_SRC1),
		source2, rvv_mixed_width_operand_width_varname(width_layout, RVV_OPERAND_SRC2),
		subtract, sign_extend);
}

static RzILOpBitVector *rvv_mixed_width_multiply(RvvMixedWidthBinaryLayout width_layout,
	RzILOpBitVector *source1, RzILOpBitVector *source2,
	bool source1_signed, bool source2_signed) {
	return rvv_elements_widening_mul(
		source1, rvv_mixed_width_operand_width_varname(width_layout, RVV_OPERAND_SRC1), source1_signed,
		source2, rvv_mixed_width_operand_width_varname(width_layout, RVV_OPERAND_SRC2), source2_signed);
}

static RzILOpBitVector *rvv_mixed_width_multiply_accumulate(RvvMixedWidthBinaryLayout width_layout,
	RzILOpBitVector *source1, RzILOpBitVector *source2,
	bool source1_signed, bool source2_signed) {
	return rvv_elements_widening_macc(
		source1, rvv_mixed_width_operand_width_varname(width_layout, RVV_OPERAND_SRC1), source1_signed,
		source2, rvv_mixed_width_operand_width_varname(width_layout, RVV_OPERAND_SRC2), source2_signed,
		rvv_mixed_width_binary_operand(width_layout, RVV_OPERAND_DST, RVV_DST_PHYREG));
}

static RzILOpBitVector *rvv_mixed_width_shift_right(RvvMixedWidthBinaryLayout width_layout,
	RzILOpBitVector *source1, RzILOpBitVector *source2, bool arithmetic) {
	const char *source1_width_varname = rvv_mixed_width_operand_width_varname(width_layout, RVV_OPERAND_SRC1);
	return arithmetic
		? rvv_elements_sra(source1, source2, source1_width_varname)
		: rvv_elements_srl(source1, source2, source1_width_varname);
}

static RzILOpEffect *rvv_lift_elementwise_mixed_eews(RzAnalysis *analysis,
	int vd, int vs2, int optional_vs1, bool masked,
	RvvMixedWidthBinaryLayout width_layout, RzILOpBitVector *value, RzILOpEffect *effect) {
	RvvOperandLayout layout = {
		.destination_base = vd,
		.destination_eew_shift = rvv_mixed_width_operand_is_large(width_layout, RVV_OPERAND_DST),
		.source1_base = vs2,
		.source1_eew_shift = rvv_mixed_width_operand_is_large(width_layout, RVV_OPERAND_SRC1),
		.source2_base = optional_vs1,
		.source2_eew_shift = rvv_mixed_width_operand_is_large(width_layout, RVV_OPERAND_SRC2),
		.masked = masked,
	};
	return rvv_lift_elementwise(analysis, &layout, value, effect);
}

static RzILOpEffect *rvv_lift_vv_mixed_width_binary(RzAnalysis *analysis, cs_insn *insn,
	RvvMixedWidthBinaryLayout width_layout, RzILOpBitVector *value, RzILOpEffect *effect) {
	cs_riscv *ri = &insn->detail->riscv;
	return rvv_lift_elementwise_mixed_eews(analysis,
		rvv_vreg_index(ri->operands[0].reg),
		rvv_vreg_index(ri->operands[1].reg),
		rvv_vreg_index(ri->operands[2].reg),
		rvv_has_mask_operand(ri, 3), width_layout, value, effect);
}

/* .vx/.wx and .vi/.wi forms: one vector source, plus a scalar or immediate
 * embedded in value. Ordinary forms use vd, vs2, rs1/imm. MAC forms use
 * vd, rs1, vs2, hence vector_operand is explicit rather than assumed to be
 * operand 1. */
static RzILOpEffect *rvv_lift_vx_vi_mixed_width_binary(RzAnalysis *analysis, cs_insn *insn,
	unsigned vector_operand, RvvMixedWidthBinaryLayout width_layout, RzILOpBitVector *value,
	RzILOpEffect *effect) {
	cs_riscv *ri = &insn->detail->riscv;
	return rvv_lift_elementwise_mixed_eews(analysis,
		rvv_vreg_index(ri->operands[0].reg),
		rvv_vreg_index(ri->operands[vector_operand].reg), -1,
		rvv_has_mask_operand(ri, 3), width_layout, value, effect);
}

typedef RzILOpBool *(*RvvClipCondition)(RzILOpBitVector *source, RzILOpBitVector *shift,
	const char *source_width_varname, const char *result_width_varname, RzILOpBitVector *vxrm);
typedef RzILOpBitVector *(*RvvClipValue)(RzILOpBitVector *source, RzILOpBitVector *shift,
	const char *source_width_varname, const char *result_width_varname, RzILOpBitVector *vxrm);

static RvvSaturatingResult rvv_narrowing_clip(RzAnalysis *analysis,
	RvvClipCondition clip_condition, RvvClipValue clip_value,
	RzILOpBitVector *source, RzILOpBitVector *shift) {
	const char *source_width_varname = rvv_mixed_width_operand_width_varname(RVV_BINARY_NARROW, RVV_OPERAND_SRC1);
	const char *result_width_varname = rvv_mixed_width_operand_width_varname(RVV_BINARY_NARROW, RVV_OPERAND_DST);
	RzILOpBool *saturated = clip_condition(DUP(source), DUP(shift),
		source_width_varname, result_width_varname, rvv_vxrm(analysis));
	RvvSaturatingResult result = {
		.value = clip_value(source, shift, source_width_varname, result_width_varname, rvv_vxrm(analysis)),
		.set_vxsat = rvv_set_vxsat_if(analysis, saturated),
	};
	return result;
}

static RzILOpEffect *rvv_lift_vv_clip(RzAnalysis *analysis, cs_insn *insn,
	RvvClipCondition clip_condition, RvvClipValue clip_value) {
	RvvSaturatingResult result = rvv_narrowing_clip(analysis, clip_condition, clip_value,
		rvv_mixed_width_binary_operand(RVV_BINARY_NARROW, RVV_OPERAND_SRC1, RVV_SRC1_PHYREG),
		rvv_mixed_width_binary_operand(RVV_BINARY_NARROW, RVV_OPERAND_SRC2, RVV_SRC2_PHYREG));
	return rvv_lift_vv_mixed_width_binary(analysis, insn, RVV_BINARY_NARROW,
		result.value, result.set_vxsat);
}

static RzILOpEffect *rvv_lift_vx_clip(RzAnalysis *analysis, cs_insn *insn,
	RvvClipCondition clip_condition, RvvClipValue clip_value) {
	RvvSaturatingResult result = rvv_narrowing_clip(analysis, clip_condition, clip_value,
		rvv_mixed_width_binary_operand(RVV_BINARY_NARROW, RVV_OPERAND_SRC1, RVV_SRC1_PHYREG),
		rvv_x_element_operand(analysis, insn, 2,
			rvv_mixed_width_operand_width_varname(RVV_BINARY_NARROW, RVV_OPERAND_SRC2)));
	return rvv_lift_vx_vi_mixed_width_binary(analysis, insn, 1, RVV_BINARY_NARROW,
		result.value, result.set_vxsat);
}

static RzILOpEffect *rvv_lift_vi_clip(RzAnalysis *analysis, cs_insn *insn,
	RvvClipCondition clip_condition, RvvClipValue clip_value) {
	RvvSaturatingResult result = rvv_narrowing_clip(analysis, clip_condition, clip_value,
		rvv_mixed_width_binary_operand(RVV_BINARY_NARROW, RVV_OPERAND_SRC1, RVV_SRC1_PHYREG),
		rvv_uimm5_element_operand(insn, 2,
			rvv_mixed_width_operand_width_varname(RVV_BINARY_NARROW, RVV_OPERAND_SRC2)));
	return rvv_lift_vx_vi_mixed_width_binary(analysis, insn, 1, RVV_BINARY_NARROW,
		result.value, result.set_vxsat);
}

static RzILOpBitVector *rvv_mixed_width_scalar_operand(RzAnalysis *analysis, cs_insn *insn,
	unsigned operand_index, RvvMixedWidthBinaryLayout width_layout, RvvOperandRole operand) {
	return rvv_x_element_operand(analysis, insn, operand_index,
		rvv_mixed_width_operand_width_varname(width_layout, operand));
}

static RzILOpEffect *rvv_lift_vv_mixed_add_sub(RzAnalysis *analysis, cs_insn *insn,
	RvvMixedWidthBinaryLayout width_layout, bool subtract, bool sign_extend) {
	return rvv_lift_vv_mixed_width_binary(analysis, insn, width_layout,
		rvv_mixed_width_add_sub(width_layout,
			rvv_mixed_width_binary_operand(width_layout, RVV_OPERAND_SRC1, RVV_SRC1_PHYREG),
			rvv_mixed_width_binary_operand(width_layout, RVV_OPERAND_SRC2, RVV_SRC2_PHYREG),
			subtract, sign_extend),
		NULL);
}

static RzILOpEffect *rvv_lift_vx_mixed_add_sub(RzAnalysis *analysis, cs_insn *insn,
	RvvMixedWidthBinaryLayout width_layout, bool subtract, bool sign_extend) {
	return rvv_lift_vx_vi_mixed_width_binary(analysis, insn, 1, width_layout,
		rvv_mixed_width_add_sub(width_layout,
			rvv_mixed_width_binary_operand(width_layout, RVV_OPERAND_SRC1, RVV_SRC1_PHYREG),
			rvv_mixed_width_scalar_operand(analysis, insn, 2, width_layout, RVV_OPERAND_SRC2),
			subtract, sign_extend),
		NULL);
}

static RzILOpEffect *rvv_lift_vv_mixed_multiply(RzAnalysis *analysis, cs_insn *insn,
	bool source1_signed, bool source2_signed) {
	return rvv_lift_vv_mixed_width_binary(analysis, insn, RVV_BINARY_WIDEN,
		rvv_mixed_width_multiply(RVV_BINARY_WIDEN,
			rvv_mixed_width_binary_operand(RVV_BINARY_WIDEN, RVV_OPERAND_SRC1, RVV_SRC1_PHYREG),
			rvv_mixed_width_binary_operand(RVV_BINARY_WIDEN, RVV_OPERAND_SRC2, RVV_SRC2_PHYREG),
			source1_signed, source2_signed),
		NULL);
}

static RzILOpEffect *rvv_lift_vx_mixed_multiply(RzAnalysis *analysis, cs_insn *insn,
	bool source1_signed, bool source2_signed) {
	return rvv_lift_vx_vi_mixed_width_binary(analysis, insn, 1, RVV_BINARY_WIDEN,
		rvv_mixed_width_multiply(RVV_BINARY_WIDEN,
			rvv_mixed_width_binary_operand(RVV_BINARY_WIDEN, RVV_OPERAND_SRC1, RVV_SRC1_PHYREG),
			rvv_mixed_width_scalar_operand(analysis, insn, 2, RVV_BINARY_WIDEN, RVV_OPERAND_SRC2),
			source1_signed, source2_signed),
		NULL);
}

static RzILOpEffect *rvv_lift_vv_mixed_mac(RzAnalysis *analysis, cs_insn *insn,
	bool source1_signed, bool source2_signed) {
	return rvv_lift_vv_mixed_width_binary(analysis, insn, RVV_BINARY_WIDEN,
		rvv_mixed_width_multiply_accumulate(RVV_BINARY_WIDEN,
			rvv_mixed_width_binary_operand(RVV_BINARY_WIDEN, RVV_OPERAND_SRC1, RVV_SRC1_PHYREG),
			rvv_mixed_width_binary_operand(RVV_BINARY_WIDEN, RVV_OPERAND_SRC2, RVV_SRC2_PHYREG),
			source1_signed, source2_signed),
		NULL);
}

/* MAC .vx forms are vd, rs1, vs2: the scalar is operand 1, the vector operand 2. */
static RzILOpEffect *rvv_lift_vx_mixed_mac(RzAnalysis *analysis, cs_insn *insn,
	bool vector_signed, bool scalar_signed) {
	return rvv_lift_vx_vi_mixed_width_binary(analysis, insn, 2, RVV_BINARY_WIDEN,
		rvv_mixed_width_multiply_accumulate(RVV_BINARY_WIDEN,
			rvv_mixed_width_binary_operand(RVV_BINARY_WIDEN, RVV_OPERAND_SRC1, RVV_SRC1_PHYREG),
			rvv_mixed_width_scalar_operand(analysis, insn, 1, RVV_BINARY_WIDEN, RVV_OPERAND_SRC2),
			vector_signed, scalar_signed),
		NULL);
}

static RzILOpEffect *rvv_lift_vv_narrow_shift(RzAnalysis *analysis, cs_insn *insn, bool arithmetic) {
	return rvv_lift_vv_mixed_width_binary(analysis, insn, RVV_BINARY_NARROW,
		rvv_mixed_width_shift_right(RVV_BINARY_NARROW,
			rvv_mixed_width_binary_operand(RVV_BINARY_NARROW, RVV_OPERAND_SRC1, RVV_SRC1_PHYREG),
			rvv_mixed_width_binary_operand(RVV_BINARY_NARROW, RVV_OPERAND_SRC2, RVV_SRC2_PHYREG),
			arithmetic),
		NULL);
}

static RzILOpEffect *rvv_lift_vx_narrow_shift(RzAnalysis *analysis, cs_insn *insn, bool arithmetic) {
	return rvv_lift_vx_vi_mixed_width_binary(analysis, insn, 1, RVV_BINARY_NARROW,
		rvv_mixed_width_shift_right(RVV_BINARY_NARROW,
			rvv_mixed_width_binary_operand(RVV_BINARY_NARROW, RVV_OPERAND_SRC1, RVV_SRC1_PHYREG),
			rvv_mixed_width_scalar_operand(analysis, insn, 2, RVV_BINARY_NARROW, RVV_OPERAND_SRC2),
			arithmetic),
		NULL);
}

static RzILOpEffect *rvv_lift_vi_narrow_shift(RzAnalysis *analysis, cs_insn *insn, bool arithmetic) {
	return rvv_lift_vx_vi_mixed_width_binary(analysis, insn, 1, RVV_BINARY_NARROW,
		rvv_mixed_width_shift_right(RVV_BINARY_NARROW,
			rvv_mixed_width_binary_operand(RVV_BINARY_NARROW, RVV_OPERAND_SRC1, RVV_SRC1_PHYREG),
			rvv_uimm5_element_operand(insn, 2,
				rvv_mixed_width_operand_width_varname(RVV_BINARY_NARROW, RVV_OPERAND_SRC2)),
			arithmetic),
		NULL);
}

#define DEFINE_RVV_VV_MIXED_ADD_SUB_LIFTER(lifter_name, width_layout, subtract, sign_extend) \
	DEFINE_RVV_LIFTER(lifter_name, rvv_lift_vv_mixed_add_sub(analysis, insn, width_layout, subtract, sign_extend))
#define DEFINE_RVV_VX_MIXED_ADD_SUB_LIFTER(lifter_name, width_layout, subtract, sign_extend) \
	DEFINE_RVV_LIFTER(lifter_name, rvv_lift_vx_mixed_add_sub(analysis, insn, width_layout, subtract, sign_extend))

#define DEFINE_RVV_VV_MIXED_MULTIPLY_LIFTER(lifter_name, source1_signed, source2_signed) \
	DEFINE_RVV_LIFTER(lifter_name, rvv_lift_vv_mixed_multiply(analysis, insn, source1_signed, source2_signed))
#define DEFINE_RVV_VX_MIXED_MULTIPLY_LIFTER(lifter_name, source1_signed, source2_signed) \
	DEFINE_RVV_LIFTER(lifter_name, rvv_lift_vx_mixed_multiply(analysis, insn, source1_signed, source2_signed))

#define DEFINE_RVV_VV_MIXED_MAC_LIFTER(lifter_name, source1_signed, source2_signed) \
	DEFINE_RVV_LIFTER(lifter_name, rvv_lift_vv_mixed_mac(analysis, insn, source1_signed, source2_signed))
#define DEFINE_RVV_VX_MIXED_MAC_LIFTER(lifter_name, vector_signed, scalar_signed) \
	DEFINE_RVV_LIFTER(lifter_name, rvv_lift_vx_mixed_mac(analysis, insn, vector_signed, scalar_signed))

#define DEFINE_RVV_VV_NARROW_SHIFT_LIFTER(lifter_name, arithmetic) \
	DEFINE_RVV_LIFTER(lifter_name, rvv_lift_vv_narrow_shift(analysis, insn, arithmetic))
#define DEFINE_RVV_VX_NARROW_SHIFT_LIFTER(lifter_name, arithmetic) \
	DEFINE_RVV_LIFTER(lifter_name, rvv_lift_vx_narrow_shift(analysis, insn, arithmetic))
#define DEFINE_RVV_VI_NARROW_SHIFT_LIFTER(lifter_name, arithmetic) \
	DEFINE_RVV_LIFTER(lifter_name, rvv_lift_vi_narrow_shift(analysis, insn, arithmetic))

#define DEFINE_RVV_VV_CLIP_LIFTER(lifter_name, operation_name) \
	DEFINE_RVV_LIFTER(lifter_name, rvv_lift_vv_clip(analysis, insn, rvv_elements_##operation_name##_saturates, rvv_elements_##operation_name))
#define DEFINE_RVV_VX_CLIP_LIFTER(lifter_name, operation_name) \
	DEFINE_RVV_LIFTER(lifter_name, rvv_lift_vx_clip(analysis, insn, rvv_elements_##operation_name##_saturates, rvv_elements_##operation_name))
#define DEFINE_RVV_VI_CLIP_LIFTER(lifter_name, operation_name) \
	DEFINE_RVV_LIFTER(lifter_name, rvv_lift_vi_clip(analysis, insn, rvv_elements_##operation_name##_saturates, rvv_elements_##operation_name))

DEFINE_RVV_VV_MIXED_ADD_SUB_LIFTER(vwaddu_vv, RVV_BINARY_WIDEN, false, false)
DEFINE_RVV_VX_MIXED_ADD_SUB_LIFTER(vwaddu_vx, RVV_BINARY_WIDEN, false, false)
DEFINE_RVV_VV_MIXED_ADD_SUB_LIFTER(vwadd_vv, RVV_BINARY_WIDEN, false, true)
DEFINE_RVV_VX_MIXED_ADD_SUB_LIFTER(vwadd_vx, RVV_BINARY_WIDEN, false, true)
DEFINE_RVV_VV_MIXED_ADD_SUB_LIFTER(vwsubu_vv, RVV_BINARY_WIDEN, true, false)
DEFINE_RVV_VX_MIXED_ADD_SUB_LIFTER(vwsubu_vx, RVV_BINARY_WIDEN, true, false)
DEFINE_RVV_VV_MIXED_ADD_SUB_LIFTER(vwsub_vv, RVV_BINARY_WIDEN, true, true)
DEFINE_RVV_VX_MIXED_ADD_SUB_LIFTER(vwsub_vx, RVV_BINARY_WIDEN, true, true)
DEFINE_RVV_VV_MIXED_ADD_SUB_LIFTER(vwaddu_wv, RVV_BINARY_WIDEN_WIDE_SOURCE, false, false)
DEFINE_RVV_VX_MIXED_ADD_SUB_LIFTER(vwaddu_wx, RVV_BINARY_WIDEN_WIDE_SOURCE, false, false)
DEFINE_RVV_VV_MIXED_ADD_SUB_LIFTER(vwadd_wv, RVV_BINARY_WIDEN_WIDE_SOURCE, false, true)
DEFINE_RVV_VX_MIXED_ADD_SUB_LIFTER(vwadd_wx, RVV_BINARY_WIDEN_WIDE_SOURCE, false, true)
DEFINE_RVV_VV_MIXED_ADD_SUB_LIFTER(vwsubu_wv, RVV_BINARY_WIDEN_WIDE_SOURCE, true, false)
DEFINE_RVV_VX_MIXED_ADD_SUB_LIFTER(vwsubu_wx, RVV_BINARY_WIDEN_WIDE_SOURCE, true, false)
DEFINE_RVV_VV_MIXED_ADD_SUB_LIFTER(vwsub_wv, RVV_BINARY_WIDEN_WIDE_SOURCE, true, true)
DEFINE_RVV_VX_MIXED_ADD_SUB_LIFTER(vwsub_wx, RVV_BINARY_WIDEN_WIDE_SOURCE, true, true)
DEFINE_RVV_VV_MIXED_MULTIPLY_LIFTER(vwmulu_vv, false, false)
DEFINE_RVV_VX_MIXED_MULTIPLY_LIFTER(vwmulu_vx, false, false)
DEFINE_RVV_VV_MIXED_MULTIPLY_LIFTER(vwmul_vv, true, true)
DEFINE_RVV_VX_MIXED_MULTIPLY_LIFTER(vwmul_vx, true, true)
DEFINE_RVV_VV_MIXED_MULTIPLY_LIFTER(vwmulsu_vv, true, false)
DEFINE_RVV_VX_MIXED_MULTIPLY_LIFTER(vwmulsu_vx, true, false)
DEFINE_RVV_VV_MIXED_MAC_LIFTER(vwmaccu_vv, false, false)
DEFINE_RVV_VX_MIXED_MAC_LIFTER(vwmaccu_vx, false, false)
DEFINE_RVV_VV_MIXED_MAC_LIFTER(vwmacc_vv, true, true)
DEFINE_RVV_VX_MIXED_MAC_LIFTER(vwmacc_vx, true, true)
DEFINE_RVV_VV_MIXED_MAC_LIFTER(vwmaccsu_vv, true, false)
DEFINE_RVV_VX_MIXED_MAC_LIFTER(vwmaccsu_vx, false, true)
DEFINE_RVV_VX_MIXED_MAC_LIFTER(vwmaccus_vx, true, false)
DEFINE_RVV_VV_NARROW_SHIFT_LIFTER(vnsrl_wv, false)
DEFINE_RVV_VX_NARROW_SHIFT_LIFTER(vnsrl_wx, false)
DEFINE_RVV_VI_NARROW_SHIFT_LIFTER(vnsrl_wi, false)
DEFINE_RVV_VV_NARROW_SHIFT_LIFTER(vnsra_wv, true)
DEFINE_RVV_VX_NARROW_SHIFT_LIFTER(vnsra_wx, true)
DEFINE_RVV_VI_NARROW_SHIFT_LIFTER(vnsra_wi, true)
DEFINE_RVV_VV_CLIP_LIFTER(vnclipu_wv, nclipu)
DEFINE_RVV_VX_CLIP_LIFTER(vnclipu_wx, nclipu)
DEFINE_RVV_VI_CLIP_LIFTER(vnclipu_wi, nclipu)
DEFINE_RVV_VV_CLIP_LIFTER(vnclip_wv, nclip)
DEFINE_RVV_VX_CLIP_LIFTER(vnclip_wx, nclip)
DEFINE_RVV_VI_CLIP_LIFTER(vnclip_wi, nclip)
