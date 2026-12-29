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
	return rvv_elements_extract(VARL(source),
		rvv_mixed_width_operand_offset(width_layout, operand),
		rvv_elements_mask(rvv_mixed_width_operand_width_varname(width_layout, operand)));
}

/*
 * In all lifters below, scalar is the zero-extended x register or immediate
 * operand of a .vx/.wx or .vi/.wi form, RVV_VLEN wide and owned, or NULL if both
 * sources are vectors. The second source is never the wide one.
 */

/* vd, vs2, vs1/rs1/imm[, v0.t], or, for scalar_first, vd, rs1, vs2[, v0.t] */
static RzILOpEffect *rvv_lift_mixed_width(RzAnalysis *analysis, cs_insn *insn,
	RvvMixedWidthBinaryLayout width_layout, bool has_scalar, bool scalar_first, const RvvILCallback *callback) {
	cs_riscv *ri = &insn->detail->riscv;
	RvvOperandLayout layout = {
		.destination_base = rvv_vreg_index(ri->operands[0].reg),
		.destination_eew_shift = rvv_mixed_width_operand_is_large(width_layout, RVV_OPERAND_DST),
		.source1_base = rvv_vreg_index(ri->operands[scalar_first ? 2 : 1].reg),
		.source1_eew_shift = rvv_mixed_width_operand_is_large(width_layout, RVV_OPERAND_SRC1),
		.source2_base = has_scalar ? -1 : rvv_vreg_index(ri->operands[2].reg),
		.source2_eew_shift = rvv_mixed_width_operand_is_large(width_layout, RVV_OPERAND_SRC2),
		.masked = rvv_has_mask_operand(ri, 3),
	};
	return rvv_lift_elementwise(analysis, &layout, callback);
}

static RzILOpBitVector *rvv_mixed_width_first_operand(RvvMixedWidthBinaryLayout width_layout, bool sign) {
	return rvv_elements_extend(rvv_mixed_width_binary_operand(width_layout, RVV_OPERAND_SRC1, RVV_SRC1_PHYREG), sign,
		rvv_mixed_width_operand_width_varname(width_layout, RVV_OPERAND_SRC1));
}

/* The narrow second source of a widening operation: a vector element, or the
 * scalar that rvv_set_narrow_operands() has set. */
static RzILOpBitVector *rvv_mixed_width_second_operand(bool has_scalar, bool sign) {
	return has_scalar ? VARL(RVV_SCALAR)
			  : rvv_elements_extend(rvv_elements_extract(VARL(RVV_SRC2_PHYREG), VARL(RVV_SMALL_EEW_BIT_OFFSET), rvv_elements_mask(RVV_SMALL_EEW)),
				    sign, RVV_SMALL_EEW);
}

/* The pre_loop step of the narrow operands: sets their sign bit if any is signed, and
 * the scalar if there is one. NULL if there is nothing to set. */
static RzILOpEffect *rvv_set_narrow_operands(RzILOpBitVector *scalar, bool any_signed, bool scalar_signed) {
	return rvv_seq(any_signed ? rvv_set_sign_bit(RVV_SMALL_EEW) : NULL,
		scalar ? SETL(RVV_SCALAR, rvv_elements_extend(scalar, scalar_signed, RVV_SMALL_EEW)) : NULL);
}

static RzILOpEffect *rvv_lift_widening_add_sub(RzAnalysis *analysis, cs_insn *insn,
	RvvMixedWidthBinaryLayout width_layout, bool subtract, bool sign, RzILOpBitVector *scalar) {
	RzILOpBitVector *a = rvv_mixed_width_first_operand(width_layout, sign);
	RzILOpBitVector *b = rvv_mixed_width_second_operand(scalar, sign);
	RvvILCallback callback = {
		.pre_loop = rvv_seq(sign && width_layout == RVV_BINARY_WIDEN_WIDE_SOURCE ? rvv_set_sign_bit(RVV_LARGE_EEW) : NULL,
			rvv_set_narrow_operands(scalar, sign, sign)),
		.value = subtract ? SUB(a, b) : ADD(a, b),
	};
	return rvv_lift_mixed_width(analysis, insn, width_layout, scalar, false, &callback);
}

/* vector_signed applies to the vector source that is always there, other_signed
 * to the other source, which may be the scalar. The .vx forms that accumulate
 * have it as operand 1. */
static RzILOpEffect *rvv_lift_widening_multiply(RzAnalysis *analysis, cs_insn *insn,
	bool accumulate, bool vector_signed, bool other_signed, RzILOpBitVector *scalar) {
	RzILOpBitVector *a = rvv_mixed_width_first_operand(RVV_BINARY_WIDEN, vector_signed);
	RzILOpBitVector *b = rvv_mixed_width_second_operand(scalar, other_signed);
	RvvILCallback callback = {
		.pre_loop = rvv_set_narrow_operands(scalar, vector_signed || other_signed, other_signed),
		.value = accumulate
			? rvv_elements_macc(a, b, rvv_mixed_width_binary_operand(RVV_BINARY_WIDEN, RVV_OPERAND_DST, RVV_DST_PHYREG))
			: MUL(a, b),
	};
	return rvv_lift_mixed_width(analysis, insn, RVV_BINARY_WIDEN, scalar, accumulate && scalar, &callback);
}

static RzILOpEffect *rvv_lift_narrowing_shift(RzAnalysis *analysis, cs_insn *insn,
	bool arithmetic, RzILOpBitVector *scalar) {
	RzILOpBitVector *value = rvv_mixed_width_first_operand(RVV_BINARY_NARROW, arithmetic);
	RzILOpBitVector *distance = scalar ? VARL(RVV_SCALAR)
					   : rvv_elements_shift_amount(rvv_mixed_width_second_operand(false, false), rvv_elements_width(RVV_LARGE_EEW));
	RvvILCallback callback = {
		.pre_loop = rvv_seq(arithmetic ? rvv_set_sign_bit(RVV_LARGE_EEW) : NULL,
			scalar ? SETL(RVV_SCALAR, rvv_elements_shift_amount(scalar, rvv_elements_width(RVV_LARGE_EEW))) : NULL),
		.value = rz_il_shift_right(value, distance, arithmetic),
	};
	return rvv_lift_mixed_width(analysis, insn, RVV_BINARY_NARROW, scalar, false, &callback);
}

/* vnclip, vnclipu: a narrowing shift that rounds and saturates. */
static RzILOpEffect *rvv_lift_narrowing_clip(RzAnalysis *analysis, cs_insn *insn,
	bool sign, RzILOpBitVector *scalar) {
	RzILOpEffect *set_raw = SETL(RVV_RAW_RESULT, rvv_mixed_width_first_operand(RVV_BINARY_NARROW, sign));
	RzILOpEffect *set_distance = SETL(RVV_SHIFT_DISTANCE,
		rvv_elements_shift_amount(scalar ? scalar : rvv_mixed_width_second_operand(false, false), rvv_elements_width(RVV_LARGE_EEW)));
	RzILOpEffect *set_rounded = SETL(RVV_ROUNDED_RESULT,
		rvv_elements_round_shift(VARL(RVV_RAW_RESULT), VARL(RVV_SHIFT_DISTANCE), sign, VARL(RVV_VXRM)));
	RzILOpEffect *set_vxrm = SETL(RVV_VXRM, rvv_vxrm(analysis->bits));
	RvvILCallback callback = {
		.pre_loop = rvv_seq(sign ? SEQ2(rvv_set_sign_bit(RVV_SMALL_EEW), rvv_set_sign_bit(RVV_LARGE_EEW)) : NULL,
			scalar ? SEQ2(set_vxrm, set_distance) : set_vxrm),
		.pre_element = scalar ? SEQ2(set_raw, set_rounded) : SEQ3(set_raw, set_distance, set_rounded),
	};
	rvv_saturate_result(&callback, analysis, RVV_ROUNDED_RESULT, RVV_SMALL_EEW, sign, false);
	return rvv_lift_mixed_width(analysis, insn, RVV_BINARY_NARROW, scalar, false, &callback);
}

/* The scalar argument of each form; operand is its index among the operands. */
#define RVV_SCALAR_NONE       NULL
#define RVV_SCALAR_X(operand) rvv_x_element_operand(analysis->bits, insn, operand, RVV_SMALL_EEW)
#define RVV_SCALAR_UIMM5      rvv_uimm5_element_operand(insn, 2, RVV_SMALL_EEW)

DEFINE_RVV_LIFTER(vwaddu_vv, rvv_lift_widening_add_sub(analysis, insn, RVV_BINARY_WIDEN, false, false, RVV_SCALAR_NONE))
DEFINE_RVV_LIFTER(vwaddu_vx, rvv_lift_widening_add_sub(analysis, insn, RVV_BINARY_WIDEN, false, false, RVV_SCALAR_X(2)))
DEFINE_RVV_LIFTER(vwadd_vv, rvv_lift_widening_add_sub(analysis, insn, RVV_BINARY_WIDEN, false, true, RVV_SCALAR_NONE))
DEFINE_RVV_LIFTER(vwadd_vx, rvv_lift_widening_add_sub(analysis, insn, RVV_BINARY_WIDEN, false, true, RVV_SCALAR_X(2)))
DEFINE_RVV_LIFTER(vwsubu_vv, rvv_lift_widening_add_sub(analysis, insn, RVV_BINARY_WIDEN, true, false, RVV_SCALAR_NONE))
DEFINE_RVV_LIFTER(vwsubu_vx, rvv_lift_widening_add_sub(analysis, insn, RVV_BINARY_WIDEN, true, false, RVV_SCALAR_X(2)))
DEFINE_RVV_LIFTER(vwsub_vv, rvv_lift_widening_add_sub(analysis, insn, RVV_BINARY_WIDEN, true, true, RVV_SCALAR_NONE))
DEFINE_RVV_LIFTER(vwsub_vx, rvv_lift_widening_add_sub(analysis, insn, RVV_BINARY_WIDEN, true, true, RVV_SCALAR_X(2)))
DEFINE_RVV_LIFTER(vwaddu_wv, rvv_lift_widening_add_sub(analysis, insn, RVV_BINARY_WIDEN_WIDE_SOURCE, false, false, RVV_SCALAR_NONE))
DEFINE_RVV_LIFTER(vwaddu_wx, rvv_lift_widening_add_sub(analysis, insn, RVV_BINARY_WIDEN_WIDE_SOURCE, false, false, RVV_SCALAR_X(2)))
DEFINE_RVV_LIFTER(vwadd_wv, rvv_lift_widening_add_sub(analysis, insn, RVV_BINARY_WIDEN_WIDE_SOURCE, false, true, RVV_SCALAR_NONE))
DEFINE_RVV_LIFTER(vwadd_wx, rvv_lift_widening_add_sub(analysis, insn, RVV_BINARY_WIDEN_WIDE_SOURCE, false, true, RVV_SCALAR_X(2)))
DEFINE_RVV_LIFTER(vwsubu_wv, rvv_lift_widening_add_sub(analysis, insn, RVV_BINARY_WIDEN_WIDE_SOURCE, true, false, RVV_SCALAR_NONE))
DEFINE_RVV_LIFTER(vwsubu_wx, rvv_lift_widening_add_sub(analysis, insn, RVV_BINARY_WIDEN_WIDE_SOURCE, true, false, RVV_SCALAR_X(2)))
DEFINE_RVV_LIFTER(vwsub_wv, rvv_lift_widening_add_sub(analysis, insn, RVV_BINARY_WIDEN_WIDE_SOURCE, true, true, RVV_SCALAR_NONE))
DEFINE_RVV_LIFTER(vwsub_wx, rvv_lift_widening_add_sub(analysis, insn, RVV_BINARY_WIDEN_WIDE_SOURCE, true, true, RVV_SCALAR_X(2)))
DEFINE_RVV_LIFTER(vwmulu_vv, rvv_lift_widening_multiply(analysis, insn, false, false, false, RVV_SCALAR_NONE))
DEFINE_RVV_LIFTER(vwmulu_vx, rvv_lift_widening_multiply(analysis, insn, false, false, false, RVV_SCALAR_X(2)))
DEFINE_RVV_LIFTER(vwmul_vv, rvv_lift_widening_multiply(analysis, insn, false, true, true, RVV_SCALAR_NONE))
DEFINE_RVV_LIFTER(vwmul_vx, rvv_lift_widening_multiply(analysis, insn, false, true, true, RVV_SCALAR_X(2)))
DEFINE_RVV_LIFTER(vwmulsu_vv, rvv_lift_widening_multiply(analysis, insn, false, true, false, RVV_SCALAR_NONE))
DEFINE_RVV_LIFTER(vwmulsu_vx, rvv_lift_widening_multiply(analysis, insn, false, true, false, RVV_SCALAR_X(2)))
DEFINE_RVV_LIFTER(vwmaccu_vv, rvv_lift_widening_multiply(analysis, insn, true, false, false, RVV_SCALAR_NONE))
DEFINE_RVV_LIFTER(vwmaccu_vx, rvv_lift_widening_multiply(analysis, insn, true, false, false, RVV_SCALAR_X(1)))
DEFINE_RVV_LIFTER(vwmacc_vv, rvv_lift_widening_multiply(analysis, insn, true, true, true, RVV_SCALAR_NONE))
DEFINE_RVV_LIFTER(vwmacc_vx, rvv_lift_widening_multiply(analysis, insn, true, true, true, RVV_SCALAR_X(1)))
DEFINE_RVV_LIFTER(vwmaccsu_vv, rvv_lift_widening_multiply(analysis, insn, true, true, false, RVV_SCALAR_NONE))
DEFINE_RVV_LIFTER(vwmaccsu_vx, rvv_lift_widening_multiply(analysis, insn, true, false, true, RVV_SCALAR_X(1)))
DEFINE_RVV_LIFTER(vwmaccus_vx, rvv_lift_widening_multiply(analysis, insn, true, true, false, RVV_SCALAR_X(1)))
DEFINE_RVV_LIFTER(vnsrl_wv, rvv_lift_narrowing_shift(analysis, insn, false, RVV_SCALAR_NONE))
DEFINE_RVV_LIFTER(vnsrl_wx, rvv_lift_narrowing_shift(analysis, insn, false, RVV_SCALAR_X(2)))
DEFINE_RVV_LIFTER(vnsrl_wi, rvv_lift_narrowing_shift(analysis, insn, false, RVV_SCALAR_UIMM5))
DEFINE_RVV_LIFTER(vnsra_wv, rvv_lift_narrowing_shift(analysis, insn, true, RVV_SCALAR_NONE))
DEFINE_RVV_LIFTER(vnsra_wx, rvv_lift_narrowing_shift(analysis, insn, true, RVV_SCALAR_X(2)))
DEFINE_RVV_LIFTER(vnsra_wi, rvv_lift_narrowing_shift(analysis, insn, true, RVV_SCALAR_UIMM5))
DEFINE_RVV_LIFTER(vnclipu_wv, rvv_lift_narrowing_clip(analysis, insn, false, RVV_SCALAR_NONE))
DEFINE_RVV_LIFTER(vnclipu_wx, rvv_lift_narrowing_clip(analysis, insn, false, RVV_SCALAR_X(2)))
DEFINE_RVV_LIFTER(vnclipu_wi, rvv_lift_narrowing_clip(analysis, insn, false, RVV_SCALAR_UIMM5))
DEFINE_RVV_LIFTER(vnclip_wv, rvv_lift_narrowing_clip(analysis, insn, true, RVV_SCALAR_NONE))
DEFINE_RVV_LIFTER(vnclip_wx, rvv_lift_narrowing_clip(analysis, insn, true, RVV_SCALAR_X(2)))
DEFINE_RVV_LIFTER(vnclip_wi, rvv_lift_narrowing_clip(analysis, insn, true, RVV_SCALAR_UIMM5))
