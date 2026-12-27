// SPDX-FileCopyrightText: 2026 Mostafa Mahmoud <ubermenchun@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "riscv_il_v.h"
#include "core/riscv_il_v_base.h"
#include "core/riscv_il_v_core_loop.h"
#include "core/riscv_il_v_element_processor.h"

#include "analysis_private.h"
#include "capstone.h"

#include <rz_il/rz_il_opbuilder_begin.h>

/* Width of the accumulator and of vs1[0]/vd[0]: SEW, or 2*SEW when widening. */
static const char *const RVV_REDUCTION_EEW = "_rvv_reduction_eew";
/* The running result. Only its low _rvv_reduction_eew bits are meaningful:
 * the sums carry out above them, which the final deposit discards. */
static const char *const RVV_REDUCTION_ACCUMULATOR = "_rvv_reduction_accumulator";
/* The pre-write value of vd, for the deposit of element 0. */
static const char *const RVV_REDUCTION_DST = "_rvv_reduction_dst";

/* vd, vs2, vs1[, v0.t]:
 *   vd[0] = op(... op(op(vs1[0], vs2[a0]), vs2[a1]) ..., vs2[ak])
 * over the active elements a of vs2 below vl. vs1[0] and vd[0] are at
 * SEW * 2^accumulator_shift; vs2's elements are at SEW and, when widening,
 * extended to the accumulator width first.
 * form is how op takes its operands, or how the elements are widened.
 *
 * vs2 is the only streamed operand. vs1 and vd are single registers read and
 * written at element 0 outside the loop, so neither is aligned or checked for
 * overlap, and a masked vd may be v0. The rest of vd is undisturbed, and vd is
 * not written at all when vl = 0. Legality follows QEMU (reduction_check,
 * reduction_widen_check): vtype valid, vs2 aligned to LMUL, vstart = 0, and
 * SEW < 64 when widening. */
static RzILOpEffect *rvv_lift_reduction(RzAnalysis *analysis, cs_insn *insn,
	const RvvBinaryOp *op, int accumulator_shift, RvvOperandForm form) {
	cs_riscv *ri = &insn->detail->riscv;
	int vd = rvv_vreg_index(ri->operands[0].reg);
	int vs2 = rvv_vreg_index(ri->operands[1].reg);
	int vs1 = rvv_vreg_index(ri->operands[2].reg);
	if (vd < 0 || vs2 < 0 || vs1 < 0) {
		return NULL;
	}
	RvvOperandLayout layout = {
		.destination_base = -1,
		.source1_base = vs2,
		.source2_base = -1,
		.masked = rvv_has_mask_operand(ri, 3),
		.destination_kind = RVV_DESTINATION_NONE,
	};
	RvvLmulRange lmul_range = rvv_layout_lmul_range(&layout);
	RzILOpBool *legal = AND(rvv_layout_legal(&layout, lmul_range, analysis->bits), IS_ZERO(VARG("vstart")));
	if (accumulator_shift > 0) {
		legal = AND(legal, ULT(rvv_vsew(analysis->bits), UN(3, 3)));
	}

	RzILOpBitVector *element = rvv_elements_convert(rvv_binary_operand(RVV_SRC1_PHYREG), form, RVV_EEW);
	RzILOpBitVector *initial = rvv_elements_convert(
		rvv_elements_mask_to_width(VARG(rvv_vreg_name(vs1)), RVV_REDUCTION_EEW), form, RVV_REDUCTION_EEW);
	RvvILCallback callback = {
		.pre_loop = SEQ2(
			rvv_set_element_width(RVV_REDUCTION_EEW, rvv_eew_for_shift(analysis->bits, accumulator_shift)),
			SETL(RVV_REDUCTION_ACCUMULATOR, initial)),
		.pre_element = op->reuses_b ? SETL(RVV_OPERAND_B, element) : NULL,
		.effect = SETL(RVV_REDUCTION_ACCUMULATOR,
			op->build(VARL(RVV_REDUCTION_ACCUMULATOR), op->reuses_b ? VARL(RVV_OPERAND_B) : element, RVV_REDUCTION_EEW)),
	};
	RzILOpEffect *write_element0 = SEQ2(
		SETL(RVV_REDUCTION_DST, VARG(rvv_vreg_name(vd))),
		SETG(rvv_vreg_name(vd),
			rvv_elements_deposit(RVV_REDUCTION_DST, VARL(RVV_REDUCTION_ACCUMULATOR),
				UN(RVV_VLEN, 0), rvv_elements_mask(RVV_REDUCTION_EEW))));
	RzILOpEffect *body = SEQ2(
		foreach_vec_element_lanewise(analysis, &layout, lmul_range, RVV_LANEWISE_EFFECT_ONE_ELEMENT, &callback),
		BRANCH(NON_ZERO(VARG("vl")), write_element0, NOP()));
	return BRANCH(legal, body, NOP());
}

DEFINE_RVV_LIFTER(vredsum_vs, rvv_lift_reduction(analysis, insn, &rvv_op_add, 0, RVV_FORM_UNSIGNED))
DEFINE_RVV_LIFTER(vredand_vs, rvv_lift_reduction(analysis, insn, &rvv_op_and, 0, RVV_FORM_UNSIGNED))
DEFINE_RVV_LIFTER(vredor_vs, rvv_lift_reduction(analysis, insn, &rvv_op_or, 0, RVV_FORM_UNSIGNED))
DEFINE_RVV_LIFTER(vredxor_vs, rvv_lift_reduction(analysis, insn, &rvv_op_xor, 0, RVV_FORM_UNSIGNED))
DEFINE_RVV_LIFTER(vredminu_vs, rvv_lift_reduction(analysis, insn, &rvv_op_minu, 0, RVV_FORM_UNSIGNED))
DEFINE_RVV_LIFTER(vredmin_vs, rvv_lift_reduction(analysis, insn, &rvv_op_min, 0, RVV_FORM_SIGNED))
DEFINE_RVV_LIFTER(vredmaxu_vs, rvv_lift_reduction(analysis, insn, &rvv_op_maxu, 0, RVV_FORM_UNSIGNED))
DEFINE_RVV_LIFTER(vredmax_vs, rvv_lift_reduction(analysis, insn, &rvv_op_max, 0, RVV_FORM_SIGNED))
DEFINE_RVV_LIFTER(vwredsumu_vs, rvv_lift_reduction(analysis, insn, &rvv_op_add, 1, RVV_FORM_UNSIGNED))
DEFINE_RVV_LIFTER(vwredsum_vs, rvv_lift_reduction(analysis, insn, &rvv_op_add, 1, RVV_FORM_SIGNED))
