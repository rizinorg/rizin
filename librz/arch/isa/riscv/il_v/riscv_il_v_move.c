// SPDX-FileCopyrightText: 2026 Mostafa Mahmoud <ubermenchun@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "riscv_il_v.h"
#include "core/riscv_il_v_base.h"
#include "core/riscv_il_v_element_processor.h"
#include "core/riscv_il_v_core_loop.h"

#include "analysis_private.h"
#include "capstone.h"
#include "../riscv_il_base.h"

#include <rz_il/rz_il_opbuilder_begin.h>

/**
 * \file
 * All the moves: vmv.v.v, vmv.v.x and vmv.v.i fill a register group through the
 * lanewise loop; vmv.x.s and vmv.s.x transfer element 0 to and from an integer
 * register; vmv<n>r.v copies whole registers regardless of LMUL.
 */

static const char *const RVV_DST = "_rvv_dst";
static const char *const RVV_SEW = "_rvv_sew";

/* ---------------------------- register-group moves ---------------------------- */

static const char *const RVV_EFFECT_END_BIT = "_rvv_effect_end_bit";
static const char *const RVV_RANGE_MASK = "_rvv_range_mask";

static RzILOpEffect *rvv_lift_vector_move(RzAnalysis *analysis, cs_insn *insn) {
	cs_riscv *ri = &insn->detail->riscv;

	int vd = rvv_vreg_index(ri->operands[0].reg);
	int source = rvv_vreg_index(ri->operands[1].reg);

	RvvOperandLayout layout = {
		.destination_base = vd,
		.source1_base = source,
		.source2_base = -1,
	};
	RvvLmulRange lmul_range = rvv_layout_lmul_range(&layout);
	RzILOpBool *legal = rvv_layout_legal(&layout, lmul_range, analysis->bits);
	// self-move optimizes to essentially nothing (but legality and zeroing vstart must be be done in all cases)
	if (vd == source) {
		return BRANCH(legal, rvv_reset_vstart(analysis->bits), NOP());
	}
	RzILOpBitVector *range_mask = rz_il_bit_range(
		VARL(RVV_EEW_BIT_OFFSET), VARL(RVV_EFFECT_END_BIT), RVV_VLEN);
	RzILOpEffect *update = SETL(RVV_DST_PHYREG,
		rz_il_blend(VARL(RVV_DST_PHYREG), VARL(RVV_SRC1_PHYREG), VARL(RVV_RANGE_MASK)));
	RvvILCallback callback = {
		.effect = SEQ3(
			SETL(RVV_EFFECT_END_BIT, rvv_effect_end_bit_offset()),
			SETL(RVV_RANGE_MASK, range_mask),
			update),
	};
	return BRANCH(legal,
		foreach_vec_element_lanewise(analysis, &layout, lmul_range,
			RVV_LANEWISE_EFFECT_FULL_PHYREG, &callback),
		NOP());
}

DEFINE_RVV_LIFTER(vmv_v_v, rvv_lift_vector_move(analysis, insn))

/* vmv.v.x and vmv.v.i: every element of vd is scalar. Never masked. */
static RzILOpEffect *rvv_lift_elementwise_splat(RzAnalysis *analysis, cs_insn *insn,
	RzILOpBitVector *scalar) {
	RvvOperandLayout layout = {
		.destination_base = rvv_vreg_index(insn->detail->riscv.operands[0].reg),
		.source1_base = -1,
		.source2_base = -1,
	};
	RvvILCallback callback = {
		.pre_loop = SETL(RVV_SCALAR, scalar),
		.value = VARL(RVV_SCALAR),
	};
	return rvv_lift_elementwise(analysis, &layout, &callback);
}

DEFINE_RVV_LIFTER(vmv_v_x, rvv_lift_elementwise_splat(analysis, insn, rvv_x_element_operand(analysis->bits, insn, 1, RVV_EEW)))
DEFINE_RVV_LIFTER(vmv_v_i, rvv_lift_elementwise_splat(analysis, insn, rvv_simm5_element_operand(insn, 1, RVV_EEW)))

/* ---------------------------- scalar moves ---------------------------- */

/* Both moves touch only element 0 of a single register, so LMUL and register
 * grouping are ignored; only vtype itself has to be valid. */
static RzILOpBool *rvv_scalar_move_legal(ut32 xlen) {
	return rvv_vtype_valid(xlen);
}

/* x[rd] = vs2[0], sign-extended from SEW to XLEN, or truncated to XLEN when
 * SEW > XLEN. Executes even when vstart >= vl or vl = 0. */
static RzILOpEffect *rvv_lift_vmv_x_s(RzAnalysis *analysis, cs_insn *insn) {
	cs_riscv *ri = &insn->detail->riscv;
	int vs2 = rvv_vreg_index(ri->operands[1].reg);
	if (vs2 < 0) {
		return NULL;
	}
	RzILOpBitVector *element = rvv_elements_sign_extend(
		LOGAND(VARG(rvv_vreg_name(vs2)), rvv_elements_mask(RVV_SEW)), rvv_elements_sign_bit(RVV_SEW));
	return BRANCH(rvv_scalar_move_legal(analysis->bits),
		SEQ3(
			rvv_set_element_width(RVV_SEW, rvv_sew_xlen(analysis->bits)),
			riscv_il_set_reg(ri->operands[0].reg, UNSIGNED(analysis->bits, element)),
			rvv_reset_vstart(analysis->bits)),
		NOP());
}

/* vd[0] = x[rs1], truncated to SEW, or sign-extended to SEW when SEW > XLEN.
 * The spec's only exception is "if vstart >= vl, no operation is performed",
 * so element 0 is written whenever vstart < vl, even for a nonzero vstart. */
static RzILOpEffect *rvv_lift_vmv_s_x(RzAnalysis *analysis, cs_insn *insn) {
	cs_riscv *ri = &insn->detail->riscv;
	int vd = rvv_vreg_index(ri->operands[0].reg);
	if (vd < 0) {
		return NULL;
	}
	RzILOpBitVector *scalar = riscv_il_get_reg(analysis->bits, ri->operands[1].reg);
	scalar = SIGNED(RVV_VLEN, scalar);
	RzILOpEffect *write = SEQ2(
		SETL(RVV_DST, VARG(rvv_vreg_name(vd))),
		SETG(rvv_vreg_name(vd),
			rvv_elements_deposit(VARL(RVV_DST), scalar, UN(RVV_VLEN, 0), rvv_elements_mask(RVV_SEW))));
	return BRANCH(rvv_scalar_move_legal(analysis->bits),
		SEQ3(
			rvv_set_element_width(RVV_SEW, rvv_sew_xlen(analysis->bits)),
			BRANCH(ULT(VARG("vstart"), VARG("vl")), write, NOP()),
			rvv_reset_vstart(analysis->bits)),
		NOP());
}

DEFINE_RVV_LIFTER(vmv_x_s, rvv_lift_vmv_x_s(analysis, insn))
DEFINE_RVV_LIFTER(vmv_s_x, rvv_lift_vmv_s_x(analysis, insn))

/* ---------------------------- whole-register moves ---------------------------- */

static const char *const RVV_BIT_OFFSET = "_rvv_bit_offset";
static const char *const RVV_CHUNK = "_rvv_chunk";
static const char *const RVV_CHUNK_BEGIN = "_rvv_chunk_begin";
static const char *const RVV_CHUNK_END = "_rvv_chunk_end";
static const char *const RVV_ELEMENTS = "_rvv_elements";
static const char *const RVV_EVL = "_rvv_evl";
static const char *const RVV_I = "_rvv_i";
static const char *const RVV_LOCAL_LANE = "_rvv_local_lane";
static const char *const RVV_VS2 = "_rvv_vs2";

static RzILOpBitVector *rvv_chunk_offset(void) {
	return VARL(RVV_BIT_OFFSET);
}

static RzILOpEffect *rvv_copy_whole_registers(int vd, int vs2, unsigned nregs) {
	RzILOpEffect *result = SETG(rvv_vreg_name(vd), VARG(rvv_vreg_name(vs2)));
	for (unsigned j = 1; j < nregs; j++) {
		result = SEQ2(result, SETG(rvv_vreg_name(vd + j), VARG(rvv_vreg_name(vs2 + j))));
	}
	return result;
}

static RzILOpEffect *rvv_copy_remaining_whole_registers(int vd, int vs2, unsigned nregs, ut32 xlen) {
	RzILOpEffect *result = NOP();
	for (unsigned chunk = 1; chunk < nregs; chunk++) {
		result = SEQ2(result, BRANCH(ULT(VARL(RVV_CHUNK), UN(xlen, chunk)), SETG(rvv_vreg_name(vd + chunk), VARG(rvv_vreg_name(vs2 + chunk))), NOP()));
	}
	return result;
}

static RzILOpEffect *rvv_lift_whole_move(RzAnalysis *analysis, cs_insn *insn, unsigned nregs) {
	cs_riscv *ri = &insn->detail->riscv;

	int vd = rvv_vreg_index(ri->operands[0].reg);
	int vs2 = rvv_vreg_index(ri->operands[1].reg);

	unsigned log2_nregs = nregs == 1 ? 0 : nregs == 2 ? 1
		: nregs == 4                              ? 2
							  : 3;
	if (!is_valid_base_for_group(vd, log2_nregs) || !is_valid_base_for_group(vs2, log2_nregs)) {
		return NOP();
	}
	RzILOpBitVector *value = rvv_elements_extract(VARL(RVV_VS2), rvv_chunk_offset(), rvv_elements_mask(RVV_SEW));
	RzILOpEffect *update = SETL(RVV_DST, rvv_elements_deposit(VARL(RVV_DST), value, rvv_chunk_offset(), rvv_elements_mask(RVV_SEW)));
	RzILOpEffect *body = SEQ4(
		SETL(RVV_LOCAL_LANE, SUB(VARL(RVV_I), VARL(RVV_CHUNK_BEGIN))),
		SETL(RVV_BIT_OFFSET, MUL(UNSIGNED(RVV_VLEN, VARL(RVV_LOCAL_LANE)), rvv_elements_width(RVV_SEW))),
		update,
		riscv_il_increment_local(RVV_I, analysis->bits));
	RzILOpEffect *execute = SEQN(13,
		rvv_set_element_width(RVV_SEW, rvv_sew_xlen(analysis->bits)),
		SETL(RVV_ELEMENTS, rvv_elements_per_register(RVV_SEW, analysis->bits)),
		SETL(RVV_EVL, MUL(UN(analysis->bits, nregs), VARL(RVV_ELEMENTS))),
		SETL(RVV_CHUNK, DIV(VARG("vstart"), VARL(RVV_ELEMENTS))),
		SETL(RVV_CHUNK_BEGIN, MUL(VARL(RVV_CHUNK), VARL(RVV_ELEMENTS))),
		SETL(RVV_CHUNK_END, ADD(VARL(RVV_CHUNK_BEGIN), VARL(RVV_ELEMENTS))),
		SETL(RVV_I, VARG("vstart")),
		SETL(RVV_VS2, rvv_select_physical_register(vs2, nregs, RVV_CHUNK, analysis->bits)),
		SETL(RVV_DST, rvv_select_physical_register(vd, nregs, RVV_CHUNK, analysis->bits)),
		REPEAT(AND(ULT(VARL(RVV_I), VARL(RVV_EVL)), ULT(VARL(RVV_I), VARL(RVV_CHUNK_END))), body),
		BRANCH(ULT(VARG("vstart"), VARL(RVV_EVL)),
			rvv_commit_physical_register(vd, nregs, RVV_CHUNK, RVV_DST, analysis->bits), NOP()),
		rvv_copy_remaining_whole_registers(vd, vs2, nregs, analysis->bits),
		rvv_reset_vstart(analysis->bits));
	/* At vstart=0 this is a vtype-independent whole-register copy.  A nonzero
	 * vstart selects one partial SEW chunk; all later physical registers copy whole. */
	return BRANCH(IS_ZERO(VARG("vstart")),
		SEQ2(rvv_copy_whole_registers(vd, vs2, nregs), rvv_reset_vstart(analysis->bits)),
		execute);
}

DEFINE_RVV_LIFTER(vmv1r_v, rvv_lift_whole_move(analysis, insn, 1))
DEFINE_RVV_LIFTER(vmv2r_v, rvv_lift_whole_move(analysis, insn, 2))
DEFINE_RVV_LIFTER(vmv4r_v, rvv_lift_whole_move(analysis, insn, 4))
DEFINE_RVV_LIFTER(vmv8r_v, rvv_lift_whole_move(analysis, insn, 8))
