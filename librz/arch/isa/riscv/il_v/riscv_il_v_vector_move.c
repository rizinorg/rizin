// SPDX-FileCopyrightText: 2026 Mostafa Mahmoud <ubermenchun@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "riscv_il_v.h"
#include "riscv_il_v_base.h"
#include "riscv_il_core_loop.h"

#include "analysis_private.h"
#include "capstone.h"

#include <rz_il/rz_il_opbuilder_begin.h>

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
	RzILOpBool *legal = rvv_layout_legal(&layout, analysis->bits);
	// self-move optimizes to essentially nothing (but legality and zeroing vstart must be be done in all cases)
	if (vd == source) {
		return BRANCH(legal, rvv_reset_vstart(analysis->bits), NOP());
	}
	RzILOpBitVector *all_ones = rz_il_all_ones(RVV_VLEN);
	RzILOpBitVector *range_mask = LOGAND(
		SHIFTR0(DUP(all_ones), SUB(UN(RVV_VLEN, RVV_VLEN), VARL(RVV_EFFECT_END_BIT))),
		SHIFTL0(all_ones, VARL(RVV_EEW_BIT_OFFSET)));
	RzILOpEffect *update = SETL(RVV_DST_PHYREG,
		LOGOR(LOGAND(VARL(RVV_DST_PHYREG), LOGNOT(VARL(RVV_RANGE_MASK))),
			LOGAND(VARL(RVV_SRC1_PHYREG), VARL(RVV_RANGE_MASK))));
	RzILOpEffect *effect = SEQ3(
		SETL(RVV_EFFECT_END_BIT,
			rvv_element_bit_offset(RVV_EFFECT_END_ELEM, RVV_EEW_ELEMENTS_PER_PHYREG,
				RVV_EEW_PHYREG_END_ELEM, RVV_EEW)),
		SETL(RVV_RANGE_MASK, range_mask),
		update);
	return BRANCH(legal,
		foreach_vec_element_lanewise(analysis, &layout,
			RVV_LANEWISE_EFFECT_FULL_PHYREG, effect),
		NOP());
}

DEFINE_RVV_LIFTER(vmv_v_v, rvv_lift_vector_move(analysis, insn))
