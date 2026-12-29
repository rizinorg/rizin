// SPDX-FileCopyrightText: 2026 Mostafa Mahmoud <ubermenchun@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "riscv_il_v.h"
#include "core/riscv_il_v_base.h"
#include "core/riscv_il_v_element_processor.h"
#include "core/riscv_il_v_core_loop.h"

#include "analysis_private.h"
#include "capstone.h"

#include <rz_il/rz_il_opbuilder_begin.h>

static RzILOpEffect *rvv_lift_integer_extend(RzAnalysis *analysis, cs_insn *insn, unsigned factor, bool sign_extend) {
	cs_riscv *ri = &insn->detail->riscv;

	bool masked = rvv_has_mask_operand(ri, 2);

	int vd = rvv_vreg_index(ri->operands[0].reg);
	int vs2 = rvv_vreg_index(ri->operands[1].reg);

	int shift = factor == 2 ? 1 : factor == 4 ? 2
						  : 3;

	RvvOperandLayout layout = {
		.destination_base = vd,
		.source1_base = vs2,
		.source1_eew_shift = -shift,
		.source2_base = -1,
		.masked = masked,
	};
	RzILOpBitVector *source_element = rvv_elements_extract(VARL(RVV_SRC1_PHYREG),
		VARL(RVV_SMALL_EEW_BIT_OFFSET), rvv_elements_mask(RVV_SMALL_EEW));
	RvvILCallback callback = {
		.pre_loop = sign_extend ? rvv_set_sign_bit(RVV_SMALL_EEW) : NULL,
		.value = rvv_elements_extend(source_element, sign_extend, RVV_SMALL_EEW),
	};
	return rvv_lift_elementwise(analysis, &layout, &callback);
}

DEFINE_RVV_LIFTER(vzext_vf2, rvv_lift_integer_extend(analysis, insn, 2, false))
DEFINE_RVV_LIFTER(vzext_vf4, rvv_lift_integer_extend(analysis, insn, 4, false))
DEFINE_RVV_LIFTER(vzext_vf8, rvv_lift_integer_extend(analysis, insn, 8, false))
DEFINE_RVV_LIFTER(vsext_vf2, rvv_lift_integer_extend(analysis, insn, 2, true))
DEFINE_RVV_LIFTER(vsext_vf4, rvv_lift_integer_extend(analysis, insn, 4, true))
DEFINE_RVV_LIFTER(vsext_vf8, rvv_lift_integer_extend(analysis, insn, 8, true))
