// SPDX-FileCopyrightText: 2026 Mostafa Mahmoud <ubermenchun@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "riscv_il_v.h"
#include "core/riscv_il_v_base.h"
#include "core/riscv_il_v_element_processor.h"

#include "analysis_private.h"
#include "capstone.h"
#include "../riscv_il_base.h"

#include <rz_il/rz_il_opbuilder_begin.h>

static const char *const RVV_DST = "_rvv_dst";
static const char *const RVV_SEW = "_rvv_sew";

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
		rvv_elements_mask_to_width(VARG(rvv_vreg_name(vs2)), RVV_SEW), RVV_SEW);
	return BRANCH(rvv_scalar_move_legal(analysis->bits),
		SEQ3(
			SETL(RVV_SEW, rvv_sew_xlen(analysis->bits)),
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
			rvv_elements_deposit(RVV_DST, scalar, UN(RVV_VLEN, 0), RVV_SEW)));
	return BRANCH(rvv_scalar_move_legal(analysis->bits),
		SEQ3(
			SETL(RVV_SEW, rvv_sew_xlen(analysis->bits)),
			BRANCH(ULT(VARG("vstart"), VARG("vl")), write, NOP()),
			rvv_reset_vstart(analysis->bits)),
		NOP());
}

DEFINE_RVV_LIFTER(vmv_x_s, rvv_lift_vmv_x_s(analysis, insn))
DEFINE_RVV_LIFTER(vmv_s_x, rvv_lift_vmv_s_x(analysis, insn))
