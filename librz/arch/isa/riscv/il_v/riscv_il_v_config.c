// SPDX-FileCopyrightText: 2026 Mostafa Mahmoud <ubermenchun@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "riscv_il_v.h"
#include "core/riscv_il_v_base.h"

#include "analysis_private.h"
#include "capstone.h"
#include "../riscv_il_base.h"

#include <rz_il/rz_il_opbuilder_begin.h>

static const char *const RVV_CANDIDATE_VLMAX = "_rvv_candidate_vlmax";

static RzILOpEffect *rvv_set_config(RzAnalysis *analysis, uint32_t rd,
	RzILOpBitVector *avl, RzILOpBitVector *vtype, RzILOpBool *require_condition) {
	RzILOpBool *legal_combinations = NULL;
	for (unsigned sewlog = 0; sewlog < 4; sewlog++) {
		for (unsigned enc = 0; enc < 8; enc++) {
			RvvLmulExponent lmul = rvv_lmul_exp(enc);
			if (lmul.valid && (int)sewlog <= lmul.value + 3) {
				legal_combinations = rvv_or(legal_combinations, AND(EQ(rvv_vtype_vsew(DUP(vtype), analysis->bits), UN(3, sewlog)), EQ(rvv_vtype_vlmul(DUP(vtype)), UN(3, enc))));
			}
		}
	}
	RzILOpBool *legal = AND(EQ(SHIFTR0(DUP(vtype), UN(analysis->bits, 8)), UN(analysis->bits, 0)), legal_combinations);
	if (require_condition) {
		legal = AND(legal, require_condition);
	}
	RzILOpBitVector *candidate_vlmax = VARL(RVV_CANDIDATE_VLMAX);
	RzILOpBitVector *vl = ITE(ULE(DUP(avl), DUP(candidate_vlmax)), avl, candidate_vlmax);
	RzILOpBitVector *vill = UN(analysis->bits, analysis->bits == 64 ? (1ULL << 63) : (1ULL << 31));
	return SEQ3(
		SETL(RVV_CANDIDATE_VLMAX, rvv_vlmax(analysis->bits, DUP(vtype))),
		BRANCH(legal,
			SEQ3(riscv_il_set_reg(rd, DUP(vl)), SETG("vl", vl), SETG("vtype", vtype)),
			SEQ3(riscv_il_set_reg(rd, UN(analysis->bits, 0)), SETG("vl", UN(analysis->bits, 0)), SETG("vtype", vill))),
		rvv_reset_vstart(analysis->bits));
}

static RzILOpEffect *rvv_lift_config_register_avl(RzAnalysis *analysis, cs_insn *insn, bool register_vtype) {
	cs_riscv *ri = &insn->detail->riscv;
	bool rd_is_zero = ri->operands[0].reg == RISCV_REG_X0;
	bool rs1_is_zero = ri->operands[1].reg == RISCV_REG_X0;
	RzILOpBitVector *vtype = register_vtype
		? riscv_il_get_reg(analysis->bits, ri->operands[2].reg)
		: UN(analysis->bits, ri->operands[2].imm);
	RzILOpBitVector *avl;
	RzILOpBool *require_condition = NULL;
	if (!rs1_is_zero) {
		avl = riscv_il_get_reg(analysis->bits, ri->operands[1].reg);
	} else if (!rd_is_zero) {
		avl = UN(analysis->bits, UT64_MAX);
	} else {
		avl = VARG("vl");
		require_condition = EQ(VARL(RVV_CANDIDATE_VLMAX), rvv_vlmax(analysis->bits, VARG("vtype")));
	}
	return rvv_set_config(analysis, ri->operands[0].reg, avl, vtype, require_condition);
}

static RzILOpEffect *rvv_lift_config_immediate_avl(RzAnalysis *analysis, cs_insn *insn) {
	cs_riscv *ri = &insn->detail->riscv;
	return rvv_set_config(analysis, ri->operands[0].reg,
		UN(analysis->bits, ri->operands[1].imm & 0x1f),
		UN(analysis->bits, ri->operands[2].imm), NULL);
}

DEFINE_RVV_LIFTER(vsetvli, rvv_lift_config_register_avl(analysis, insn, false))
DEFINE_RVV_LIFTER(vsetivli, rvv_lift_config_immediate_avl(analysis, insn))
DEFINE_RVV_LIFTER(vsetvl, rvv_lift_config_register_avl(analysis, insn, true))
