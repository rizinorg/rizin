// SPDX-FileCopyrightText: 2026 Mostafa Mahmoud <ubermenchun@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "riscv_il_v.h"
#include "core/riscv_il_v_base.h"

#include "analysis_private.h"
#include "capstone.h"
#include "../riscv_il_base.h"

#include <rz_il/rz_il_opbuilder_begin.h>

static const char *const RVV_CANDIDATE_VLMAX = "_rvv_candidate_vlmax";

/* vl and vtype are owned. */
static RzILOpEffect *rvv_write_config(uint32_t rd, RzILOpBitVector *vl, RzILOpBitVector *vtype) {
	return SEQ3(riscv_il_set_reg(rd, DUP(vl)), SETG("vl", vl), SETG("vtype", vtype));
}

/* An unsupported vtype sets vill and clears vl. */
static RzILOpEffect *rvv_reject_config(ut32 xlen, uint32_t rd) {
	return rvv_write_config(rd, UN(xlen, 0), UN(xlen, 1ULL << (xlen - 1)));
}

/* For a vtype known only at run time. */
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
	return SEQ3(
		SETL(RVV_CANDIDATE_VLMAX, rvv_vlmax(analysis->bits, DUP(vtype))),
		BRANCH(legal,
			rvv_write_config(rd, vl, vtype),
			rvv_reject_config(analysis->bits, rd)),
		rvv_reset_vstart(analysis->bits));
}

/* VLMAX under a vtype known at lift time, or 0 if that vtype is unsupported. */
static ut64 rvv_constant_vlmax(ut64 vtype) {
	unsigned sewlog = (vtype >> 3) & 7;
	RvvLmulExponent lmul = rvv_lmul_exp(vtype & 7);
	if (vtype >> 8 || sewlog > 3 || !lmul.valid || (int)sewlog > lmul.value + 3) {
		return 0;
	}
	/* LMUL * VLEN / SEW */
	int shift = lmul.value - (int)sewlog;
	return shift >= 0 ? (RVV_VLEN / 8) << shift : (RVV_VLEN / 8) >> -shift;
}

/* min(avl, vlmax). avl is owned. */
static RzILOpBitVector *rvv_clamp_avl(ut32 xlen, RzILOpBitVector *avl, ut64 vlmax) {
	return ITE(ULE(DUP(avl), UN(xlen, vlmax)), avl, UN(xlen, vlmax));
}

/* The vtype is an immediate, so its legality and VLMAX are settled at lift time. */
static RzILOpEffect *rvv_lift_vsetvli(RzAnalysis *analysis, cs_insn *insn) {
	cs_riscv *ri = &insn->detail->riscv;
	ut32 xlen = analysis->bits;
	uint32_t rd = ri->operands[0].reg;
	uint32_t rs1 = ri->operands[1].reg;
	ut64 vtype = ri->operands[2].imm;
	ut64 vlmax = rvv_constant_vlmax(vtype);
	RzILOpEffect *configure;
	if (!vlmax) {
		configure = rvv_reject_config(xlen, rd);
	} else if (rs1 != RISCV_REG_X0) {
		configure = rvv_write_config(rd, rvv_clamp_avl(xlen, riscv_il_get_reg(xlen, rs1), vlmax), UN(xlen, vtype));
	} else if (rd != RISCV_REG_X0) {
		configure = rvv_write_config(rd, UN(xlen, vlmax), UN(xlen, vtype));
	} else {
		/* vl is kept, which is legal only if VLMAX does not change */
		configure = BRANCH(EQ(UN(xlen, vlmax), rvv_vlmax(xlen, VARG("vtype"))),
			rvv_write_config(rd, rvv_clamp_avl(xlen, VARG("vl"), vlmax), UN(xlen, vtype)),
			rvv_reject_config(xlen, rd));
	}
	return SEQ2(configure, rvv_reset_vstart(xlen));
}

static RzILOpEffect *rvv_lift_vsetivli(RzAnalysis *analysis, cs_insn *insn) {
	cs_riscv *ri = &insn->detail->riscv;
	ut32 xlen = analysis->bits;
	uint32_t rd = ri->operands[0].reg;
	ut64 avl = ri->operands[1].imm & 0x1f;
	ut64 vtype = ri->operands[2].imm;
	ut64 vlmax = rvv_constant_vlmax(vtype);
	RzILOpEffect *configure = vlmax
		? rvv_write_config(rd, UN(xlen, RZ_MIN(avl, vlmax)), UN(xlen, vtype))
		: rvv_reject_config(xlen, rd);
	return SEQ2(configure, rvv_reset_vstart(xlen));
}

static RzILOpEffect *rvv_lift_vsetvl(RzAnalysis *analysis, cs_insn *insn) {
	cs_riscv *ri = &insn->detail->riscv;
	bool rd_is_zero = ri->operands[0].reg == RISCV_REG_X0;
	bool rs1_is_zero = ri->operands[1].reg == RISCV_REG_X0;
	RzILOpBitVector *vtype = riscv_il_get_reg(analysis->bits, ri->operands[2].reg);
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

DEFINE_RVV_LIFTER(vsetvli, rvv_lift_vsetvli(analysis, insn))
DEFINE_RVV_LIFTER(vsetivli, rvv_lift_vsetivli(analysis, insn))
DEFINE_RVV_LIFTER(vsetvl, rvv_lift_vsetvl(analysis, insn))
