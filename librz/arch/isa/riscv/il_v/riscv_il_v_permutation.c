// SPDX-FileCopyrightText: 2026 Mostafa Mahmoud <ubermenchun@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "riscv_il_v.h"
#include "riscv_il_v_base.h"
#include "riscv_il_core_loop.h"
#include "riscv_il_v_element_processor.h"

#include "analysis_private.h"
#include "capstone.h"
#include "../riscv_il_base.h"

#include <rz_il/rz_il_opbuilder_begin.h>

/*
 * Slides, vrgather and vcompress read (vcompress: write) one group at an index
 * other than the current element. That group is left out of the engine layout
 * and accessed per element from the globals; the other operands are streamed.
 * Only vslidedown/vslide1down may have vd == vs2, and they read index >= i:
 * vd's current page is still unmodified in the global and later pages are not
 * committed yet, so they read pre-instruction values.
 * Legality follows QEMU (trans_rvv.c.inc); rules on register numbers alone are
 * decided at lift time and give NOP().
 */

static const char *const RVV_PERMUTATION_VLMAX = "_rvv_permutation_vlmax";
static const char *const RVV_SLIDE_OFFSET = "_rvv_slide_offset";
static const char *const RVV_EI16_EEW = "_rvv_ei16_eew";
static const char *const RVV_COMPRESS_COUNT = "_rvv_compress_count";
static const char *const RVV_GROUP_INDEX = "_rvv_group_index";
static const char *const RVV_GROUP_PHYREG_OFFSET = "_rvv_group_phyreg_offset";
static const char *const RVV_GROUP_PHYREG = "_rvv_group_phyreg";
static const char *const RVV_GROUP_ELEMENT = "_rvv_group_element";

static bool rvv_regs_overlap(int a, int a_regs, int b, int b_regs) {
	return a < b + b_regs && b < a + a_regs;
}

static RzILOpBitVector *rvv_group_bit(const char *eew) {
	return MUL(VARL(RVV_GROUP_INDEX), rvv_elements_width(eew));
}

static RzILOpBitVector *rvv_group_bit_in_phyreg(const char *eew) {
	return LOGAND(rvv_group_bit(eew), rvv_elements_const(RVV_VLEN - 1));
}

/* RVV_GROUP_INDEX = index (RVV_VLEN wide, owned); RVV_GROUP_PHYREG = the
 * physical register of the EEW-wide group at base that holds that element. */
static RzILOpEffect *rvv_select_group_phyreg(RzAnalysis *analysis, int base, RzILOpBitVector *index, const char *eew) {
	return SEQ3(
		SETL(RVV_GROUP_INDEX, index),
		SETL(RVV_GROUP_PHYREG_OFFSET, UNSIGNED(analysis->bits, SHIFTR0(rvv_group_bit(eew), UN(32, 9)))),
		SETL(RVV_GROUP_PHYREG, rvv_select_physical_register(base, 8, RVV_GROUP_PHYREG_OFFSET, analysis->bits)));
}

/* RVV_GROUP_ELEMENT = element index of the group at base. The caller bounds the
 * index by VLMAX; past the group, the value is meaningless. */
static RzILOpEffect *rvv_read_group_element(RzAnalysis *analysis, int base, RzILOpBitVector *index, const char *eew) {
	return SEQ2(rvv_select_group_phyreg(analysis, base, index, eew),
		SETL(RVV_GROUP_ELEMENT, rvv_elements_extract(RVV_GROUP_PHYREG, rvv_group_bit_in_phyreg(eew), eew)));
}

/* The element read last, or 0 when its index is not below VLMAX. */
static RzILOpBitVector *rvv_group_element_or_zero(void) {
	return ITE(ULT(VARL(RVV_GROUP_INDEX), UNSIGNED(RVV_VLEN, VARL(RVV_PERMUTATION_VLMAX))),
		VARL(RVV_GROUP_ELEMENT), rvv_elements_const(0));
}

static RzILOpBitVector *rvv_current_index(void) {
	return UNSIGNED(RVV_VLEN, VARL(RVV_ELEM_INDEX));
}

static RzILOpEffect *rvv_set_vlmax(RzAnalysis *analysis) {
	return SETL(RVV_PERMUTATION_VLMAX, rvv_vlmax(analysis->bits, VARG("vtype")));
}

/* An unsigned x[rs1] or uimm5 operand, RVV_VLEN wide. */
static RzILOpBitVector *rvv_unsigned_scalar(RzAnalysis *analysis, cs_insn *insn, bool immediate) {
	cs_riscv_op *op = &insn->detail->riscv.operands[2];
	return immediate ? rvv_elements_const((ut64)op->imm & 0x1f)
			 : UNSIGNED(RVV_VLEN, riscv_il_get_reg(analysis->bits, op->reg));
}

/* If legal: setup, then for every active element of layout (a SEW-wide group
 * destination) where guard holds (if given), run prepare and deposit value into
 * vd[i]. All trees are owned; guard may be NULL. */
static RzILOpEffect *rvv_lift_permutation(RzAnalysis *analysis, const RvvOperandLayout *layout,
	RzILOpBool *legal, RzILOpEffect *setup, RzILOpBool *guard, RzILOpEffect *prepare, RzILOpBitVector *value) {
	RvvElementLocals destination = rvv_layout_element_locals(layout, RVV_OPERAND_DST);
	RzILOpEffect *update = SEQ2(prepare, SETL(RVV_DST_PHYREG, rvv_elements_deposit(RVV_DST_PHYREG, value, VARL(destination.bit_offset), destination.width)));
	if (guard) {
		update = BRANCH(guard, update, NOP());
	}
	return BRANCH(legal,
		SEQ2(setup, foreach_vec_element_lanewise(analysis, layout, RVV_LANEWISE_EFFECT_ONE_ELEMENT, update)),
		NOP());
}

/* vslide{up,down}.{vx,vi}, vslide1{up,down}.vx: vd, vs2, rs1/uimm5[, v0.t].
 *   up:   vd[i] = vs2[i - offset] for i >= offset; below offset undisturbed
 *   down: vd[i] = i + offset < VLMAX ? vs2[i + offset] : 0
 * offset is unsigned; slide1 uses offset 1 and inserts x[rs1] (sign-extended
 * to SEW) at vd[0] (up) or vd[vl - 1] (down) instead.
 * Legal (vext_check_slide): vd, vs2 aligned; masked: vd, vs2 != v0; up: vd != vs2. */
static RzILOpEffect *rvv_lift_slide(RzAnalysis *analysis, cs_insn *insn, bool up, bool slide1, bool immediate) {
	cs_riscv *ri = &insn->detail->riscv;
	int vd = rvv_vreg_index(ri->operands[0].reg);
	int vs2 = rvv_vreg_index(ri->operands[1].reg);
	if (vd < 0 || vs2 < 0) {
		return NULL;
	}
	bool masked = rvv_has_mask_operand(ri, 3);
	if ((masked && vs2 == 0) || (up && vd == vs2)) {
		return NOP();
	}
	RvvOperandLayout layout = { .destination_base = vd, .source1_base = -1, .source2_base = -1, .masked = masked };
	RvvOperandLayout legal_layout = layout;
	legal_layout.source1_base = vs2;

	RzILOpBitVector *index = up ? SUB(rvv_current_index(), VARL(RVV_SLIDE_OFFSET))
				    : ADD(rvv_current_index(), VARL(RVV_SLIDE_OFFSET));
	RzILOpBitVector *value = up ? VARL(RVV_GROUP_ELEMENT) : rvv_group_element_or_zero();
	RzILOpBool *guard = NULL;
	if (slide1) {
		/* The element read at the insertion point is discarded (up: the index wraps). */
		RzILOpBool *insert = up ? IS_ZERO(VARL(RVV_ELEM_INDEX))
					: EQ(VARL(RVV_ELEM_INDEX), SUB(VARG("vl"), UN(analysis->bits, 1)));
		value = ITE(insert, rvv_x_element_operand(analysis, insn, 2, RVV_EEW), value);
	} else if (up) {
		guard = UGE(rvv_current_index(), VARL(RVV_SLIDE_OFFSET));
	}
	RzILOpEffect *setup = SEQ2(
		SETL(RVV_SLIDE_OFFSET, slide1 ? rvv_elements_const(1) : rvv_unsigned_scalar(analysis, insn, immediate)),
		rvv_set_vlmax(analysis));
	return rvv_lift_permutation(analysis, &layout, rvv_layout_legal(&legal_layout, analysis->bits),
		setup, guard, rvv_read_group_element(analysis, vs2, index, RVV_EEW), value);
}

DEFINE_RVV_LIFTER(vslideup_vx, rvv_lift_slide(analysis, insn, true, false, false))
DEFINE_RVV_LIFTER(vslideup_vi, rvv_lift_slide(analysis, insn, true, false, true))
DEFINE_RVV_LIFTER(vslidedown_vx, rvv_lift_slide(analysis, insn, false, false, false))
DEFINE_RVV_LIFTER(vslidedown_vi, rvv_lift_slide(analysis, insn, false, false, true))
DEFINE_RVV_LIFTER(vslide1up_vx, rvv_lift_slide(analysis, insn, true, true, false))
DEFINE_RVV_LIFTER(vslide1down_vx, rvv_lift_slide(analysis, insn, false, true, false))

/* vrgather.{vv,vx,vi} vd, vs2, vs1/rs1/uimm5[, v0.t]:
 *   vd[i] = index < VLMAX ? vs2[index] : 0, index = vs1[i] or the unsigned scalar.
 * vs1 is streamed; vs2 is read at the index.
 * Legal (vrgather_vv_check, vrgather_vx_check): all aligned; vd != vs2, vs1
 * (same LMUL, so no other overlap); masked: no operand is v0. */
static RzILOpEffect *rvv_lift_vrgather(RzAnalysis *analysis, cs_insn *insn, bool vector_index, bool immediate) {
	cs_riscv *ri = &insn->detail->riscv;
	int vd = rvv_vreg_index(ri->operands[0].reg);
	int vs2 = rvv_vreg_index(ri->operands[1].reg);
	int vs1 = vector_index ? rvv_vreg_index(ri->operands[2].reg) : -1;
	if (vd < 0 || vs2 < 0 || (vector_index && vs1 < 0)) {
		return NULL;
	}
	bool masked = rvv_has_mask_operand(ri, 3);
	if (vd == vs2 || vd == vs1 || (masked && (vs2 == 0 || vs1 == 0))) {
		return NOP();
	}
	RvvOperandLayout layout = { .destination_base = vd, .source1_base = vs1, .source2_base = -1, .masked = masked };
	RvvOperandLayout legal_layout = layout;
	legal_layout.source2_base = vs2;
	RzILOpBitVector *index = vector_index ? rvv_binary_operand(RVV_SRC1_PHYREG)
					      : rvv_unsigned_scalar(analysis, insn, immediate);
	return rvv_lift_permutation(analysis, &layout, rvv_layout_legal(&legal_layout, analysis->bits),
		rvv_set_vlmax(analysis), NULL, rvv_read_group_element(analysis, vs2, index, RVV_EEW),
		rvv_group_element_or_zero());
}

/* Legal vtypes of vrgatherei16.vv (vrgatherei16_vv_check). vs1's EMUL =
 * 16 / SEW * LMUL depends on SEW too, so every (SEW, LMUL) pair is checked. */
static RzILOpBool *rvv_vrgatherei16_legal(int vd, int vs2, int vs1, ut32 xlen) {
	RzILOpBool *choices = NULL;
	for (int vsew = 0; vsew < 4; vsew++) {
		for (unsigned enc = 0; enc < 8; enc++) {
			RvvLmulExponent lmul = rvv_lmul_exp(enc);
			int emul = 1 - vsew + lmul.value;
			if (!lmul.valid || emul < -3 || emul > 3) {
				continue;
			}
			int regs = rvv_regs_for_exp(lmul.value);
			int index_regs = rvv_regs_for_exp(emul);
			bool ok = is_valid_base_for_group(vd, lmul.value) &&
				is_valid_base_for_group(vs2, lmul.value) &&
				is_valid_base_for_group(vs1, emul) &&
				!rvv_regs_overlap(vd, regs, vs1, index_regs) &&
				!rvv_regs_overlap(vd, regs, vs2, regs) &&
				/* vext_check_input_eew: sources of different EEWs may not overlap */
				(vsew == 1 || !rvv_regs_overlap(vs1, index_regs, vs2, regs));
			if (ok) {
				choices = rvv_or(choices, EQ(UNSIGNED(6, VARG("vtype")), UN(6, (vsew << 3) | enc)));
			}
		}
	}
	return AND(rvv_vtype_valid(xlen), choices ? choices : IL_FALSE);
}

/* vrgatherei16.vv vd, vs2, vs1[, v0.t]: vrgather.vv with 16-bit indices. vs1's
 * EEW is not SEW, so vs1 is read per element like vs2; only vd is streamed. */
static RzILOpEffect *rvv_lift_vrgatherei16_vv(RzAnalysis *analysis, cs_insn *insn) {
	cs_riscv *ri = &insn->detail->riscv;
	int vd = rvv_vreg_index(ri->operands[0].reg);
	int vs2 = rvv_vreg_index(ri->operands[1].reg);
	int vs1 = rvv_vreg_index(ri->operands[2].reg);
	if (vd < 0 || vs2 < 0 || vs1 < 0) {
		return NULL;
	}
	bool masked = rvv_has_mask_operand(ri, 3);
	if (vd == vs2 || vd == vs1 || (masked && (vd == 0 || vs2 == 0 || vs1 == 0))) {
		return NOP();
	}
	RvvOperandLayout layout = { .destination_base = vd, .source1_base = -1, .source2_base = -1, .masked = masked };
	RzILOpEffect *prepare = SEQ2(
		rvv_read_group_element(analysis, vs1, rvv_current_index(), RVV_EI16_EEW),
		rvv_read_group_element(analysis, vs2, VARL(RVV_GROUP_ELEMENT), RVV_EEW));
	return rvv_lift_permutation(analysis, &layout, rvv_vrgatherei16_legal(vd, vs2, vs1, analysis->bits),
		SEQ2(rvv_set_vlmax(analysis), SETL(RVV_EI16_EEW, UN(analysis->bits, 16))), NULL, prepare,
		rvv_group_element_or_zero());
}

DEFINE_RVV_LIFTER(vrgather_vv, rvv_lift_vrgather(analysis, insn, true, false))
DEFINE_RVV_LIFTER(vrgather_vx, rvv_lift_vrgather(analysis, insn, false, false))
DEFINE_RVV_LIFTER(vrgather_vi, rvv_lift_vrgather(analysis, insn, false, true))
DEFINE_RVV_LIFTER(vrgatherei16_vv, rvv_lift_vrgatherei16_vv(analysis, insn))

/* vcompress.vm vd, vs2, vs1: the elements of vs2 below vl whose bit in mask
 * register vs1 is set are packed into vd[0], vd[1], ...; the rest of vd is
 * undisturbed. Never masked. vs2 is streamed (destination kind NONE) and vd is
 * written at a running count, straight to the globals.
 * Legal (vcompress_vm_check): vd, vs2 aligned; vd != vs2; vd's group excludes
 * vs1; vstart == 0. */
static RzILOpEffect *rvv_lift_vcompress(RzAnalysis *analysis, cs_insn *insn) {
	cs_riscv *ri = &insn->detail->riscv;
	int vd = rvv_vreg_index(ri->operands[0].reg);
	int vs2 = rvv_vreg_index(ri->operands[1].reg);
	int vs1 = rvv_vreg_index(ri->operands[2].reg);
	if (vd < 0 || vs2 < 0 || vs1 < 0) {
		return NULL;
	}
	if (vd == vs2) {
		return NOP();
	}
	RvvOperandLayout legal_layout = { .destination_base = vd, .source1_base = vs2, .source2_base = -1 };
	RvvOperandLayout layout = legal_layout;
	layout.destination_base = -1;
	layout.destination_kind = RVV_DESTINATION_NONE;
	RzILOpBool *legal = AND(AND(rvv_layout_legal(&legal_layout, analysis->bits), IS_ZERO(VARG("vstart"))),
		rvv_group_excludes_register(vd, vs1));
	RzILOpEffect *write = SEQ4(
		rvv_select_group_phyreg(analysis, vd, UNSIGNED(RVV_VLEN, VARL(RVV_COMPRESS_COUNT)), RVV_EEW),
		SETL(RVV_GROUP_PHYREG, rvv_elements_deposit(RVV_GROUP_PHYREG, rvv_binary_operand(RVV_SRC1_PHYREG), rvv_group_bit_in_phyreg(RVV_EEW), RVV_EEW)),
		rvv_commit_physical_register(vd, 8, RVV_GROUP_PHYREG_OFFSET, RVV_GROUP_PHYREG, analysis->bits),
		riscv_il_increment_local(RVV_COMPRESS_COUNT, analysis->bits));
	RzILOpEffect *update = BRANCH(NON_ZERO(rvv_mask_bit(rvv_vreg_name(vs1))), write, NOP());
	return BRANCH(legal,
		SEQ2(SETL(RVV_COMPRESS_COUNT, UN(analysis->bits, 0)),
			foreach_vec_element_lanewise(analysis, &layout, RVV_LANEWISE_EFFECT_ONE_ELEMENT, update)),
		NOP());
}

DEFINE_RVV_LIFTER(vcompress_vm, rvv_lift_vcompress(analysis, insn))
