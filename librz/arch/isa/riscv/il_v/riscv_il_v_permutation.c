// SPDX-FileCopyrightText: 2026 Mostafa Mahmoud <ubermenchun@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "riscv_il_v.h"
#include "core/riscv_il_v_base.h"
#include "core/riscv_il_v_core_loop.h"
#include "core/riscv_il_v_element_processor.h"

#include "analysis_private.h"
#include "capstone.h"
#include "../riscv_il_base.h"

#include <rz_il/rz_il_opbuilder_begin.h>

/*
 * vrgather and vcompress read (vcompress: write) one group at an index other
 * than the current element. That group is left out of the engine layout and
 * accessed per element from the globals; the other operands are streamed.
 * Slides move the whole group at once and do not use the engine.
 * Legality follows QEMU (trans_rvv.c.inc); rules on register numbers alone are
 * decided at lift time and give NOP().
 */

static const char *const RVV_PERMUTATION_VLMAX = "_rvv_permutation_vlmax";
static const char *const RVV_EI16_EEW = "_rvv_ei16_eew";
static const char *const RVV_COMPRESS_COUNT = "_rvv_compress_count";
static const char *const RVV_GROUP_INDEX = "_rvv_group_index";
static const char *const RVV_GROUP_BIT = "_rvv_group_bit";
static const char *const RVV_GROUP_PHYREG_OFFSET = "_rvv_group_phyreg_offset";
static const char *const RVV_GROUP_PHYREG = "_rvv_group_phyreg";
static const char *const RVV_GROUP_ELEMENT = "_rvv_group_element";

static bool rvv_regs_overlap(int a, int a_regs, int b, int b_regs) {
	return a < b + b_regs && b < a + a_regs;
}

static RzILOpBitVector *rvv_group_bit_in_phyreg(void) {
	return LOGAND(VARL(RVV_GROUP_BIT), rvv_elements_const(RVV_VLEN - 1));
}

/* RVV_GROUP_INDEX = index (RVV_VLEN wide, owned); RVV_GROUP_BIT = its bit
 * offset in the EEW-wide group of at most max_regs registers at base;
 * RVV_GROUP_PHYREG = the physical register that holds that element. */
static RzILOpEffect *rvv_select_group_phyreg(RzAnalysis *analysis, int base, int max_regs, RzILOpBitVector *index, const char *eew) {
	return SEQ4(
		SETL(RVV_GROUP_INDEX, index),
		SETL(RVV_GROUP_BIT, MUL(VARL(RVV_GROUP_INDEX), rvv_elements_width(eew))),
		SETL(RVV_GROUP_PHYREG_OFFSET, UNSIGNED(analysis->bits, SHIFTR0(VARL(RVV_GROUP_BIT), UN(32, 9)))),
		SETL(RVV_GROUP_PHYREG, rvv_select_physical_register(base, max_regs, RVV_GROUP_PHYREG_OFFSET, analysis->bits)));
}

/* RVV_GROUP_ELEMENT = element index of the group at base. The caller bounds the
 * index by VLMAX; past the group, the value is meaningless. */
static RzILOpEffect *rvv_read_group_element(RzAnalysis *analysis, int base, int max_regs, RzILOpBitVector *index, const char *eew) {
	return SEQ2(rvv_select_group_phyreg(analysis, base, max_regs, index, eew),
		SETL(RVV_GROUP_ELEMENT, rvv_elements_extract(VARL(RVV_GROUP_PHYREG), rvv_group_bit_in_phyreg(), rvv_elements_mask(eew))));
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

/* ---------------------------------- slides ----------------------------------- */

/* SEW, XLEN wide. */
static const char *const RVV_SLIDE_SEW = "_rvv_slide_sew";
/* The distance slid, in elements. */
static const char *const RVV_SLIDE_OFFSET = "_rvv_slide_offset";
/* The first element that may be written. */
static const char *const RVV_SLIDE_START = "_rvv_slide_start";
/* The bit just past the last element that may be written, vl * SEW. */
static const char *const RVV_SLIDE_END_BIT = "_rvv_slide_end_bit";
/* The source group after the slide. */
static const char *const RVV_SLIDE_MOVED = "_rvv_slide_moved";
/* The destination group, before and after the slide. */
static const char *const RVV_SLIDE_DST = "_rvv_slide_dst";
/* All bits of the elements to write. */
static const char *const RVV_SLIDE_ACTIVE = "_rvv_slide_active";
/* The state of rvv_spread_active_bits(). */
static const char *const RVV_SPREAD_RUN = "_rvv_spread_run";
static const char *const RVV_SPREAD_STRIDE = "_rvv_spread_stride";
static const char *const RVV_SPREAD_MASK = "_rvv_spread_mask";

/* The registers of a group as one bitvector, element 0 at bit 0. */
static RzILOpBitVector *rvv_join_group(int base, unsigned regs) {
	if (regs == 1) {
		return VARG(rvv_vreg_name(base));
	}
	return APPEND(rvv_join_group(base + regs / 2, regs / 2), rvv_join_group(base, regs / 2));
}

/* The low count bits set; count is owned and may have any width. */
static RzILOpBitVector *rvv_low_bits(ut32 bits, RzILOpBitVector *count, ut32 xlen) {
	return SHIFTR0(rz_il_all_ones(bits), SUB(UN(xlen, bits), count));
}

static RzILOpBitVector *rvv_slide_bits(RzILOpBitVector *elements) {
	return MUL(elements, VARL(RVV_SLIDE_SEW));
}

/**
 * Turns bit i of RVV_SLIDE_ACTIVE into all SEW bits of element i, by halving
 * runs of adjacent bits: at every step the upper half of each run moves up to
 * where its elements belong. For 8 elements of 4 bits:
 *
 *   run 8:                          hgfedcba
 *   run 4:          hgfe            dcba
 *   run 2:  hg      fe      dc      ba
 *   run 1: h   g   f   e   d   c   b   a
 *
 * run = bits / SEW; stride = bits; mask = low run bits;
 * while (run > 1) {
 *     run /= 2; stride /= 2;
 *     mask &= mask >> run;    <-- the lower half of every run
 *     mask |= mask << stride; <-- and where the upper halves go
 *     active = (active | active << (stride - run)) & mask;
 * }
 * active = (active << SEW) - active; <-- fill each element from its lowest bit
 */
static RzILOpEffect *rvv_spread_active_bits(ut32 bits, ut32 xlen) {
	RzILOpEffect *step = SEQ5(
		SETL(RVV_SPREAD_RUN, SHIFTR0(VARL(RVV_SPREAD_RUN), UN(32, 1))),
		SETL(RVV_SPREAD_STRIDE, SHIFTR0(VARL(RVV_SPREAD_STRIDE), UN(32, 1))),
		SETL(RVV_SPREAD_MASK, LOGAND(VARL(RVV_SPREAD_MASK), SHIFTR0(VARL(RVV_SPREAD_MASK), VARL(RVV_SPREAD_RUN)))),
		SETL(RVV_SPREAD_MASK, LOGOR(VARL(RVV_SPREAD_MASK), SHIFTL0(VARL(RVV_SPREAD_MASK), VARL(RVV_SPREAD_STRIDE)))),
		SETL(RVV_SLIDE_ACTIVE,
			LOGAND(LOGOR(VARL(RVV_SLIDE_ACTIVE),
				       SHIFTL0(VARL(RVV_SLIDE_ACTIVE), SUB(VARL(RVV_SPREAD_STRIDE), VARL(RVV_SPREAD_RUN)))),
				VARL(RVV_SPREAD_MASK))));
	return SEQ5(
		SETL(RVV_SPREAD_RUN, DIV(UN(xlen, bits), VARL(RVV_SLIDE_SEW))),
		SETL(RVV_SPREAD_STRIDE, UN(xlen, bits)),
		SETL(RVV_SPREAD_MASK, rvv_low_bits(bits, VARL(RVV_SPREAD_RUN), xlen)),
		REPEAT(UGT(VARL(RVV_SPREAD_RUN), UN(xlen, 1)), step),
		SETL(RVV_SLIDE_ACTIVE,
			SUB(SHIFTL0(VARL(RVV_SLIDE_ACTIVE), VARL(RVV_SLIDE_SEW)), VARL(RVV_SLIDE_ACTIVE))));
}

/* RVV_SLIDE_ACTIVE = the bits of the elements in [start, vl), without the
 * masked-off ones. start < vl <= VLMAX. */
static RzILOpEffect *rvv_set_slide_active(ut32 bits, bool masked, ut32 xlen) {
	if (!masked) {
		return SETL(RVV_SLIDE_ACTIVE,
			rz_il_bit_range(UNSIGNED(bits, rvv_slide_bits(VARL(RVV_SLIDE_START))),
				UNSIGNED(bits, VARL(RVV_SLIDE_END_BIT)), bits));
	}
	RzILOpBitVector *body = rz_il_bit_range(UNSIGNED(RVV_VLEN, VARL(RVV_SLIDE_START)),
		UNSIGNED(RVV_VLEN, VARG("vl")), RVV_VLEN);
	return SEQ2(SETL(RVV_SLIDE_ACTIVE, UNSIGNED(bits, LOGAND(VARG("v0"), body))),
		rvv_spread_active_bits(bits, xlen));
}

/* Write the active elements of RVV_SLIDE_MOVED to every register of vd's group
 * that vl reaches. */
static RzILOpEffect *rvv_write_slide_destination(int vd, unsigned regs, ut32 xlen) {
	RzILOpEffect *result = SEQ2(
		SETL(RVV_SLIDE_DST, rvv_join_group(vd, regs)),
		SETL(RVV_SLIDE_DST, LOGXOR(VARL(RVV_SLIDE_DST), LOGAND(LOGXOR(VARL(RVV_SLIDE_DST), VARL(RVV_SLIDE_MOVED)), VARL(RVV_SLIDE_ACTIVE)))));
	for (unsigned i = 0; i < regs; i++) {
		RzILOpEffect *write = SETG(rvv_vreg_name(vd + i),
			UNSIGNED(RVV_VLEN, SHIFTR0(VARL(RVV_SLIDE_DST), UN(32, i * RVV_VLEN))));
		result = SEQ2(result, i ? BRANCH(ULT(UN(xlen, i * RVV_VLEN), VARL(RVV_SLIDE_END_BIT)), write, NOP()) : write);
	}
	return result;
}

/* vslide{up,down}.{vx,vi}, vslide1{up,down}.vx: vd, vs2, rs1/uimm5[, v0.t].
 *   up:   vd[i] = vs2[i - offset] for i >= offset; below offset undisturbed
 *   down: vd[i] = i + offset < VLMAX ? vs2[i + offset] : 0
 * offset is unsigned; slide1 uses offset 1 and inserts x[rs1] (sign-extended
 * to SEW) at vd[0] (up) or vd[vl - 1] (down) instead.
 *
 * There is no loop over the elements: vs2's group is joined into one bitvector
 * and shifted by offset * SEW bits. As many registers are joined as the largest
 * LMUL the operands allow; under a shorter one, the registers past the group
 * only reach elements past vl (up) or are cleared first (down). vs2 is read
 * before vd is written, so vd == vs2 needs no care.
 * Legal (vext_check_slide): vd, vs2 aligned; masked: vd, vs2 != v0; up: vd != vs2. */
static RzILOpEffect *rvv_lift_slide(RzAnalysis *analysis, cs_insn *insn, bool up, bool slide1, bool immediate) {
	cs_riscv *ri = &insn->detail->riscv;
	const ut32 xlen = analysis->bits;
	int vd = rvv_vreg_index(ri->operands[0].reg);
	int vs2 = rvv_vreg_index(ri->operands[1].reg);
	if (vd < 0 || vs2 < 0) {
		return NULL;
	}
	bool masked = rvv_has_mask_operand(ri, 3);
	if ((masked && vs2 == 0) || (up && vd == vs2)) {
		return NOP();
	}
	RvvOperandLayout layout = { .destination_base = vd, .source1_base = vs2, .source2_base = -1, .masked = masked };
	RvvLmulRange lmul_range = rvv_layout_lmul_range(&layout);
	if (rvv_lmul_range_is_empty(lmul_range)) {
		return NOP();
	}
	const unsigned regs = rvv_regs_for_exp(lmul_range.max_exp);
	const ut32 bits = regs * RVV_VLEN;

	/* the distance, for the slides by more than one element */
	RzILOpEffect *prepare = NOP();
	RzILOpBitVector *start = VARG("vstart");
	RzILOpBitVector *moved = rvv_join_group(vs2, regs);
	if (slide1) {
		RzILOpBitVector *scalar = UNSIGNED(bits,
			LOGAND(SIGNED(64, riscv_il_get_reg(xlen, ri->operands[2].reg)),
				rvv_low_bits(64, VARL(RVV_SLIDE_SEW), xlen)));
		if (!up) {
			/* clear what would slide into vd[vl - 1] and put the scalar there */
			moved = LOGAND(moved, rvv_low_bits(bits, VARL(RVV_SLIDE_END_BIT), xlen));
			scalar = SHIFTL0(scalar, SUB(VARL(RVV_SLIDE_END_BIT), VARL(RVV_SLIDE_SEW)));
		}
		moved = up ? SHIFTL0(moved, VARL(RVV_SLIDE_SEW)) : SHIFTR0(moved, VARL(RVV_SLIDE_SEW));
		moved = LOGOR(moved, scalar);
	} else {
		RzILOpBitVector *offset = immediate ? UN(xlen, (ut64)ri->operands[2].imm & 0x1f)
						    : riscv_il_get_reg(xlen, ri->operands[2].reg);
		prepare = SETL(RVV_SLIDE_OFFSET, offset);
		if (up) {
			start = ITE(ULT(VARG("vstart"), VARL(RVV_SLIDE_OFFSET)), VARL(RVV_SLIDE_OFFSET), start);
			moved = SHIFTL0(moved, rvv_slide_bits(VARL(RVV_SLIDE_OFFSET)));
		} else {
			/* an offset past VLMAX slides everything out; clamp it so that the product cannot wrap */
			RzILOpBitVector *clamped = ITE(ULT(VARL(RVV_SLIDE_OFFSET), VARL(RVV_PERMUTATION_VLMAX)),
				VARL(RVV_SLIDE_OFFSET), VARL(RVV_PERMUTATION_VLMAX));
			prepare = SEQ2(rvv_set_vlmax(analysis), prepare);
			moved = LOGAND(moved, rvv_low_bits(bits, rvv_slide_bits(VARL(RVV_PERMUTATION_VLMAX)), xlen));
			moved = SHIFTR0(moved, rvv_slide_bits(clamped));
		}
	}
	RzILOpEffect *slide = SEQ4(
		SETL(RVV_SLIDE_END_BIT, rvv_slide_bits(VARG("vl"))),
		SETL(RVV_SLIDE_MOVED, moved),
		rvv_set_slide_active(bits, masked, xlen),
		rvv_write_slide_destination(vd, regs, xlen));
	/* From here on start < vl <= VLMAX, so no element index times SEW can wrap. */
	RzILOpEffect *body = SEQN(5,
		SETL(RVV_SLIDE_SEW, rvv_sew_xlen(xlen)),
		prepare,
		SETL(RVV_SLIDE_START, start),
		BRANCH(ULT(VARL(RVV_SLIDE_START), VARG("vl")), slide, NOP()),
		rvv_reset_vstart(xlen));
	return BRANCH(rvv_layout_legal(&layout, lmul_range, xlen), body, NOP());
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
	RvvLmulRange lmul_range = rvv_layout_lmul_range(&legal_layout);
	if (rvv_lmul_range_is_empty(lmul_range)) {
		return NOP();
	}
	RzILOpBitVector *index = vector_index ? rvv_binary_operand(RVV_SRC1_PHYREG)
					      : rvv_unsigned_scalar(analysis, insn, immediate);
	RvvILCallback callback = {
		.pre_loop = rvv_set_vlmax(analysis),
		.pre_element = rvv_read_group_element(analysis, vs2, rvv_regs_for_exp(lmul_range.max_exp), index, RVV_EEW),
		.value = rvv_group_element_or_zero(),
	};
	return BRANCH(rvv_layout_legal(&legal_layout, lmul_range, analysis->bits),
		foreach_vec_element_lanewise(analysis, &layout, lmul_range, RVV_LANEWISE_EFFECT_ONE_ELEMENT, &callback),
		NOP());
}

/* Legal vtypes of vrgatherei16.vv (vrgatherei16_vv_check). vs1's EMUL =
 * 16 / SEW * LMUL depends on SEW too, so every (SEW, LMUL) pair is checked.
 * lmul_range and max_index_emul_exp receive the LMULs and the largest EMUL of
 * vs1 that are legal under any SEW. */
static RzILOpBool *rvv_vrgatherei16_legal(int vd, int vs2, int vs1, ut32 xlen,
	RvvLmulRange *lmul_range, int *max_index_emul_exp) {
	RzILOpBool *choices = NULL;
	*lmul_range = (RvvLmulRange){ .min_exp = RVV_LMUL_EXP_MAX, .max_exp = RVV_LMUL_EXP_MIN };
	*max_index_emul_exp = RVV_LMUL_EXP_MIN;
	for (int vsew = 0; vsew < 4; vsew++) {
		for (unsigned enc = 0; enc < 8; enc++) {
			RvvLmulExponent lmul = rvv_lmul_exp(enc);
			int emul = 1 - vsew + lmul.value;
			if (!lmul.valid || emul < RVV_LMUL_EXP_MIN || emul > RVV_LMUL_EXP_MAX) {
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
				lmul_range->min_exp = RZ_MIN(lmul_range->min_exp, lmul.value);
				lmul_range->max_exp = RZ_MAX(lmul_range->max_exp, lmul.value);
				*max_index_emul_exp = RZ_MAX(*max_index_emul_exp, emul);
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
	RvvLmulRange lmul_range;
	int max_index_emul_exp;
	RzILOpBool *legal = rvv_vrgatherei16_legal(vd, vs2, vs1, analysis->bits, &lmul_range, &max_index_emul_exp);
	RvvILCallback callback = {
		.pre_loop = SEQ2(rvv_set_vlmax(analysis), rvv_set_element_width(RVV_EI16_EEW, UN(analysis->bits, 16))),
		.pre_element = SEQ2(
			rvv_read_group_element(analysis, vs1, rvv_regs_for_exp(max_index_emul_exp), rvv_current_index(), RVV_EI16_EEW),
			rvv_read_group_element(analysis, vs2, rvv_regs_for_exp(lmul_range.max_exp), VARL(RVV_GROUP_ELEMENT), RVV_EEW)),
		.value = rvv_group_element_or_zero(),
	};
	return BRANCH(legal,
		foreach_vec_element_lanewise(analysis, &layout, lmul_range, RVV_LANEWISE_EFFECT_ONE_ELEMENT, &callback),
		NOP());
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
	RvvLmulRange lmul_range = rvv_layout_lmul_range(&legal_layout);
	int max_regs = rvv_regs_for_exp(lmul_range.max_exp);
	RzILOpBool *legal = AND(AND(rvv_layout_legal(&legal_layout, lmul_range, analysis->bits), IS_ZERO(VARG("vstart"))),
		rvv_group_excludes_register(vd, vs1));
	RzILOpEffect *write = SEQ4(
		rvv_select_group_phyreg(analysis, vd, max_regs, UNSIGNED(RVV_VLEN, VARL(RVV_COMPRESS_COUNT)), RVV_EEW),
		SETL(RVV_GROUP_PHYREG, rvv_elements_deposit(VARL(RVV_GROUP_PHYREG), rvv_binary_operand(RVV_SRC1_PHYREG), rvv_group_bit_in_phyreg(), rvv_elements_mask(RVV_EEW))),
		rvv_commit_physical_register(vd, max_regs, RVV_GROUP_PHYREG_OFFSET, RVV_GROUP_PHYREG, analysis->bits),
		riscv_il_increment_local(RVV_COMPRESS_COUNT, analysis->bits));
	RvvILCallback callback = {
		.pre_loop = SETL(RVV_COMPRESS_COUNT, UN(analysis->bits, 0)),
		.effect = BRANCH(NON_ZERO(rvv_mask_bit(rvv_vreg_name(vs1))), write, NOP()),
	};
	return BRANCH(legal,
		foreach_vec_element_lanewise(analysis, &layout, lmul_range, RVV_LANEWISE_EFFECT_ONE_ELEMENT, &callback),
		NOP());
}

DEFINE_RVV_LIFTER(vcompress_vm, rvv_lift_vcompress(analysis, insn))
