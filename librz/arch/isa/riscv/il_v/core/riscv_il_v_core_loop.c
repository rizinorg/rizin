// SPDX-FileCopyrightText: 2026 Mostafa Mahmoud <ubermenchun@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "riscv_il_v_core_loop.h"
#include "riscv_il_v_element_processor.h"

#include "analysis_private.h"
#include "../../riscv_il_base.h"

#include <rz_il/rz_il_opbuilder_begin.h>

/* One element width of the loop: its shift relative to SEW and the locals that
 * track its current physical register. */
typedef struct {
	int eew_shift;
	const char *eew;
	const char *bit_offset;
	const char *phyreg_offset_in_group;
} RvvLoopWidth;

/* One paged operand of the loop: its lowest register (negative if there is no
 * such operand) and the scratchpad that holds its current register. */
typedef struct {
	RvvOperandRole role;
	int base;
	const char *phyreg;
} RvvLoopOperand;

/**
 * \file
 * Builder of the IL lanewise loop, which walks the active elements of
 * a vector instruction and runs a `lanewise_effect` supplied by the
 * instruction-specific caller. Register groups are paged: one physical vector
 * register of every operand at a time moves through the scratch locals.
 *
 * See foreach_vec_element_lanewise() for the shape of the loop.
 */

static RzILOpEffect *rvv_build_lanewise_effect(const RvvOperandLayout *layout, const RvvILCallback *callback);

// ------------------------------- Loop State ------------------------------
/*
 * The examples below are linked. They use RVV_VLEN = 512, a current logical
 * element index of 34, vl = 47, equal EEW = 32, small EEW = 16, and large
 * EEW = 32.
 */

/**
 * IL cursor identifying the current logical vector element.
 * Example: execution starts at vstart = 34, so _rvv_elem_index = 34.
 */
const char *const RVV_ELEM_INDEX = "_rvv_elem_index";

/**
 * Element width, in bits, used by the equal-EEW loop.
 * Example: SEW = 32 gives _rvv_eew = 32.
 */
const char *const RVV_EEW = "_rvv_eew";

/**
 * Zero-based offset of the current equal-EEW physical register within its register group.
 * Example: _rvv_elem_index * _rvv_eew / RVV_VLEN = 34 * 32 / 512 gives
 * _rvv_phyreg_offset_in_group = 2.
 */
static const char *const RVV_PHYREG_OFFSET_IN_GROUP = "_rvv_phyreg_offset_in_group";

/**
 * Bit offset of the current element within the equal-EEW physical-register scratchpad.
 * Example: (34 * 32) % 512 gives _rvv_eew_bit_offset = 64.
 */
const char *const RVV_EEW_BIT_OFFSET = "_rvv_eew_bit_offset";

/**
 * Smaller element width, in bits, used by the small-and-large-EEW loop.
 * Example: the smaller-width side uses _rvv_small_eew = 16.
 */
const char *const RVV_SMALL_EEW = "_rvv_small_eew";

/**
 * Zero-based offset of the current small-EEW physical register within its register group.
 * Example: _rvv_elem_index * _rvv_small_eew / RVV_VLEN = 34 * 16 / 512 gives
 * _rvv_small_eew_phyreg_offset_in_group = 1.
 */
static const char *const RVV_SMALL_EEW_PHYREG_OFFSET_IN_GROUP = "_rvv_small_eew_phyreg_offset_in_group";

/**
 * Bit offset of the current element within the small-EEW physical-register scratchpad.
 * Example: (34 * 16) % 512 gives _rvv_small_eew_bit_offset = 32.
 */
const char *const RVV_SMALL_EEW_BIT_OFFSET = "_rvv_small_eew_bit_offset";

/**
 * Larger element width, in bits, used by the small-and-large-EEW loop.
 * Example: the larger-width side uses _rvv_large_eew = 32.
 */
const char *const RVV_LARGE_EEW = "_rvv_large_eew";

/**
 * Zero-based offset of the current large-EEW physical register within its register group.
 * Example: _rvv_elem_index * _rvv_large_eew / RVV_VLEN = 34 * 32 / 512 gives
 * _rvv_large_eew_phyreg_offset_in_group = 2.
 */
static const char *const RVV_LARGE_EEW_PHYREG_OFFSET_IN_GROUP = "_rvv_large_eew_phyreg_offset_in_group";

/**
 * Bit offset of the current element within the large-EEW physical-register scratchpad.
 * Example: (34 * 32) % 512 gives _rvv_large_eew_bit_offset = 64.
 */
const char *const RVV_LARGE_EEW_BIT_OFFSET = "_rvv_large_eew_bit_offset";

/**
 * Bit offset just past the last element that a full-physical-register effect processes
 * in the current register. The first one is at the bit offset of the element width.
 * Example: min(64 + (47 - 34) * 32, 512) gives _rvv_effect_end_bit = 480.
 */
const char *const RVV_EFFECT_END_BIT = "_rvv_effect_end_bit";

/**
 * VLEN-bit scratchpad containing the selected physical register for source operand 1.
 * Example: source1_base = v8 plus _rvv_phyreg_offset_in_group = 2 selects v10, so
 * _rvv_src1_phyreg contains the 512-bit value of v10.
 */
const char *const RVV_SRC1_PHYREG = "_rvv_src1_phyreg";

/**
 * VLEN-bit scratchpad containing the selected physical register for source operand 2.
 * Example: source2_base = v16 plus _rvv_phyreg_offset_in_group = 2 selects v18, so
 * _rvv_src2_phyreg contains the 512-bit value of v18.
 */
const char *const RVV_SRC2_PHYREG = "_rvv_src2_phyreg";

/**
 * VLEN-bit scratchpad containing and accumulating the selected destination physical register.
 * Example: destination_base = v24 plus _rvv_phyreg_offset_in_group = 2 selects v26, so
 * _rvv_dst_phyreg initially contains the 512-bit value of v26.
 */
const char *const RVV_DST_PHYREG = "_rvv_dst_phyreg";
// ------------------------------------ End Loop State ------------------------------------

/* Bit _rvv_elem_index of the mask register named mask_register, as a
 * VLEN-wide 0/1. A mask register holds VLEN >= VLMAX bits, so it is read
 * straight from the global, never paged. */
RzILOpBitVector *rvv_mask_bit(const char *mask_register) {
	return rvv_elements_extract(VARG(mask_register), VARL(RVV_ELEM_INDEX), rvv_elements_const(1));
}

static RzILOpEffect *rvv_mask_one_element_effect(bool masked, RzILOpEffect *lanewise_effect) {
	if (!masked) {
		return lanewise_effect;
	}
	return BRANCH(NON_ZERO(rvv_mask_bit("v0")), lanewise_effect, NOP());
}

/* _rvv_elem_index < vl, without the equality test that ULT() adds. */
static RzILOpBool *rvv_elements_left(void) {
	return INV(ULE(VARG("vl"), VARL(RVV_ELEM_INDEX)));
}

/* Run lanewise_effect once for all the elements left in the current register of
 * width, then move the cursor to the first element of the next register. */
static RzILOpEffect *rvv_full_phyreg_step(const RvvLoopWidth *width, RzILOpEffect *lanewise_effect, ut32 xlen) {
	RzILOpBitVector *bits_left = MUL(SUB(VARG("vl"), VARL(RVV_ELEM_INDEX)), VARL(width->eew));
	RzILOpBitVector *phyreg_bits_left = SUB(UN(xlen, RVV_VLEN), UNSIGNED(xlen, VARL(width->bit_offset)));
	return SEQ4(
		SETL(RVV_EFFECT_END_BIT, ADD(VARL(width->bit_offset), UNSIGNED(RVV_VLEN, bits_left))),
		SETL(RVV_EFFECT_END_BIT, ITE(ULE(VARL(RVV_EFFECT_END_BIT), UN(RVV_VLEN, RVV_VLEN)), VARL(RVV_EFFECT_END_BIT), UN(RVV_VLEN, RVV_VLEN))),
		lanewise_effect,
		SETL(RVV_ELEM_INDEX, ADD(VARL(RVV_ELEM_INDEX), DIV(phyreg_bits_left, VARL(width->eew)))));
}

/**
 * Builds the whole lanewise loop. Conditions in [[double brackets]] are resolved
 * once while the IL tree is built and never become runtime branches; everything
 * else is executed by the IL. "Each width" is _rvv_eew if all operands have
 * elements of the same width, else both _rvv_small_eew and _rvv_large_eew.
 *
 * _rvv_elem_index = vstart;
 * each width: _rvv_eew = SEW << eew_shift; (with its lane mask and sign bit)
 * callback->pre_loop; <-- exactly once
 * [[if an operand can span several registers]] while (_rvv_elem_index < vl) {
 *     each width: _rvv_phyreg_offset_in_group = _rvv_elem_index * _rvv_eew / VLEN;
 *                 _rvv_eew_bit_offset = _rvv_elem_index * _rvv_eew % VLEN;
 *     each operand: _rvv_*_phyreg = select(base, _rvv_phyreg_offset_in_group);
 *     while (_rvv_elem_index < vl && _rvv_eew_bit_offset < VLEN) {
 *         [[if (masked)]] if ((v0 >> _rvv_elem_index) & 1)
 *             lanewise_effect;
 *         _rvv_elem_index++;
 *         each width: _rvv_eew_bit_offset += _rvv_eew;
 *     }
 *     commit(destination_base, _rvv_phyreg_offset_in_group, _rvv_dst_phyreg);
 * }
 * vstart = 0;
 *
 * - The wider width runs out of its register first, so it ends the inner loop.
 *   The narrower one is then loaded again even if it is still in the same
 *   register, which costs a little at run time but needs no bookkeeping.
 * - RVV_LANEWISE_EFFECT_FULL_PHYREG: rvv_full_phyreg_step() replaces the inner
 *   loop, and the outer loop is always there.
 * - RVV_DESTINATION_MASK: vd holds bit i for element i. VLEN >= VLMAX, so it is
 *   loaded once before the loop and written back once after it, never paged. The
 *   sources and v0 are thus read from their pre-instruction values throughout.
 * - RVV_DESTINATION_NONE: only the sources are paged. The effect accumulates into
 *   locals and the caller writes vd itself after this tree (reductions).
 *
 * lmul_range must not be empty, and the caller must check at run time that LMUL
 * is in it: the loop only considers the registers that its largest LMUL reaches.
 */
RzILOpEffect *foreach_vec_element_lanewise(RzAnalysis *analysis,
	const RvvOperandLayout *layout, RvvLmulRange lmul_range,
	RvvLanewiseEffectSize effect_size, const RvvILCallback *callback) {
	const ut32 xlen = analysis->bits;
	const int small_shift = rvv_layout_min_shift(layout), large_shift = rvv_layout_max_shift(layout);
	const RvvLoopWidth equal = { small_shift, RVV_EEW, RVV_EEW_BIT_OFFSET, RVV_PHYREG_OFFSET_IN_GROUP };
	const RvvLoopWidth small = { small_shift, RVV_SMALL_EEW, RVV_SMALL_EEW_BIT_OFFSET, RVV_SMALL_EEW_PHYREG_OFFSET_IN_GROUP };
	const RvvLoopWidth large = { large_shift, RVV_LARGE_EEW, RVV_LARGE_EEW_BIT_OFFSET, RVV_LARGE_EEW_PHYREG_OFFSET_IN_GROUP };
	const int widths_count = small_shift == large_shift ? 1 : 2;
	const RvvLoopWidth widths[] = { widths_count == 1 ? equal : small, large };
	const RvvLoopWidth *widest = &widths[widths_count - 1];
	const RvvLoopOperand operands[] = {
		{ RVV_OPERAND_SRC1, layout->source1_base, RVV_SRC1_PHYREG },
		{ RVV_OPERAND_SRC2, layout->source2_base, RVV_SRC2_PHYREG },
		{ RVV_OPERAND_DST, layout->destination_kind == RVV_DESTINATION_GROUP ? layout->destination_base : -1, RVV_DST_PHYREG },
	};
	const bool full_phyreg = effect_size == RVV_LANEWISE_EFFECT_FULL_PHYREG;
	const bool paged = full_phyreg || rvv_regs_for_exp(lmul_range.max_exp + large_shift) > 1;

	RzILOpEffect *initialize = SETL(RVV_ELEM_INDEX, VARG("vstart"));
	RzILOpEffect *load = NULL;
	RzILOpEffect *advance = NULL;
	for (int i = 0; i < widths_count; i++) {
		const RvvLoopWidth *width = &widths[i];
		initialize = SEQ2(initialize, rvv_set_element_width(width->eew, rvv_eew_for_shift(xlen, width->eew_shift)));
		RzILOpBitVector *bit = MUL(VARL(RVV_ELEM_INDEX), VARL(width->eew));
		if (rvv_regs_for_exp(lmul_range.max_exp + width->eew_shift) > 1) {
			load = rvv_seq(load, SETL(width->phyreg_offset_in_group, DIV(DUP(bit), UN(xlen, RVV_VLEN))));
			bit = MOD(bit, UN(xlen, RVV_VLEN));
		}
		load = rvv_seq(load, SETL(width->bit_offset, UNSIGNED(RVV_VLEN, bit)));
		if (!full_phyreg) {
			advance = rvv_seq(advance, SETL(width->bit_offset, ADD(VARL(width->bit_offset), rvv_elements_width(width->eew))));
		}
	}

	RzILOpEffect *commit = NULL;
	for (size_t i = 0; i < RZ_ARRAY_SIZE(operands); i++) {
		const RvvLoopOperand *operand = &operands[i];
		if (operand->base < 0) {
			continue;
		}
		int shift = rvv_layout_shift(layout, operand->role);
		int max_regs = rvv_regs_for_exp(lmul_range.max_exp + shift);
		const char *phyreg_offset = (shift == small_shift ? &widths[0] : widest)->phyreg_offset_in_group;
		load = rvv_seq(load, SETL(operand->phyreg, rvv_select_physical_register(operand->base, max_regs, phyreg_offset, xlen)));
		if (operand->role == RVV_OPERAND_DST) {
			commit = rvv_commit_physical_register(operand->base, max_regs, phyreg_offset, operand->phyreg, xlen);
		}
	}

	RzILOpEffect *process = rvv_build_lanewise_effect(layout, callback);
	if (full_phyreg) {
		process = rvv_full_phyreg_step(widest, process, xlen);
	} else {
		RzILOpBool *in_register = rvv_elements_left();
		if (paged) {
			in_register = AND(in_register, INV(ULE(UN(RVV_VLEN, RVV_VLEN), VARL(widest->bit_offset))));
		}
		process = REPEAT(in_register,
			SEQ3(rvv_mask_one_element_effect(layout->masked, process), riscv_il_increment_local(RVV_ELEM_INDEX, xlen), advance));
	}
	RzILOpEffect *loop = rvv_seq(SEQ2(load, process), commit);
	loop = SEQ2(rvv_seq(initialize, callback->pre_loop), paged ? REPEAT(rvv_elements_left(), loop) : loop);
	if (layout->destination_kind == RVV_DESTINATION_MASK) {
		const char *vd = rvv_vreg_name(layout->destination_base);
		loop = SEQ3(SETL(RVV_DST_PHYREG, VARG(vd)), loop, SETG(vd, VARL(RVV_DST_PHYREG)));
	}
	return SEQ2(loop, rvv_reset_vstart(xlen));
}

/* first, then second. Either may be NULL. */
RzILOpEffect *rvv_seq(RzILOpEffect *first, RzILOpEffect *second) {
	return first && second ? SEQ2(first, second) : first ? first
							     : second;
}

/* Write value into the current element of the destination scratchpad. value is
 * owned; layout is borrowed. A mask destination is deposited as 1 bit at
 * _rvv_elem_index, not at _rvv_eew_bit_offset. */
static RzILOpEffect *rvv_deposit_destination(const RvvOperandLayout *layout, RzILOpBitVector *value) {
	rz_warn_if_fail(layout->destination_kind != RVV_DESTINATION_NONE);
	RzILOpBitVector *lane_mask;
	const char *bit_offset;
	if (layout->destination_kind == RVV_DESTINATION_MASK) {
		/* bit i of the single destination register */
		lane_mask = rvv_elements_const(1);
		bit_offset = RVV_ELEM_INDEX;
	} else if (rvv_layout_min_shift(layout) == rvv_layout_max_shift(layout)) {
		lane_mask = rvv_elements_mask(RVV_EEW);
		bit_offset = RVV_EEW_BIT_OFFSET;
	} else if (rvv_layout_shift(layout, RVV_OPERAND_DST) == rvv_layout_max_shift(layout)) {
		lane_mask = rvv_elements_mask(RVV_LARGE_EEW);
		bit_offset = RVV_LARGE_EEW_BIT_OFFSET;
	} else {
		lane_mask = rvv_elements_mask(RVV_SMALL_EEW);
		bit_offset = RVV_SMALL_EEW_BIT_OFFSET;
	}
	return SETL(RVV_DST_PHYREG,
		rvv_elements_deposit(VARL(RVV_DST_PHYREG), value, VARL(bit_offset), lane_mask));
}

/* What one iteration runs on behalf of the instruction. */
static RzILOpEffect *rvv_build_lanewise_effect(const RvvOperandLayout *layout, const RvvILCallback *callback) {
	RzILOpEffect *write = callback->value ? rvv_deposit_destination(layout, callback->value) : NULL;
	RzILOpEffect *result = rvv_seq(rvv_seq(callback->pre_element, write), callback->effect);
	return result ? result : NOP();
}

static void rvv_free_callback(const RvvILCallback *callback) {
	rz_il_op_effect_free(callback->pre_loop);
	rz_il_op_effect_free(callback->pre_element);
	rz_il_op_pure_free(callback->value);
	rz_il_op_effect_free(callback->effect);
}

/**
 * Check the layout's legality, then run callback through the lanewise loop, one
 * element at a time. layout and callback are borrowed; the trees in callback are
 * owned. A layout that no LMUL makes legal lifts to NOP().
 *
 * Assumptions about the lifted operation:
 * - Lanewise: vd[i] depends only on element i of each vector source, on the
 *   old vd[i], and on lane-invariant inputs (x registers, immediates, vxrm).
 *   Nothing is read or written at another index.
 * - vd is a register group of EEW = SEW * 2^destination_eew_shift, or, via
 *   rvv_lift_elementwise_to_mask(), a single mask register (bit i = element i).
 * - At most two vector sources. A scalar or immediate is set by pre_loop
 *   and its source slot is -1. The old vd[i] is readable from RVV_DST_PHYREG.
 * - Only elements vstart..vl-1 are written. Prestart and tail elements are
 *   undisturbed, and vstart is reset to 0.
 * - If v0 is a predicate, masked-off elements are undisturbed and vd != v0.
 *   v0 may instead be read as data at the current element through
 *   rvv_mask_bit(); the layout is then unmasked, and the caller must reject
 *   vd == v0 itself (vadc, vsbc, vmerge).
 * - At most two distinct EEWs, with shifts fixed at lift time relative to SEW.
 */
RzILOpEffect *rvv_lift_elementwise(RzAnalysis *analysis, const RvvOperandLayout *layout,
	const RvvILCallback *callback) {
	RvvLmulRange lmul_range = rvv_layout_lmul_range(layout);
	if (rvv_lmul_range_is_empty(lmul_range)) {
		rvv_free_callback(callback);
		return NOP();
	}
	return BRANCH(rvv_layout_legal(layout, lmul_range, analysis->bits),
		foreach_vec_element_lanewise(analysis, layout, lmul_range, RVV_LANEWISE_EFFECT_ONE_ELEMENT, callback),
		NOP());
}

/**
 * Like rvv_lift_elementwise(), but for the instructions that contract their
 * SEW-wide inputs at element i to bit i of a single mask register (compares,
 * vmadc, vmsbc). callback->value is that bit, 0 or 1. layout's
 * destination_kind is overridden to RVV_DESTINATION_MASK. Tail and masked-off
 * bits are left undisturbed, which the agnostic policy allows.
 */
RzILOpEffect *rvv_lift_elementwise_to_mask(RzAnalysis *analysis, const RvvOperandLayout *layout,
	const RvvILCallback *callback) {
	RvvOperandLayout mask_layout = *layout;
	mask_layout.destination_kind = RVV_DESTINATION_MASK;
	mask_layout.destination_eew_shift = 0;
	return rvv_lift_elementwise(analysis, &mask_layout, callback);
}

/* The current element of an equal-EEW operand held in scratchpad source. */
RzILOpBitVector *rvv_binary_operand(const char *source) {
	return rvv_elements_extract(VARL(source), VARL(RVV_EEW_BIT_OFFSET), rvv_elements_mask(RVV_EEW));
}

/* Sign-extend a zero-extended element (owned) if sign is set, else leave it as it is. */
RzILOpBitVector *rvv_elements_extend(RzILOpBitVector *value, bool sign, const char *width_varname) {
	return sign ? rvv_elements_sign_extend(value, rvv_elements_sign_bit(width_varname)) : value;
}

/* Element 0 of register vreg, sign-extended if sign is set and zero-extended otherwise. */
RzILOpBitVector *rvv_element0(int vreg, bool sign, const char *width_varname) {
	return rvv_elements_extend(LOGAND(VARG(rvv_vreg_name(vreg)), rvv_elements_mask(width_varname)), sign, width_varname);
}

/* Write value to element 0 of register vreg and leave its other elements as they are. */
RzILOpEffect *rvv_set_element0(int vreg, RzILOpBitVector *value, const char *width_varname) {
	const char *name = rvv_vreg_name(vreg);
	return SETG(name, rz_il_blend(VARG(name), value, rvv_elements_mask(width_varname)));
}

/* Finish the callback of a saturating operation whose pre_element leaves the exact
 * result in the local called result: write that, or the limit it exceeds if it does
 * not fit an element, and set vxsat accordingly. An unsigned difference only
 * exceeds the lower limit, other unsigned results only the upper one. */
void rvv_saturate_result(RvvILCallback *callback, RzAnalysis *analysis, const char *result,
	const char *width_varname, bool sign, bool difference) {
	RzILOpBool *overflow = sign
		? rvv_elements_signed_overflow(VARL(result), rvv_elements_mask(width_varname), rvv_elements_sign_bit(width_varname))
		: rvv_elements_unsigned_overflow(VARL(result), rvv_elements_mask(width_varname));
	RzILOpBitVector *limit = sign ? rvv_elements_signed_limit(VARL(result), rvv_elements_sign_bit(width_varname))
		: difference          ? rvv_elements_const(0)
				      : rvv_elements_mask(width_varname);
	callback->pre_element = rvv_seq(callback->pre_element, SETL(RVV_SATURATED, overflow));
	callback->value = ITE(VARL(RVV_SATURATED), limit, VARL(result));
	callback->effect = rvv_set_vxsat_if(analysis->bits, VARL(RVV_SATURATED));
}
