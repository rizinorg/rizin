// SPDX-FileCopyrightText: 2026 Mostafa Mahmoud <ubermenchun@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "riscv_il_v_core_loop.h"
#include "riscv_il_v_element_processor.h"

#include "analysis_private.h"
#include "../../riscv_il_base.h"

#include <rz_il/rz_il_opbuilder_begin.h>

typedef struct {
	bool equal_eews;
	RvvOperandRole small_eew_operands[2];
	RvvOperandRole large_eew_operands[2];
	RzILOpBitVector *small_eew;
	RzILOpBitVector *large_eew;
} RvvLanewiseEEWInfo;

/* An operand's register group: its lowest register (negative if there is no
 * such operand) and the most registers it spans under any legal LMUL. */
typedef struct {
	int base;
	int max_regs;
} RvvRegisterGroup;

static RvvLanewiseEEWInfo rvv_lanewise_eew_info(const RvvOperandLayout *layout, ut32 xlen);
static RzILOpEffect *rvv_build_lanewise_effect(const RvvOperandLayout *layout, const RvvILCallback *callback);
static RzILOpEffect *rvv_build_equal_eew_initialization(RzAnalysis *analysis,
	RvvLanewiseEffectSize effect_size, RvvDestinationKind destination_kind,
	int destination_base, int source1_base, int source2_base);
static RzILOpEffect *rvv_build_equal_eew_phyreg_reload(RzAnalysis *analysis,
	RvvDestinationKind destination_kind, RvvRegisterGroup destination, RvvRegisterGroup source1, RvvRegisterGroup source2);
static RzILOpEffect *rvv_build_equal_eew_body(RzAnalysis *analysis, RvvLanewiseEffectSize effect_size,
	bool masked, RzILOpEffect *reload, RzILOpEffect *lanewise_effect);
static RzILOpEffect *rvv_build_equal_eew_finalization(RzAnalysis *analysis,
	RvvDestinationKind destination_kind, RvvRegisterGroup destination);
static RzILOpEffect *rvv_build_small_large_eew_initialization(RzAnalysis *analysis,
	int source1_base, int source2_base, const RvvLanewiseEEWInfo *eew_info);
static RzILOpEffect *rvv_build_small_large_eew_phyreg_reload(RzAnalysis *analysis,
	RvvRegisterGroup destination, RvvRegisterGroup source1, RvvRegisterGroup source2,
	const RvvLanewiseEEWInfo *eew_info);
static RzILOpEffect *rvv_build_small_large_eew_body(RzAnalysis *analysis, RvvLanewiseEffectSize effect_size,
	bool masked, RzILOpEffect *reload, RzILOpEffect *lanewise_effect);
static RzILOpEffect *rvv_build_small_large_eew_finalization(RzAnalysis *analysis,
	RvvRegisterGroup destination, const RvvLanewiseEEWInfo *eew_info);

/**
 * \file
 * Builder of the IL lanewise loop, which walks the active elements of
 * a vector instruction and runs a `lanewise_effect` supplied by the
 * instruction-specific caller. Register groups are paged: one physical vector
 * register at a time moves through the scratch locals.
 *
 * In pseudocode, conditions in [[double brackets]] are resolved once while the
 * IL tree is built and never become runtime branches; everything else is executed
 * by the IL.
 *
 * Equal-EEW operands
 * ==================
 *
 * All operands have elements of the same width, SEW.
 *
 * 1. Initialize the geometry constants, the element cursor and the scratchpads:
 *    \ref rvv_equal_eew_initialization_pseudocode "rvv_build_equal_eew_initialization()"
 * 2. Loop over the elements from vstart to vl. Each iteration
 *    (\ref rvv_equal_eew_body_pseudocode "rvv_build_equal_eew_body()"):
 *    - Reloads the scratchpads if the cursor left the current physical registers:
 *      \ref rvv_equal_eew_reload_pseudocode "rvv_build_equal_eew_phyreg_reload()"
 *    - For a one-element effect: runs it if the element is active, then
 *      \ref rvv_equal_eew_element_advance_pseudocode "advances by one element".
 *    - For a full-physical-register effect:
 *      \ref rvv_equal_eew_prepare_pseudocode "computes the chunk of elements to process",
 *      runs the effect on it, then
 *      \ref rvv_equal_eew_chunk_advance_pseudocode "advances past the chunk".
 * 3. Commit the last destination register and reset vstart:
 *    \ref rvv_equal_eew_finalization_pseudocode "rvv_build_equal_eew_finalization()"
 *
 * Small-and-large EEW operands
 * ============================
 *
 * The operands have two different element widths, so each width has its own
 * geometry and its registers are paged at its own rate.
 *
 * 1. Initialize the geometry of both widths, the element cursor and the scratchpads:
 *    \ref rvv_small_large_eew_initialization_pseudocode "rvv_build_small_large_eew_initialization()"
 * 2. Loop over the elements from vstart to vl. Each iteration
 *    (\ref rvv_small_large_eew_body_pseudocode "rvv_build_small_large_eew_body()"):
 *    - Reloads the large-EEW scratchpads if they ran out, and with them the
 *      small-EEW ones if they ran out too:
 *      \ref rvv_small_large_eew_reload_pseudocode "rvv_build_small_large_eew_phyreg_reload()"
 *    - For a one-element effect: runs it if the element is active, then
 *      \ref rvv_small_large_eew_element_advance_pseudocode "advances by one element".
 *    - For a full-physical-register effect:
 *      \ref rvv_small_large_eew_prepare_pseudocode "computes the chunk of elements to process",
 *      runs the effect on it, then
 *      \ref rvv_small_large_eew_chunk_advance_pseudocode "advances past the chunk".
 * 3. Commit the last destination register and reset vstart:
 *    \ref rvv_small_large_eew_finalization_pseudocode "rvv_build_small_large_eew_finalization()"
 *
 * Special destinations (equal-EEW form only)
 * ==========================================
 *
 * Same steps as those of the equal-EEW form; with:
 *
 * - RVV_DESTINATION_MASK: the destination is one mask register holding bit i
 *   for element i. VLEN >= VLMAX, so it is loaded once, never paged, and
 *   written back after the loop.
 * - RVV_DESTINATION_NONE: the loop only streams the sources. The effect
 *   accumulates into locals and the caller writes vd itself after this tree
 *   (reductions).
 */

static RvvRegisterGroup rvv_register_group(int base, int eew_shift, RvvLmulRange lmul_range) {
	return (RvvRegisterGroup){
		.base = base,
		.max_regs = rvv_regs_for_exp(lmul_range.max_exp + eew_shift),
	};
}

/**
 * Assembles the whole lanewise loop: picks the equal-EEW or the
 * small-and-large-EEW form from the layout, then chains its initialization,
 * its loop and the finalization.
 *
 * initialization;
 * callback->pre_loop; <-- exactly once
 * while (_rvv_elem_index < vl) {
 *     body;
 * }
 * finalization;
 *
 * lmul_range must not be empty, and the caller must check at run time that LMUL
 * is in it: the loop only considers the registers that its largest LMUL reaches.
 */
RzILOpEffect *foreach_vec_element_lanewise(RzAnalysis *analysis,
	const RvvOperandLayout *layout, RvvLmulRange lmul_range,
	RvvLanewiseEffectSize effect_size, const RvvILCallback *callback) {
	RvvRegisterGroup destination = rvv_register_group(layout->destination_base, layout->destination_eew_shift, lmul_range);
	RvvRegisterGroup source1 = rvv_register_group(layout->source1_base, layout->source1_eew_shift, lmul_range);
	RvvRegisterGroup source2 = rvv_register_group(layout->source2_base, layout->source2_eew_shift, lmul_range);
	RvvLanewiseEEWInfo eew_info = rvv_lanewise_eew_info(layout, analysis->bits);
	RzILOpEffect *initialize;
	RzILOpEffect *reload;
	RzILOpEffect *body;
	RzILOpEffect *finalize;
	RzILOpEffect *lanewise_effect = rvv_build_lanewise_effect(layout, callback);
	if (eew_info.equal_eews) {
		initialize = rvv_build_equal_eew_initialization(analysis, effect_size, layout->destination_kind,
			destination.base, source1.base, source2.base);
		reload = rvv_build_equal_eew_phyreg_reload(analysis, layout->destination_kind,
			destination, source1, source2);
		body = rvv_build_equal_eew_body(analysis, effect_size,
			layout->masked, reload, lanewise_effect);
		finalize = rvv_build_equal_eew_finalization(analysis, layout->destination_kind, destination);
	} else {
		// mask and absent destinations exist only in the equal-EEW form
		rz_warn_if_fail(layout->destination_kind == RVV_DESTINATION_GROUP);
		initialize = rvv_build_small_large_eew_initialization(analysis,
			source1.base, source2.base, &eew_info);
		reload = rvv_build_small_large_eew_phyreg_reload(analysis,
			destination, source1, source2, &eew_info);
		body = rvv_build_small_large_eew_body(analysis, effect_size,
			layout->masked, reload, lanewise_effect);
		finalize = rvv_build_small_large_eew_finalization(analysis, destination, &eew_info);
	}
	RzILOpEffect *execute = SEQ2(rvv_seq(initialize, callback->pre_loop),
		REPEAT(ULT(VARL(RVV_ELEM_INDEX), VARG("vl")), body));
	return SEQ2(execute, finalize);
}

static void rvv_add_operand_to_eew_group(RvvOperandRole operands[2], RvvOperandRole operand) {
	if (operands[0] == RVV_OPERAND_NONE) {
		operands[0] = operand;
	} else {
		operands[1] = operand;
	}
}

static void rvv_group_operand_by_eew(RvvLanewiseEEWInfo *info,
	RvvOperandRole operand, int eew_shift, int small_eew_shift) {
	rvv_add_operand_to_eew_group(eew_shift == small_eew_shift
			? info->small_eew_operands
			: info->large_eew_operands,
		operand);
}

static RvvLanewiseEEWInfo rvv_lanewise_eew_info(const RvvOperandLayout *layout, ut32 xlen) {
	int small_eew_shift = rvv_layout_min_shift(layout);
	int large_eew_shift = rvv_layout_max_shift(layout);

	RvvLanewiseEEWInfo info = {
		.equal_eews = small_eew_shift == large_eew_shift,
	};
	if (info.equal_eews) {
		return info;
	}

	info.small_eew = rvv_eew_for_shift(xlen, small_eew_shift);
	info.large_eew = rvv_eew_for_shift(xlen, large_eew_shift);
	rvv_group_operand_by_eew(&info, RVV_OPERAND_DST,
		layout->destination_eew_shift, small_eew_shift);
	rvv_group_operand_by_eew(&info, RVV_OPERAND_SRC1,
		layout->source1_eew_shift, small_eew_shift);
	rvv_group_operand_by_eew(&info, RVV_OPERAND_SRC2,
		layout->source2_eew_shift, small_eew_shift);
	return info;
}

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
 * Number of equal-EEW elements held in one physical vector register.
 * Example: RVV_VLEN / _rvv_eew = 512 / 32 gives _rvv_eew_elements_per_phyreg = 16.
 */
static const char *const RVV_EEW_ELEMENTS_PER_PHYREG = "_rvv_eew_elements_per_phyreg";

/**
 * Zero-based offset of the current equal-EEW physical register within its register group.
 * Example: _rvv_elem_index / _rvv_eew_elements_per_phyreg = 34 / 16 gives
 * _rvv_phyreg_offset_in_group = 2.
 */
static const char *const RVV_PHYREG_OFFSET_IN_GROUP = "_rvv_phyreg_offset_in_group";

/**
 * Exclusive logical-element boundary of the current equal-EEW physical register.
 * Example: (_rvv_phyreg_offset_in_group + 1) * _rvv_eew_elements_per_phyreg =
 * (2 + 1) * 16 gives _rvv_eew_phyreg_end_elem = 48.
 */
static const char *const RVV_EEW_PHYREG_END_ELEM = "_rvv_eew_phyreg_end_elem";

/**
 * Bit offset of the current element within the equal-EEW physical-register scratchpad.
 * Example: (34 + 16 - 48) * 32 gives _rvv_eew_bit_offset = 64.
 */
const char *const RVV_EEW_BIT_OFFSET = "_rvv_eew_bit_offset";

/**
 * Smaller element width, in bits, used by the small-and-large-EEW loop.
 * Example: the smaller-width side uses _rvv_small_eew = 16.
 */
const char *const RVV_SMALL_EEW = "_rvv_small_eew";

/**
 * Number of small-EEW elements held in one physical vector register.
 * Example: RVV_VLEN / _rvv_small_eew = 512 / 16 gives
 * _rvv_small_eew_elements_per_phyreg = 32.
 */
static const char *const RVV_SMALL_EEW_ELEMENTS_PER_PHYREG = "_rvv_small_eew_elements_per_phyreg";

/**
 * Zero-based offset of the current small-EEW physical register within its register group.
 * Example: _rvv_elem_index / _rvv_small_eew_elements_per_phyreg = 34 / 32 gives
 * _rvv_small_eew_phyreg_offset_in_group = 1.
 */
static const char *const RVV_SMALL_EEW_PHYREG_OFFSET_IN_GROUP = "_rvv_small_eew_phyreg_offset_in_group";

/**
 * Exclusive logical-element boundary of the current small-EEW physical register.
 * Example: (_rvv_small_eew_phyreg_offset_in_group + 1) *
 * _rvv_small_eew_elements_per_phyreg = (1 + 1) * 32 gives
 * _rvv_small_eew_phyreg_end_elem = 64.
 */
static const char *const RVV_SMALL_EEW_PHYREG_END_ELEM = "_rvv_small_eew_phyreg_end_elem";

/**
 * Bit offset of the current element within the small-EEW physical-register scratchpad.
 * Example: (34 + 32 - 64) * 16 gives _rvv_small_eew_bit_offset = 32.
 */
const char *const RVV_SMALL_EEW_BIT_OFFSET = "_rvv_small_eew_bit_offset";

/**
 * Larger element width, in bits, used by the small-and-large-EEW loop.
 * Example: the larger-width side uses _rvv_large_eew = 32.
 */
const char *const RVV_LARGE_EEW = "_rvv_large_eew";

/**
 * Number of large-EEW elements held in one physical vector register.
 * Example: RVV_VLEN / _rvv_large_eew = 512 / 32 gives
 * _rvv_large_eew_elements_per_phyreg = 16.
 */
static const char *const RVV_LARGE_EEW_ELEMENTS_PER_PHYREG = "_rvv_large_eew_elements_per_phyreg";

/**
 * Zero-based offset of the current large-EEW physical register within its register group.
 * Example: _rvv_elem_index / _rvv_large_eew_elements_per_phyreg = 34 / 16 gives
 * _rvv_large_eew_phyreg_offset_in_group = 2.
 */
static const char *const RVV_LARGE_EEW_PHYREG_OFFSET_IN_GROUP = "_rvv_large_eew_phyreg_offset_in_group";

/**
 * Exclusive logical-element boundary of the current large-EEW physical register.
 * Example: (_rvv_large_eew_phyreg_offset_in_group + 1) *
 * _rvv_large_eew_elements_per_phyreg = (2 + 1) * 16 gives
 * _rvv_large_eew_phyreg_end_elem = 48.
 */
static const char *const RVV_LARGE_EEW_PHYREG_END_ELEM = "_rvv_large_eew_phyreg_end_elem";

/**
 * Bit offset of the current element within the large-EEW physical-register scratchpad.
 * Example: (34 + 16 - 48) * 32 gives _rvv_large_eew_bit_offset = 64.
 */
const char *const RVV_LARGE_EEW_BIT_OFFSET = "_rvv_large_eew_bit_offset";

/**
 * Exclusive logical-element boundary of the current full-physical-register effect.
 * Example: min(vl, _rvv_eew_phyreg_end_elem) = min(47, 48) gives
 * _rvv_effect_end_elem = 47; the large-EEW form gives the same result.
 */
static const char *const RVV_EFFECT_END_ELEM = "_rvv_effect_end_elem";

/**
 * Number of logical elements processed by the current full-physical-register effect.
 * Example: _rvv_effect_end_elem - _rvv_elem_index = 47 - 34 gives
 * _rvv_effect_elem_count = 13.
 */
static const char *const RVV_EFFECT_ELEM_COUNT = "_rvv_effect_elem_count";

/**
 * Flag indicating whether the physical-register scratchpads hold selected register values.
 * Example: after the first reload, _rvv_phyreg_scratchpads_valid = 1.
 */
static const char *const RVV_PHYREG_SCRATCHPADS_VALID = "_rvv_phyreg_scratchpads_valid";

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

/* Zeroing the scratchpad gains nothing semantically; it only gives the
 * validator a definition before the first reload. NULL if there is no source. */
static RzILOpEffect *rvv_initialize_source_phyreg(int source_base, const char *source_phyreg) {
	return source_base >= 0 ? SETL(source_phyreg, UN(RVV_VLEN, 0)) : NULL;
}

/**
 * Builds the initialization sequence for the instructions whose EEW is equal for all 3 of its operands and equal to SEW.
 *
 * \anchor rvv_equal_eew_initialization_pseudocode
 *
 * +-- initialization ----------------------------------------------------------------------------------------+
 * | _rvv_eew = SEW;
 * | [[if (effect_size == RVV_LANEWISE_EFFECT_ONE_ELEMENT)]] _rvv_eew_mask = ~0 >> (VLEN - _rvv_eew);
 * | [[if (effect_size == RVV_LANEWISE_EFFECT_ONE_ELEMENT)]] _rvv_eew_sign_bit = 1 << (_rvv_eew - 1);
 * | _rvv_eew_elements_per_phyreg = VLEN / _rvv_eew;
 * | _rvv_eew_phyreg_end_elem = 0;
 * | _rvv_eew_bit_offset = 0;
 * | _rvv_elem_index = vstart; <-- the actual index/cursor that tracks the current active logical element
 * | _rvv_phyreg_offset_in_group = 0;
 * | _rvv_phyreg_scratchpads_valid = 0;
 * |            ********* scratchpads to hold the current physical registers being operated on *********
 * | _rvv_dst_phyreg = 0;
 * | [[if (source1_base >= 0)]] _rvv_src1_phyreg = 0; <-- doesn't exist in the IL at all if src1 is negative
 * | [[if (source2_base >= 0)]] _rvv_src2_phyreg = 0; <-- doesn't exist in the IL at all if src2 is negative
 * +---------------------------------------------------------------------------------------------------------+
 *
 * RVV_DESTINATION_MASK: _rvv_dst_phyreg = vd; (instead of 0)
 * RVV_DESTINATION_NONE: no _rvv_dst_phyreg.
 */
static RzILOpEffect *rvv_build_equal_eew_initialization(RzAnalysis *analysis,
	RvvLanewiseEffectSize effect_size, RvvDestinationKind destination_kind,
	int destination_base, int source1_base, int source2_base) {
	RzILOpEffect *initialize_destination;
	switch (destination_kind) {
	case RVV_DESTINATION_MASK:
		// the mask destination is loaded once here and never paged
		initialize_destination = SETL(RVV_DST_PHYREG, VARG(rvv_vreg_name(destination_base)));
		break;
	case RVV_DESTINATION_NONE:
		// no destination scratchpad at all
		initialize_destination = NULL;
		break;
	default:
		initialize_destination = SETL(RVV_DST_PHYREG, UN(RVV_VLEN, 0));
		break;
	}
	RzILOpEffect *initialize_source1 = rvv_initialize_source_phyreg(source1_base, RVV_SRC1_PHYREG);
	RzILOpEffect *initialize_source2 = rvv_initialize_source_phyreg(source2_base, RVV_SRC2_PHYREG);

	// only one-element effects read and write single lanes, so only they need the lane mask and sign bit
	RzILOpBitVector *sew = rvv_sew_xlen(analysis->bits);
	RzILOpEffect *initialize_eew = SEQ4(
		// --------------------------------------  constants ------------------------------------------
		effect_size == RVV_LANEWISE_EFFECT_ONE_ELEMENT ? rvv_set_element_width(RVV_EEW, sew) : SETL(RVV_EEW, sew),
		// the numbet of elements in each physical register = (phyiscal register length)/(element width)
		SETL(RVV_EEW_ELEMENTS_PER_PHYREG,
			rvv_elements_per_register(RVV_EEW, analysis->bits)),
		// --------------------------------------------------------------------------------------------
		//
		// the element at which the current phyiscal register being processsed will end, variable per iteration
		// initialized here to 0 for the validator
		SETL(RVV_EEW_PHYREG_END_ELEM, UN(analysis->bits, 0)),
		// the bit offset of the current element, variable per iteration
		SETL(RVV_EEW_BIT_OFFSET, UN(RVV_VLEN, 0)));
	RzILOpEffect *initialize_cursor = SEQ4(
		initialize_eew,
		// we start by processing vstart, increments each iteration
		SETL(RVV_ELEM_INDEX, VARG("vstart")),
		// whether the physical-register scratchpads contain valid values
		SETL(RVV_PHYREG_SCRATCHPADS_VALID, UN(analysis->bits, 0)),
		// the physical-register offset within the vector register group
		SETL(RVV_PHYREG_OFFSET_IN_GROUP, UN(analysis->bits, 0)));
	return rvv_seq(initialize_cursor,
		rvv_seq(initialize_destination, rvv_seq(initialize_source1, initialize_source2)));
}

/**
 * Builds the initialization for instructions that has two EEWs, one is smaller (at a (2n)x ratio) than the other.
 *
 * \anchor rvv_small_large_eew_initialization_pseudocode
 *
 * +-- initialization ----------------------------------------------------+
 * | _rvv_small_eew = small_eew;
 * | _rvv_large_eew = large_eew;
 * | _rvv_small_eew_mask = ~0 >> (VLEN - _rvv_small_eew);
 * | _rvv_large_eew_mask = ~0 >> (VLEN - _rvv_large_eew);
 * | _rvv_small_eew_sign_bit = 1 << (_rvv_small_eew - 1);
 * | _rvv_large_eew_sign_bit = 1 << (_rvv_large_eew - 1);
 * | _rvv_small_eew_elements_per_phyreg = VLEN / _rvv_small_eew;
 * | _rvv_large_eew_elements_per_phyreg = VLEN / _rvv_large_eew;
 * | _rvv_small_eew_phyreg_end_elem = 0;
 * | _rvv_large_eew_phyreg_end_elem = 0;
 * | _rvv_small_eew_bit_offset = 0;
 * | _rvv_large_eew_bit_offset = 0;
 * | _rvv_elem_index = vstart;
 * | _rvv_small_eew_phyreg_offset_in_group = 0;
 * | _rvv_large_eew_phyreg_offset_in_group = 0;
 * | _rvv_phyreg_scratchpads_valid = 0;
 * | _rvv_dst_phyreg = 0;
 * | [[if (source1_base >= 0)]] _rvv_src1_phyreg = 0;
 * | [[if (source2_base >= 0)]] _rvv_src2_phyreg = 0;
 * +----------------------------------------------------------------------+
 */
static RzILOpEffect *rvv_build_small_large_eew_initialization(RzAnalysis *analysis,
	int source1_base, int source2_base, const RvvLanewiseEEWInfo *eew_info) {
	RzILOpEffect *initialize_source1 = rvv_initialize_source_phyreg(source1_base, RVV_SRC1_PHYREG);
	RzILOpEffect *initialize_source2 = rvv_initialize_source_phyreg(source2_base, RVV_SRC2_PHYREG);
	RzILOpEffect *initialize_eew = SEQN(8,
		rvv_set_element_width(RVV_SMALL_EEW, eew_info->small_eew),
		rvv_set_element_width(RVV_LARGE_EEW, eew_info->large_eew),
		SETL(RVV_SMALL_EEW_ELEMENTS_PER_PHYREG,
			rvv_elements_per_register(RVV_SMALL_EEW, analysis->bits)),
		SETL(RVV_LARGE_EEW_ELEMENTS_PER_PHYREG,
			rvv_elements_per_register(RVV_LARGE_EEW, analysis->bits)),
		SETL(RVV_SMALL_EEW_PHYREG_END_ELEM, UN(analysis->bits, 0)),
		SETL(RVV_LARGE_EEW_PHYREG_END_ELEM, UN(analysis->bits, 0)),
		SETL(RVV_SMALL_EEW_BIT_OFFSET, UN(RVV_VLEN, 0)),
		SETL(RVV_LARGE_EEW_BIT_OFFSET, UN(RVV_VLEN, 0)));
	RzILOpEffect *initialize_cursor = SEQ5(
		initialize_eew,
		SETL(RVV_ELEM_INDEX, VARG("vstart")),
		// whether the physical-register scratchpads contain valid values
		SETL(RVV_PHYREG_SCRATCHPADS_VALID, UN(analysis->bits, 0)),
		SEQ2(
			SETL(RVV_SMALL_EEW_PHYREG_OFFSET_IN_GROUP, UN(analysis->bits, 0)),
			SETL(RVV_LARGE_EEW_PHYREG_OFFSET_IN_GROUP, UN(analysis->bits, 0))),
		SETL(RVV_DST_PHYREG, UN(RVV_VLEN, 0)));
	return rvv_seq(initialize_cursor, rvv_seq(initialize_source1, initialize_source2));
}

static bool rvv_eew_group_contains(const RvvOperandRole operands[2], RvvOperandRole operand) {
	return operands[0] == operand || operands[1] == operand;
}

static RzILOpEffect *rvv_select_source_phyreg(RzAnalysis *analysis, RvvRegisterGroup source,
	const char *source_phyreg_index, const char *source_phyreg) {
	return SETL(source_phyreg,
		rvv_select_physical_register(source.base, source.max_regs, source_phyreg_index, analysis->bits));
}

/* NULL if no source is in the EEW group. */
static RzILOpEffect *rvv_select_sources_for_eew_group(RzAnalysis *analysis,
	const RvvOperandRole operands[2], RvvRegisterGroup source1, RvvRegisterGroup source2, const char *phyreg_index) {
	RzILOpEffect *load_source1 = source1.base >= 0 && rvv_eew_group_contains(operands, RVV_OPERAND_SRC1)
		? rvv_select_source_phyreg(analysis, source1, phyreg_index, RVV_SRC1_PHYREG)
		: NULL;
	RzILOpEffect *load_source2 = source2.base >= 0 && rvv_eew_group_contains(operands, RVV_OPERAND_SRC2)
		? rvv_select_source_phyreg(analysis, source2, phyreg_index, RVV_SRC2_PHYREG)
		: NULL;
	return rvv_seq(load_source1, load_source2);
}

/* (element + elements_per_phyreg - phyreg_end_elem) * eew: the bit offset of
 * element within the physical register whose elements end at phyreg_end_elem. */
static RzILOpBitVector *rvv_element_bit_offset(const char *element, const char *elements_per_phyreg,
	const char *phyreg_end_elem, const char *eew) {
	return rvv_elements_index_to_bit(SUB(ADD(VARL(element), VARL(elements_per_phyreg)), VARL(phyreg_end_elem)),
		rvv_elements_width(eew));
}

static RzILOpEffect *rvv_commit_destination_if_valid(RzAnalysis *analysis,
	RvvRegisterGroup destination, const char *phyreg_index) {
	return BRANCH(NON_ZERO(VARL(RVV_PHYREG_SCRATCHPADS_VALID)),
		rvv_commit_physical_register(destination.base, destination.max_regs, phyreg_index, RVV_DST_PHYREG, analysis->bits),
		NOP());
}

/* The scratchpads are not yet valid, or the current element is past the
 * physical register that ends at phyreg_end_elem. */
static RzILOpBool *rvv_phyreg_needs_reload(const char *phyreg_end_elem) {
	return OR(IS_ZERO(VARL(RVV_PHYREG_SCRATCHPADS_VALID)),
		EQ(VARL(RVV_ELEM_INDEX), VARL(phyreg_end_elem)));
}

static RzILOpEffect *rvv_set_eew_phyreg_geometry(const char *eew, const char *elements_per_phyreg,
	const char *phyreg_index, const char *phyreg_end_elem, const char *bit_offset) {
	return SEQ2(
		SETL(phyreg_end_elem,
			ADD(MUL(VARL(phyreg_index), VARL(elements_per_phyreg)), VARL(elements_per_phyreg))),
		SETL(bit_offset,
			rvv_element_bit_offset(RVV_ELEM_INDEX, elements_per_phyreg, phyreg_end_elem, eew)));
}

/**
 * Builds the reload step of the equal-EEW loop: when the current element is
 * past the loaded physical registers, commit the destination scratchpad and
 * load the next register of each group.
 *
 * \anchor rvv_equal_eew_reload_pseudocode
 *
 * +-- reload ------------------------------------------------------------+
 * | if (!_rvv_phyreg_scratchpads_valid ||
 * |     _rvv_elem_index == _rvv_eew_phyreg_end_elem) {
 * |     if (_rvv_phyreg_scratchpads_valid)
 * |         commit(destination_base, _rvv_phyreg_offset_in_group, _rvv_dst_phyreg);
 * |     _rvv_phyreg_offset_in_group = _rvv_elem_index / _rvv_eew_elements_per_phyreg;
 * |     [[if (source1_base >= 0)]]
 * |         _rvv_src1_phyreg = select(source1_base, _rvv_phyreg_offset_in_group);
 * |     [[if (source2_base >= 0)]]
 * |         _rvv_src2_phyreg = select(source2_base, _rvv_phyreg_offset_in_group);
 * |
 * |     _rvv_dst_phyreg = select(destination_base, _rvv_phyreg_offset_in_group);
 * |     _rvv_eew_phyreg_end_elem = (_rvv_phyreg_offset_in_group + 1) * _rvv_eew_elements_per_phyreg;
 * |     _rvv_eew_bit_offset = (_rvv_elem_index + _rvv_eew_elements_per_phyreg - _rvv_eew_phyreg_end_elem) * _rvv_eew;
 * |     _rvv_phyreg_scratchpads_valid = 1;
 * | }
 * +----------------------------------------------------------------------+
 *
 * RVV_DESTINATION_MASK and RVV_DESTINATION_NONE: no commit and no destination
 * select; only the sources page.
 */
static RzILOpEffect *rvv_build_equal_eew_phyreg_reload(RzAnalysis *analysis,
	RvvDestinationKind destination_kind, RvvRegisterGroup destination, RvvRegisterGroup source1, RvvRegisterGroup source2) {
	bool page_destination = destination_kind == RVV_DESTINATION_GROUP;
	RzILOpEffect *load_source1 = source1.base >= 0
		? rvv_select_source_phyreg(analysis, source1, RVV_PHYREG_OFFSET_IN_GROUP, RVV_SRC1_PHYREG)
		: NULL;
	RzILOpEffect *load_source2 = source2.base >= 0
		? rvv_select_source_phyreg(analysis, source2, RVV_PHYREG_OFFSET_IN_GROUP, RVV_SRC2_PHYREG)
		: NULL;
	// commit the scratchpad destination before loading a new one, only if the scratchpads are valid
	RzILOpEffect *commit_destination = page_destination
		? rvv_commit_destination_if_valid(analysis, destination, RVV_PHYREG_OFFSET_IN_GROUP)
		: NULL;
	RzILOpEffect *load_destination = page_destination
		? SETL(RVV_DST_PHYREG,
			  rvv_select_physical_register(destination.base, destination.max_regs, RVV_PHYREG_OFFSET_IN_GROUP, analysis->bits))
		: NULL;
	RzILOpEffect *load = rvv_seq(rvv_seq(load_source1, load_source2), load_destination);
	RzILOpEffect *update_geometry = SEQ2(
		rvv_set_eew_phyreg_geometry(RVV_EEW, RVV_EEW_ELEMENTS_PER_PHYREG,
			RVV_PHYREG_OFFSET_IN_GROUP, RVV_EEW_PHYREG_END_ELEM, RVV_EEW_BIT_OFFSET),
		SETL(RVV_PHYREG_SCRATCHPADS_VALID, UN(analysis->bits, 1)));
	RzILOpEffect *reload = rvv_seq(commit_destination,
		SEQ2(SETL(RVV_PHYREG_OFFSET_IN_GROUP, DIV(VARL(RVV_ELEM_INDEX), VARL(RVV_EEW_ELEMENTS_PER_PHYREG))),
			rvv_seq(load, update_geometry)));
	return BRANCH(
		// reload when:
		//               (physical-register scratchpads are not yet valid) OR
		//               (the current element index is equal to the element past the phyiscal register ends)
		rvv_phyreg_needs_reload(RVV_EEW_PHYREG_END_ELEM),

		reload, NOP());
}

/**
 * Builds the reload step of the small-and-large-EEW loop. `destination_is_small`
 * tells which of the two widths the destination has.
 *
 * The large-EEW side is checked first because it runs out first: with element
 * sizes 16 and 32, a physical register holds half as many 32-bit elements, so
 * the 32-bit side needs reloading twice as often. Every small-EEW reload
 * coincides with a large-EEW reload, so the small-EEW check is nested inside
 * the large-EEW one. This holds for any two sizes that are powers of two.
 *
 * \anchor rvv_small_large_eew_reload_pseudocode
 *
 * +-- reload ------------------------------------------------------------+
 * | if (!_rvv_phyreg_scratchpads_valid || _rvv_elem_index == _rvv_large_eew_phyreg_end_elem) {
 * |     if ([[!destination_is_small &&]] _rvv_phyreg_scratchpads_valid)
 * |         commit(destination_base, _rvv_large_eew_phyreg_offset_in_group, _rvv_dst_phyreg);
 * |     _rvv_large_eew_phyreg_offset_in_group = _rvv_elem_index / _rvv_large_eew_elements_per_phyreg;
 * |     [[if (source1_base >= 0 && contains(large_operands, RVV_OPERAND_SRC1))]]
 * |         _rvv_src1_phyreg = select(source1_base, _rvv_large_eew_phyreg_offset_in_group);
 * |     [[if (source2_base >= 0 && contains(large_operands, RVV_OPERAND_SRC2))]]
 * |         _rvv_src2_phyreg = select(source2_base, _rvv_large_eew_phyreg_offset_in_group);
 * |     [[if (!destination_is_small)]]
 * |         _rvv_dst_phyreg = select(destination_base, _rvv_large_eew_phyreg_offset_in_group);
 * |     _rvv_large_eew_phyreg_end_elem = (_rvv_large_eew_phyreg_offset_in_group + 1) * _rvv_large_eew_elements_per_phyreg;
 * |     _rvv_large_eew_bit_offset = (_rvv_elem_index + _rvv_large_eew_elements_per_phyreg - _rvv_large_eew_phyreg_end_elem) * _rvv_large_eew;
 * |
 * |     if (!_rvv_phyreg_scratchpads_valid || _rvv_elem_index == _rvv_small_eew_phyreg_end_elem) {
 * |         if ([[destination_is_small &&]] _rvv_phyreg_scratchpads_valid)
 * |             commit(destination_base, _rvv_small_eew_phyreg_offset_in_group, _rvv_dst_phyreg);
 * |         _rvv_small_eew_phyreg_offset_in_group = _rvv_elem_index / _rvv_small_eew_elements_per_phyreg;
 * |         [[if (source1_base >= 0 && contains(small_operands, RVV_OPERAND_SRC1))]]
 * |             _rvv_src1_phyreg = select(source1_base, _rvv_small_eew_phyreg_offset_in_group);
 * |         [[if (source2_base >= 0 && contains(small_operands, RVV_OPERAND_SRC2))]]
 * |             _rvv_src2_phyreg = select(source2_base, _rvv_small_eew_phyreg_offset_in_group);
 * |         [[if (destination_is_small)]]
 * |             _rvv_dst_phyreg = select(destination_base, _rvv_small_eew_phyreg_offset_in_group);
 * |         _rvv_small_eew_phyreg_end_elem = (_rvv_small_eew_phyreg_offset_in_group + 1) * _rvv_small_eew_elements_per_phyreg;
 * |         _rvv_small_eew_bit_offset = (_rvv_elem_index + _rvv_small_eew_elements_per_phyreg - _rvv_small_eew_phyreg_end_elem) * _rvv_small_eew;
 * |     }
 * |     _rvv_phyreg_scratchpads_valid = 1;
 * | }
 * +----------------------------------------------------------------------+
 */
static RzILOpEffect *rvv_build_small_large_eew_phyreg_reload(RzAnalysis *analysis,
	RvvRegisterGroup destination, RvvRegisterGroup source1, RvvRegisterGroup source2,
	const RvvLanewiseEEWInfo *eew_info) {
	const RvvOperandRole *small_operands = eew_info->small_eew_operands;
	const RvvOperandRole *large_operands = eew_info->large_eew_operands;
	RzILOpEffect *large_prepare = rvv_seq(
		SETL(RVV_LARGE_EEW_PHYREG_OFFSET_IN_GROUP,
			DIV(VARL(RVV_ELEM_INDEX), VARL(RVV_LARGE_EEW_ELEMENTS_PER_PHYREG))),
		rvv_select_sources_for_eew_group(analysis, large_operands, source1, source2,
			RVV_LARGE_EEW_PHYREG_OFFSET_IN_GROUP));
	RzILOpEffect *large_geometry = rvv_set_eew_phyreg_geometry(
		RVV_LARGE_EEW, RVV_LARGE_EEW_ELEMENTS_PER_PHYREG,
		RVV_LARGE_EEW_PHYREG_OFFSET_IN_GROUP, RVV_LARGE_EEW_PHYREG_END_ELEM, RVV_LARGE_EEW_BIT_OFFSET);
	RzILOpEffect *small_prepare = rvv_seq(
		SETL(RVV_SMALL_EEW_PHYREG_OFFSET_IN_GROUP,
			DIV(VARL(RVV_ELEM_INDEX), VARL(RVV_SMALL_EEW_ELEMENTS_PER_PHYREG))),
		rvv_select_sources_for_eew_group(analysis, small_operands, source1, source2,
			RVV_SMALL_EEW_PHYREG_OFFSET_IN_GROUP));
	RzILOpEffect *small_geometry = rvv_set_eew_phyreg_geometry(
		RVV_SMALL_EEW, RVV_SMALL_EEW_ELEMENTS_PER_PHYREG,
		RVV_SMALL_EEW_PHYREG_OFFSET_IN_GROUP, RVV_SMALL_EEW_PHYREG_END_ELEM, RVV_SMALL_EEW_BIT_OFFSET);

	const char *destination_phyreg_index;
	RzILOpEffect *destination_prepare;
	RzILOpEffect *destination_geometry;
	RzILOpEffect *large_transition;
	RzILOpEffect *small_transition;
	RzILOpEffect **destination_transition;
	if (rvv_eew_group_contains(small_operands, RVV_OPERAND_DST)) {
		destination_phyreg_index = RVV_SMALL_EEW_PHYREG_OFFSET_IN_GROUP;
		destination_prepare = small_prepare;
		destination_geometry = small_geometry;
		destination_transition = &small_transition;
		large_transition = SEQ2(large_prepare, large_geometry);
	} else {
		destination_phyreg_index = RVV_LARGE_EEW_PHYREG_OFFSET_IN_GROUP;
		destination_prepare = large_prepare;
		destination_geometry = large_geometry;
		destination_transition = &large_transition;
		small_transition = SEQ2(small_prepare, small_geometry);
	}

	RzILOpEffect *commit_destination = rvv_commit_destination_if_valid(analysis,
		destination, destination_phyreg_index);
	RzILOpEffect *load_destination = SETL(RVV_DST_PHYREG,
		rvv_select_physical_register(destination.base, destination.max_regs, destination_phyreg_index, analysis->bits));
	*destination_transition = SEQ4(
		commit_destination, destination_prepare, load_destination, destination_geometry);

	RzILOpEffect *reload = SEQ3(
		large_transition,
		BRANCH(rvv_phyreg_needs_reload(RVV_SMALL_EEW_PHYREG_END_ELEM), small_transition, NOP()),
		SETL(RVV_PHYREG_SCRATCHPADS_VALID, UN(analysis->bits, 1)));
	return BRANCH(rvv_phyreg_needs_reload(RVV_LARGE_EEW_PHYREG_END_ELEM), reload, NOP());
}

static RzILOpBitVector *rvv_min_vl(const char *element) {
	return ITE(ULT(VARG("vl"), VARL(element)), VARG("vl"), VARL(element));
}

static RzILOpEffect *rvv_advance_bit_offset_one_element(const char *bit_offset, const char *eew) {
	return SETL(bit_offset, ADD(VARL(bit_offset), rvv_elements_width(eew)));
}

static RzILOpEffect *rvv_advance_bit_offset_effect_elements(const char *bit_offset, const char *eew) {
	return SETL(bit_offset,
		ADD(VARL(bit_offset),
			rvv_elements_index_to_bit(VARL(RVV_EFFECT_ELEM_COUNT), rvv_elements_width(eew))));
}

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

/**
 * Builds one iteration of the equal-EEW loop. Exactly one of the two
 * effect_size branches is present in the IL.
 *
 * \anchor rvv_equal_eew_body_pseudocode
 *
 * +-- body --------------------------------------------------------------+
 * | reload; <-- \ref rvv_equal_eew_reload_pseudocode "rvv_build_equal_eew_phyreg_reload()"
 * |
 * | [[if (effect_size == RVV_LANEWISE_EFFECT_ONE_ELEMENT)]] {
 * |     if ([[!masked ||]] ((v0 >> _rvv_elem_index) & 1))
 * |         execute(lanewise_effect);
 * \anchor rvv_equal_eew_element_advance_pseudocode
 * |   +-- advance -------------------------------------------------------+
 * |   | _rvv_eew_bit_offset += _rvv_eew;
 * |   | _rvv_elem_index++;
 * |   +-----------------------------------------------------------------+
 * | } [[else]] {
 * \anchor rvv_equal_eew_prepare_pseudocode
 * |   +-- prepare -------------------------------------------------------+
 * |   | _rvv_effect_end_elem = min(vl, _rvv_eew_phyreg_end_elem);
 * |   | _rvv_effect_elem_count = _rvv_effect_end_elem - _rvv_elem_index;
 * |   +-----------------------------------------------------------------+
 * |     execute(lanewise_effect);
 * \anchor rvv_equal_eew_chunk_advance_pseudocode
 * |   +-- advance -------------------------------------------------------+
 * |   | _rvv_eew_bit_offset += _rvv_effect_elem_count * _rvv_eew;
 * |   | _rvv_elem_index = _rvv_effect_end_elem;
 * |   +-----------------------------------------------------------------+
 * | }
 * +----------------------------------------------------------------------+
 */
static RzILOpEffect *rvv_build_equal_eew_body(RzAnalysis *analysis, RvvLanewiseEffectSize effect_size,
	bool masked, RzILOpEffect *reload, RzILOpEffect *lanewise_effect) {
	if (effect_size == RVV_LANEWISE_EFFECT_ONE_ELEMENT) {
		RzILOpEffect *advance = SEQ2(
			rvv_advance_bit_offset_one_element(RVV_EEW_BIT_OFFSET, RVV_EEW),
			riscv_il_increment_local(RVV_ELEM_INDEX, analysis->bits));
		return SEQ3(reload, rvv_mask_one_element_effect(masked, lanewise_effect), advance);
	}
	RzILOpEffect *prepare_effect = SEQ2(
		SETL(RVV_EFFECT_END_ELEM, rvv_min_vl(RVV_EEW_PHYREG_END_ELEM)),
		SETL(RVV_EFFECT_ELEM_COUNT, SUB(VARL(RVV_EFFECT_END_ELEM), VARL(RVV_ELEM_INDEX))));
	RzILOpEffect *advance = SEQ2(
		rvv_advance_bit_offset_effect_elements(RVV_EEW_BIT_OFFSET, RVV_EEW),
		SETL(RVV_ELEM_INDEX, VARL(RVV_EFFECT_END_ELEM)));
	return SEQ4(reload, prepare_effect, lanewise_effect, advance);
}

/**
 * Builds one iteration of the small-and-large-EEW loop. Exactly one of the two
 * effect_size branches is present in the IL.
 *
 * \anchor rvv_small_large_eew_body_pseudocode
 *
 * +-- body --------------------------------------------------------------+
 * | reload; <-- \ref rvv_small_large_eew_reload_pseudocode "rvv_build_small_large_eew_phyreg_reload()"
 * |
 * | [[if (effect_size == RVV_LANEWISE_EFFECT_ONE_ELEMENT)]] {
 * |     if ([[!masked ||]] ((v0 >> _rvv_elem_index) & 1))
 * |         execute(lanewise_effect);
 * \anchor rvv_small_large_eew_element_advance_pseudocode
 * |   +-- advance -------------------------------------------------------+
 * |   | _rvv_small_eew_bit_offset += _rvv_small_eew;
 * |   | _rvv_large_eew_bit_offset += _rvv_large_eew;
 * |   | _rvv_elem_index++;
 * |   +-----------------------------------------------------------------+
 * | } [[else]] {
 * \anchor rvv_small_large_eew_prepare_pseudocode
 * |   +-- prepare -------------------------------------------------------+
 * |   | _rvv_effect_end_elem = min(vl, _rvv_large_eew_phyreg_end_elem);
 * |   | _rvv_effect_elem_count = _rvv_effect_end_elem - _rvv_elem_index;
 * |   +-----------------------------------------------------------------+
 * |     execute(lanewise_effect);
 * \anchor rvv_small_large_eew_chunk_advance_pseudocode
 * |   +-- advance -------------------------------------------------------+
 * |   | _rvv_small_eew_bit_offset += _rvv_effect_elem_count * _rvv_small_eew;
 * |   | _rvv_large_eew_bit_offset += _rvv_effect_elem_count * _rvv_large_eew;
 * |   | _rvv_elem_index = _rvv_effect_end_elem;
 * |   +-----------------------------------------------------------------+
 * | }
 * +----------------------------------------------------------------------+
 */
static RzILOpEffect *rvv_build_small_large_eew_body(RzAnalysis *analysis, RvvLanewiseEffectSize effect_size,
	bool masked, RzILOpEffect *reload, RzILOpEffect *lanewise_effect) {
	if (effect_size == RVV_LANEWISE_EFFECT_ONE_ELEMENT) {
		RzILOpEffect *advance = SEQ3(
			rvv_advance_bit_offset_one_element(RVV_SMALL_EEW_BIT_OFFSET, RVV_SMALL_EEW),
			rvv_advance_bit_offset_one_element(RVV_LARGE_EEW_BIT_OFFSET, RVV_LARGE_EEW),
			riscv_il_increment_local(RVV_ELEM_INDEX, analysis->bits));
		return SEQ3(reload, rvv_mask_one_element_effect(masked, lanewise_effect), advance);
	}
	RzILOpEffect *prepare_effect = SEQ2(
		SETL(RVV_EFFECT_END_ELEM, rvv_min_vl(RVV_LARGE_EEW_PHYREG_END_ELEM)),
		SETL(RVV_EFFECT_ELEM_COUNT, SUB(VARL(RVV_EFFECT_END_ELEM), VARL(RVV_ELEM_INDEX))));
	RzILOpEffect *advance = SEQ3(
		rvv_advance_bit_offset_effect_elements(RVV_SMALL_EEW_BIT_OFFSET, RVV_SMALL_EEW),
		rvv_advance_bit_offset_effect_elements(RVV_LARGE_EEW_BIT_OFFSET, RVV_LARGE_EEW),
		SETL(RVV_ELEM_INDEX, VARL(RVV_EFFECT_END_ELEM)));
	return SEQ4(reload, prepare_effect, lanewise_effect, advance);
}

/**
 * Builds the finalization of the equal-EEW loop: write back what the last
 * destination scratchpad still holds, then reset vstart.
 *
 * \anchor rvv_equal_eew_finalization_pseudocode
 *
 * +-- finalization ------------------------------------------------------+
 * | if (_rvv_phyreg_scratchpads_valid)
 * |     commit(destination_base, _rvv_phyreg_offset_in_group, _rvv_dst_phyreg);
 * | vstart = 0;
 * +----------------------------------------------------------------------+
 *
 * RVV_DESTINATION_MASK: vd = _rvv_dst_phyreg; (unconditional) instead of the
 * commit. The sources and v0 are read from their pre-instruction values
 * throughout, because vd is written back only here, after the loop.
 * RVV_DESTINATION_NONE: nothing but vstart = 0;
 */
static RzILOpEffect *rvv_build_equal_eew_finalization(RzAnalysis *analysis,
	RvvDestinationKind destination_kind, RvvRegisterGroup destination) {
	RzILOpEffect *final_commit;
	switch (destination_kind) {
	case RVV_DESTINATION_MASK:
		final_commit = SETG(rvv_vreg_name(destination.base), VARL(RVV_DST_PHYREG));
		break;
	case RVV_DESTINATION_NONE:
		final_commit = NOP();
		break;
	default:
		final_commit = rvv_commit_destination_if_valid(analysis, destination, RVV_PHYREG_OFFSET_IN_GROUP);
		break;
	}
	return SEQ2(final_commit, rvv_reset_vstart(analysis->bits));
}

/**
 * Builds the finalization of the small-and-large-EEW loop: write back what the
 * last destination scratchpad still holds, then reset vstart.
 *
 * \anchor rvv_small_large_eew_finalization_pseudocode
 *
 * +-- finalization ------------------------------------------------------+
 * | if (_rvv_phyreg_scratchpads_valid)
 * |     commit(destination_base,
 * |         [[destination_is_small ?]] _rvv_small_eew_phyreg_offset_in_group
 * |                              [[:]] _rvv_large_eew_phyreg_offset_in_group,
 * |         _rvv_dst_phyreg);
 * | vstart = 0;
 * +----------------------------------------------------------------------+
 */
static RzILOpEffect *rvv_build_small_large_eew_finalization(RzAnalysis *analysis,
	RvvRegisterGroup destination, const RvvLanewiseEEWInfo *eew_info) {
	bool destination_is_small = rvv_eew_group_contains(eew_info->small_eew_operands, RVV_OPERAND_DST);
	const char *destination_phyreg_index = destination_is_small
		? RVV_SMALL_EEW_PHYREG_OFFSET_IN_GROUP
		: RVV_LARGE_EEW_PHYREG_OFFSET_IN_GROUP;
	return SEQ2(
		rvv_commit_destination_if_valid(analysis, destination, destination_phyreg_index),
		rvv_reset_vstart(analysis->bits));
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

/* The bit offset, RVV_VLEN wide, just past the last element of the current
 * chunk; the chunk starts at RVV_EEW_BIT_OFFSET. Valid only inside a
 * RVV_LANEWISE_EFFECT_FULL_PHYREG effect of the equal-EEW form. */
RzILOpBitVector *rvv_effect_end_bit_offset(void) {
	return rvv_element_bit_offset(RVV_EFFECT_END_ELEM, RVV_EEW_ELEMENTS_PER_PHYREG,
		RVV_EEW_PHYREG_END_ELEM, RVV_EEW);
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
