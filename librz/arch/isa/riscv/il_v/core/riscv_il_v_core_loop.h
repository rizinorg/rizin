// SPDX-FileCopyrightText: 2026 Mostafa Mahmoud <ubermenchun@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#ifndef RISCV_IL_V_CORE_LOOP_H
#define RISCV_IL_V_CORE_LOOP_H

#include "riscv_il_v_base.h"

typedef enum {
	/** The callback runs once per active element. */
	RVV_LANEWISE_EFFECT_ONE_ELEMENT,
	/** The callback runs once per physical register, and only has a pre_loop and a value.
	 * Only for unmasked instructions whose operands all have the same EEW. */
	RVV_LANEWISE_EFFECT_FULL_PHYREG,
} RvvLanewiseEffectSize;

extern const char *const RVV_DST_PHYREG;
extern const char *const RVV_EEW;
extern const char *const RVV_EEW_BIT_OFFSET;
extern const char *const RVV_ELEM_INDEX;
extern const char *const RVV_LARGE_EEW;
extern const char *const RVV_LARGE_EEW_BIT_OFFSET;
extern const char *const RVV_SMALL_EEW;
extern const char *const RVV_SMALL_EEW_BIT_OFFSET;
extern const char *const RVV_SRC1_PHYREG;
extern const char *const RVV_SRC2_PHYREG;

/**
 * All the IL that an instruction supplies to the core loop, by the point at which
 * it runs. The trees are owned by the core loop; a NULL member means that there is
 * nothing to run there.
 *
 *   core loop initialization
 *   pre_loop
 *   while (elements are left) {
 *       load the current physical registers
 *       while (elements are left in them) {
 *           if (the element is active) {
 *               pre_element
 *               destination element = value
 *               effect
 *           }
 *           advance
 *       }
 *       write the destination register back
 *   }
 *   core loop finalization
 *
 * A local set by a member may be read by every member below it, and keeps its
 * value from one element to the next.
 */
typedef struct {
	RvvLanewiseEffectSize effect_size;
	/**
	 * Runs exactly once per execution of the instruction, after the core loop's
	 * initialization and before the first iteration. It also runs when there is no
	 * iteration at all (vstart >= vl), but not when the instruction is illegal. The
	 * element widths, with their lane masks, are already set. Their sign bits, the
	 * current element and the physical-register scratchpads are not. This is the
	 * place to compute what is the same for every element, and to call
	 * rvv_set_sign_bit() for each width whose sign bit the callback reads.
	 */
	RzILOpEffect *pre_loop;
	/**
	 * Runs for every active element, before value is evaluated: sets the locals
	 * that hold what value and effect need more than once.
	 */
	RzILOpEffect *pre_element;
	/**
	 * What to write to the current destination element, RVV_VLEN wide. Bits above
	 * the element's width are ignored. If NULL, nothing is written. Only for layouts
	 * that have a destination. With RVV_LANEWISE_EFFECT_FULL_PHYREG, it is the whole
	 * destination register, and its elements outside vstart..vl-1 are ignored.
	 */
	RzILOpBitVector *value;
	/** Runs for every active element, after the destination element is written. */
	RzILOpEffect *effect;
} RvvILCallback;

RzILOpEffect *foreach_vec_element_lanewise(RzAnalysis *analysis,
	const RvvOperandLayout *layout, RvvLmulRange lmul_range, const RvvILCallback *callback);
RzILOpEffect *rvv_lift_elementwise(RzAnalysis *analysis, const RvvOperandLayout *layout,
	const RvvILCallback *callback);
RzILOpEffect *rvv_lift_elementwise_to_mask(RzAnalysis *analysis, const RvvOperandLayout *layout,
	const RvvILCallback *callback);
RzILOpEffect *rvv_seq(RzILOpEffect *first, RzILOpEffect *second);
RzILOpBitVector *rvv_binary_operand(const char *source);
RzILOpBitVector *rvv_mask_bit(const char *mask_register);
RzILOpBitVector *rvv_elements_extend(RzILOpBitVector *value, bool sign, const char *width_varname);
RzILOpBitVector *rvv_element0(int vreg, bool sign, const char *width_varname);
RzILOpEffect *rvv_set_element0(int vreg, RzILOpBitVector *value, const char *width_varname);
void rvv_saturate_result(RvvILCallback *callback, RzAnalysis *analysis, const char *result,
	const char *width_varname, bool sign, bool difference);

#endif // RISCV_IL_V_CORE_LOOP_H
