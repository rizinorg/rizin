// SPDX-FileCopyrightText: 2026 Mostafa Mahmoud <ubermenchun@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#ifndef RISCV_IL_V_CORE_LOOP_H
#define RISCV_IL_V_CORE_LOOP_H

#include "riscv_il_v_base.h"

typedef enum {
	RVV_LANEWISE_EFFECT_ONE_ELEMENT,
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

RzILOpEffect *foreach_vec_element_lanewise(RzAnalysis *analysis,
	const RvvOperandLayout *layout, RvvLanewiseEffectSize effect_size,
	RzILOpEffect *lanewise_effect);
RzILOpEffect *rvv_lift_elementwise(RzAnalysis *analysis, const RvvOperandLayout *layout,
	RzILOpBitVector *value, RzILOpEffect *effect);
RzILOpEffect *rvv_lift_elementwise_to_mask(RzAnalysis *analysis, const RvvOperandLayout *layout,
	RzILOpBool *predicate, RzILOpEffect *effect);
RzILOpBitVector *rvv_binary_operand(const char *source);
RzILOpEffect *rvv_deposit_destination(const RvvOperandLayout *layout, RzILOpBitVector *value);
RzILOpBitVector *rvv_effect_end_bit_offset(void);
RzILOpBitVector *rvv_mask_bit(const char *mask_register);

#endif // RISCV_IL_V_CORE_LOOP_H
