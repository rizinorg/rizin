// SPDX-FileCopyrightText: 2026 Mostafa Mahmoud <ubermenchun@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#ifndef RISCV_IL_V_BASE_H
#define RISCV_IL_V_BASE_H

#include "../../riscv_il.h"

/* The register profile fixes VLEN at 512. Eight physical registers form the
 * largest architectural register group. */
#define RVV_VLEN 512

/* The number of values of vtype[7:0] = vma:vta:vsew:vlmul. */
#define RVV_VTYPE_COUNT 256

/* LMUL = 2^exp is between 1/8 and 8. */
#define RVV_LMUL_EXP_MIN (-3)
#define RVV_LMUL_EXP_MAX 3

typedef struct {
	bool valid;
	st8 value;
} RvvLmulExponent;

/* A contiguous range of LMULs, as exponents; empty if min_exp > max_exp. */
typedef struct {
	int min_exp;
	int max_exp;
} RvvLmulRange;

typedef enum {
	RVV_OPERAND_NONE,
	RVV_OPERAND_DST,
	RVV_OPERAND_SRC1,
	RVV_OPERAND_SRC2,
} RvvOperandRole;

/* How the destination is laid out and written back. */
typedef enum {
	/* A register group of EEW = SEW * 2^destination_eew_shift, paged with the sources. */
	RVV_DESTINATION_GROUP = 0,
	/* One mask register, bit i = element i (VLEN >= VLMAX, so it never pages):
	 * loaded once, one bit deposited per element, written back once.
	 * destination_eew_shift is unused and must be 0. */
	RVV_DESTINATION_MASK,
	/* No vector destination in the loop: the caller owns vd and writes it
	 * itself (reductions write vd[0] after the loop). vd is not paged,
	 * initialized or committed, and has no alignment or overlap rule.
	 * destination_base is unused (-1) and destination_eew_shift must be 0. */
	RVV_DESTINATION_NONE,
} RvvDestinationKind;

typedef struct {
	int destination_base;
	int destination_eew_shift;
	int source1_base;
	int source1_eew_shift;
	int source2_base;
	int source2_eew_shift;
	bool masked;
	bool destination_is_source; ///< A multiply-accumulate also reads vd.
	RvvDestinationKind destination_kind;
} RvvOperandLayout;

int rvv_vreg_index(uint32_t reg);
bool rvv_has_mask_operand(const cs_riscv *ri, unsigned operand_count);
RzILOpBool *rvv_or(RzILOpBool *a, RzILOpBool *b);
RzILOpBool *rvv_and(RzILOpBool *a, RzILOpBool *b);
RzILOpBitVector *rvv_vtype_vsew(RzILOpBitVector *vtype, ut32 xlen);
RzILOpBitVector *rvv_vtype_vlmul(RzILOpBitVector *vtype);
RzILOpBitVector *rvv_vsew(ut32 xlen);
RzILOpBool *rvv_vtype_valid(ut32 xlen);
RzILOpEffect *rvv_reset_vstart(ut32 xlen);
RzILOpBitVector *rvv_elements_per_register(const char *eew_local, ut32 xlen);
RvvLmulExponent rvv_lmul_exp(unsigned enc);
int rvv_regs_for_exp(int exp);
bool rvv_regs_overlap(int a, int a_regs, int b, int b_regs);
bool is_valid_base_for_group(int base, int exp);
int rvv_layout_shift(const RvvOperandLayout *layout, RvvOperandRole role);
int rvv_layout_min_shift(const RvvOperandLayout *layout);
int rvv_layout_max_shift(const RvvOperandLayout *layout);
RzILOpBool *rvv_group_excludes_register(int group_base, int reg);
RvvLmulRange rvv_layout_lmul_range(const RvvOperandLayout *layout);
bool rvv_lmul_range_is_empty(RvvLmulRange range);
RzILOpBool *rvv_vtype_is_among(RzBitVector *legal, ut32 xlen);
RzILOpBool *rvv_layout_legal(const RvvOperandLayout *layout, RvvLmulRange range, ut32 xlen);
RzILOpBitVector *rvv_sew_xlen(ut32 xlen);
RzILOpBitVector *rvv_eew_for_shift(ut32 xlen, int eew_shift);
RzILOpBitVector *rvv_vlmax(ut32 xlen, RzILOpBitVector *vtype);
const char *rvv_vreg_name(unsigned reg);
RzILOpBitVector *rvv_select_physical_register(int base, int chunk_count,
	const char *chunk_local, ut32 xlen);
RzILOpEffect *rvv_commit_physical_register(int base, int chunk_count,
	const char *chunk_local, const char *value_local, ut32 xlen);

/* Element width locals, by name. Setting one also sets its lane mask, but not its sign bit. */
RzILOpBitVector *rvv_elements_width(const char *width_varname);
RzILOpEffect *rvv_set_element_width(const char *width_varname, RzILOpBitVector *width);
RzILOpEffect *rvv_set_sign_bit(const char *width_varname);
RzILOpBitVector *rvv_elements_mask(const char *width_varname);
RzILOpBitVector *rvv_elements_sign_bit(const char *width_varname);

/* The locals that lifters set in pre_loop or pre_element for the operations. */
extern const char *const RVV_SCALAR; ///< The scalar or immediate operand, extended as the operation takes it.
extern const char *const RVV_VXRM; ///< The fixed-point rounding mode, 2 bits.
extern const char *const RVV_SHIFT_DISTANCE; ///< How far a fixed-point result is shifted right.
extern const char *const RVV_RAW_RESULT; ///< A fixed-point result before rounding and saturation.
extern const char *const RVV_ROUNDED_RESULT; ///< A fixed-point result before saturation.
extern const char *const RVV_SATURATED; ///< Whether the result does not fit its element, a bool.

/* Scalar and immediate element operands, truncated to the named width. */
RzILOpBitVector *rvv_x_element_operand(ut32 xlen, cs_insn *insn,
	unsigned operand_index, const char *width_varname);
RzILOpBitVector *rvv_simm5_element_operand(cs_insn *insn,
	unsigned operand_index, const char *width_varname);
RzILOpBitVector *rvv_uimm5_element_operand(cs_insn *insn,
	unsigned operand_index, const char *width_varname);

/* Fixed-point CSR state, shared by the equal- and mixed-width lifters. */
RzILOpBitVector *rvv_vxrm(ut32 xlen);
RzILOpEffect *rvv_set_vxsat_if(ut32 xlen, RzILOpBool *saturated);

#endif // RISCV_IL_V_BASE_H
