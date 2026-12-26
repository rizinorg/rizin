// SPDX-FileCopyrightText: 2026 Mostafa Mahmoud <ubermenchun@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#ifndef RISCV_IL_V_ELEMENT_PROCESSOR_H
#define RISCV_IL_V_ELEMENT_PROCESSOR_H

#include <rz_il/rz_il_opcodes.h>

RzILOpBitVector *rvv_elements_const(ut64 value);
RzILOpBitVector *rvv_elements_width(const char *width_varname);
RzILOpBitVector *rvv_elements_mask_to_width(RzILOpBitVector *value, const char *width_varname);
RzILOpBitVector *rvv_elements_sign_extend(RzILOpBitVector *value, const char *width_varname);
RzILOpBitVector *rvv_elements_extend(RzILOpBitVector *value, const char *width_varname, bool sign);
RzILOpBitVector *rvv_elements_extract(const char *source, RzILOpBitVector *offset,
	const char *width_varname);
RzILOpBitVector *rvv_elements_deposit(const char *destination, RzILOpBitVector *value,
	RzILOpBitVector *offset, const char *width_varname);

RzILOpBitVector *rvv_elements_add(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname);
RzILOpBitVector *rvv_elements_sub(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname);
RzILOpBitVector *rvv_elements_rsub(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname);
RzILOpBitVector *rvv_elements_adc(RzILOpBitVector *a, RzILOpBitVector *b, RzILOpBitVector *carry);
RzILOpBitVector *rvv_elements_sbc(RzILOpBitVector *a, RzILOpBitVector *b, RzILOpBitVector *borrow);
RzILOpBitVector *rvv_elements_merge(RzILOpBitVector *a, RzILOpBitVector *b, RzILOpBitVector *select);

/* Mask-producing: SEW-wide inputs contract to one bit, returned as a bool. */
RzILOpBool *rvv_elements_mseq(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname);
RzILOpBool *rvv_elements_msne(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname);
RzILOpBool *rvv_elements_msltu(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname);
RzILOpBool *rvv_elements_msleu(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname);
RzILOpBool *rvv_elements_msgtu(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname);
RzILOpBool *rvv_elements_mslt(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname);
RzILOpBool *rvv_elements_msle(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname);
RzILOpBool *rvv_elements_msgt(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname);
RzILOpBool *rvv_elements_madc(RzILOpBitVector *a, RzILOpBitVector *b, RzILOpBitVector *carry, const char *width_varname);
RzILOpBool *rvv_elements_msbc(RzILOpBitVector *a, RzILOpBitVector *b, RzILOpBitVector *borrow, const char *width_varname);
RzILOpBitVector *rvv_elements_and(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname);
RzILOpBitVector *rvv_elements_or(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname);
RzILOpBitVector *rvv_elements_xor(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname);
RzILOpBitVector *rvv_elements_sll(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname);
RzILOpBitVector *rvv_elements_srl(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname);
RzILOpBitVector *rvv_elements_sra(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname);
RzILOpBitVector *rvv_elements_minu(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname);
RzILOpBitVector *rvv_elements_min(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname);
RzILOpBitVector *rvv_elements_maxu(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname);
RzILOpBitVector *rvv_elements_max(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname);
RzILOpBitVector *rvv_elements_mul(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname);
RzILOpBitVector *rvv_elements_mulh(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname);
RzILOpBitVector *rvv_elements_mulhu(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname);
RzILOpBitVector *rvv_elements_mulhsu(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname);
RzILOpBitVector *rvv_elements_divu(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname);
RzILOpBitVector *rvv_elements_div(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname);
RzILOpBitVector *rvv_elements_remu(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname);
RzILOpBitVector *rvv_elements_rem(RzILOpBitVector *a, RzILOpBitVector *b, const char *width_varname);

RzILOpBitVector *rvv_elements_macc(RzILOpBitVector *source1, RzILOpBitVector *source2,
	RzILOpBitVector *old_destination);
RzILOpBitVector *rvv_elements_nmsac(RzILOpBitVector *source1, RzILOpBitVector *source2,
	RzILOpBitVector *old_destination);
RzILOpBitVector *rvv_elements_madd(RzILOpBitVector *source1, RzILOpBitVector *source2,
	RzILOpBitVector *old_destination);
RzILOpBitVector *rvv_elements_nmsub(RzILOpBitVector *source1, RzILOpBitVector *source2,
	RzILOpBitVector *old_destination);

RzILOpBitVector *rvv_elements_average(RzILOpBitVector *source1, RzILOpBitVector *source2,
	const char *width_varname, bool subtract, bool sign, RzILOpBitVector *vxrm);
RzILOpBitVector *rvv_elements_scaling_shift(RzILOpBitVector *value, RzILOpBitVector *shift,
	const char *width_varname, bool arithmetic, RzILOpBitVector *vxrm);
RzILOpBool *rvv_elements_saddu_saturates(RzILOpBitVector *source1,
	RzILOpBitVector *source2, const char *width_varname);
RzILOpBool *rvv_elements_sadd_saturates(RzILOpBitVector *source1,
	RzILOpBitVector *source2, const char *width_varname);
RzILOpBool *rvv_elements_ssubu_saturates(RzILOpBitVector *source1,
	RzILOpBitVector *source2, const char *width_varname);
RzILOpBool *rvv_elements_ssub_saturates(RzILOpBitVector *source1,
	RzILOpBitVector *source2, const char *width_varname);
RzILOpBool *rvv_elements_smul_saturates(RzILOpBitVector *source1,
	RzILOpBitVector *source2, const char *width_varname);
RzILOpBitVector *rvv_elements_saddu(RzILOpBitVector *source1,
	RzILOpBitVector *source2, const char *width_varname);
RzILOpBitVector *rvv_elements_sadd(RzILOpBitVector *source1,
	RzILOpBitVector *source2, const char *width_varname);
RzILOpBitVector *rvv_elements_ssubu(RzILOpBitVector *source1,
	RzILOpBitVector *source2, const char *width_varname);
RzILOpBitVector *rvv_elements_ssub(RzILOpBitVector *source1,
	RzILOpBitVector *source2, const char *width_varname);
RzILOpBitVector *rvv_elements_smul(RzILOpBitVector *source1,
	RzILOpBitVector *source2, const char *width_varname, RzILOpBitVector *vxrm);

RzILOpBool *rvv_elements_nclipu_saturates(RzILOpBitVector *source, RzILOpBitVector *shift,
	const char *source_width_varname, const char *result_width_varname, RzILOpBitVector *vxrm);
RzILOpBitVector *rvv_elements_nclipu(RzILOpBitVector *source, RzILOpBitVector *shift,
	const char *source_width_varname, const char *result_width_varname, RzILOpBitVector *vxrm);
RzILOpBool *rvv_elements_nclip_saturates(RzILOpBitVector *source, RzILOpBitVector *shift,
	const char *source_width_varname, const char *result_width_varname, RzILOpBitVector *vxrm);
RzILOpBitVector *rvv_elements_nclip(RzILOpBitVector *source, RzILOpBitVector *shift,
	const char *source_width_varname, const char *result_width_varname, RzILOpBitVector *vxrm);

RzILOpBitVector *rvv_elements_widening_add_sub(RzILOpBitVector *source1, const char *source1_width_varname,
	RzILOpBitVector *source2, const char *source2_width_varname, bool subtract, bool sign_extend);
RzILOpBitVector *rvv_elements_widening_mul(RzILOpBitVector *source1, const char *source1_width_varname,
	bool source1_signed, RzILOpBitVector *source2, const char *source2_width_varname, bool source2_signed);
RzILOpBitVector *rvv_elements_widening_macc(RzILOpBitVector *source1, const char *source1_width_varname,
	bool source1_signed, RzILOpBitVector *source2, const char *source2_width_varname, bool source2_signed,
	RzILOpBitVector *old_destination);

#endif // RISCV_IL_V_ELEMENT_PROCESSOR_H
