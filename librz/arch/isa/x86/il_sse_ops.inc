// SPDX-FileCopyrightText: 2025 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file il_sse_ops.inc
 *
 * Contains the IL implementations for x86 SSE/SSE2 scalar floating point
 * instructions, i.e. the ones operating on the low element of an XMM register
 * (the `*sd` doubles and `*ss` singles) plus the scalar conversions between
 * integers and floats.
 *
 * The legacy (non-VEX) encodings leave the upper bits of the destination XMM
 * register unmodified, which is what these lifters emulate.
 *
 * Rounding follows the MXCSR default (round to nearest, ties to even). MXCSR is
 * not modelled here, so a different rounding mode programmed into MXCSR is not
 * reflected, the same way the rest of the x86 lifter does not model every
 * control register.
 *
 * References:
 *  - Intel 64 and IA-32 Architectures Software Developer's Manual, Volume 2
 *    (ADDSD, ADDSS, ..., CVTSI2SD, CVTTSD2SI, ...)
 */

#include "common.h"
#include <rz_il/rz_il_opbuilder_begin.h>

/**
 * \brief Check whether \p op is a bound XMM register for the given \p bits mode
 * (`xmm0`..`xmm7` in 32-bit mode, `xmm0`..`xmm15` in 64-bit mode; none in 16-bit mode).
 */
static bool x86_il_is_bound_xmm_reg(X86Op op, int bits) {
	if (op.type != X86_OP_REG || bits < 32) {
		return false;
	}
	X86Reg max_xmm = bits == 64 ? X86_REG_XMM15 : X86_REG_XMM7;
	return op.reg.value >= X86_REG_XMM0 && op.reg.value <= max_xmm;
}

/**
 * \brief Check whether \p op is a supported scalar SSE operand (bound XMM register or memory)
 * in the given \p bits mode.
 */
static bool x86_il_is_scalar_xmm_op(X86Op op, int bits) {
	if (bits < 32) {
		return false;
	}
	return x86_il_is_bound_xmm_reg(op, bits) || op.type == X86_OP_MEM;
}

/**
 * \brief Validate a scalar SSE register-destination binary op (`xmm`, `xmm`/`mem`).
 */
static bool x86_il_check_scalar_xmm_binop(const X86ILIns *ins, const RzAnalysis *analysis) {
	return x86_il_is_bound_xmm_reg(ins->operands[0], analysis->bits) &&
		x86_il_is_scalar_xmm_op(ins->operands[1], analysis->bits);
}

/**
 * \brief Read operand \p op as a scalar float of format \p fmt.
 *
 * Handles XMM register operands (reinterpreting the low bits of the 128-bit
 * register as a float) and memory operands (loading the matching width).
 */
static RzILOpFloat *x86_il_get_scalar_floating_op(X86Op op, RzFloatFormat fmt, int bits, ut64 pc) {
	ut8 width = x86_format_to_width(fmt);
	if (op.type == X86_OP_REG) {
		/* XMM register: reinterpret the low `width` bits as a float */
		return BV2F(fmt, CAST(width, IL_FALSE, x86_il_get_reg_bits(op.reg.value, bits, pc)));
	}
	/* memory operand: load `width` bits and reinterpret them as a float */
	return BV2F(fmt, LOADW(width, x86_il_get_memaddr_bits(op.mem, bits, pc)));
}

/**
 * \brief Write the scalar float \p val (of format \p fmt) into the low bits of
 * the destination XMM register operand \p op, leaving the upper bits unmodified
 * (legacy SSE semantics).
 */
static RzILOpEffect *x86_il_set_scalar_floating_op(X86Op op, RZ_OWN RZ_NONNULL RzILOpFloat *val, RzFloatFormat fmt, int bits, ut64 pc) {
	ut8 width = x86_format_to_width(fmt);
	RzILOpBitVector *result = UNSIGNED(128, F2BV(val));
	RzILOpBitVector *old = x86_il_get_reg_bits(op.reg.value, bits, pc);
	/* Clear the low `width` bits of the old value while keeping the upper bits,
	 * then merge in the freshly computed scalar. */
	RzILOpBitVector *upper = SHIFTL0(SHIFTR0(old, UN(8, width)), UN(8, width));
	return x86_il_set_reg_bits(op.reg.value, LOGOR(upper, result), bits);
}

/* Scalar arithmetic: ADDSD, ADDSS, SUBSD, SUBSS, MULSD, MULSS, DIVSD, DIVSS */

typedef RzILOpFloat *(*X86ILFloatBinOp)(RzFloatRMode rmode, RZ_NONNULL RzILOpFloat *x, RZ_NONNULL RzILOpFloat *y);

/**
 * \brief Lift scalar floating-point arithmetic (`dest[scalar] = dest[scalar] <op> src[scalar]`;
 * upper bits of dest preserved).
 */
static RzILOpEffect *x86_il_sse_scalar_arith(const X86ILIns *ins, ut64 pc, RzAnalysis *analysis, RzFloatFormat fmt, X86ILFloatBinOp op_fn) {
	if (!x86_il_check_scalar_xmm_binop(ins, analysis)) {
		return NULL;
	}
	RzILOpFloat *dst = x86_il_get_scalar_floating_op(ins->operands[0], fmt, analysis->bits, pc);
	RzILOpFloat *src = x86_il_get_scalar_floating_op(ins->operands[1], fmt, analysis->bits, pc);
	RzILOpFloat *res = op_fn(RZ_FLOAT_RMODE_RNE, dst, src);
	return x86_il_set_scalar_floating_op(ins->operands[0], res, fmt, analysis->bits, pc);
}

/**
 * ADDSD
 * Add the low double precision floating point values
 */
IL_LIFTER(addsd) {
	return x86_il_sse_scalar_arith(ins, pc, analysis, RZ_FLOAT_IEEE754_BIN_64, rz_il_op_new_fadd);
}

/**
 * ADDSS
 * Add the low single precision floating point values
 */
IL_LIFTER(addss) {
	return x86_il_sse_scalar_arith(ins, pc, analysis, RZ_FLOAT_IEEE754_BIN_32, rz_il_op_new_fadd);
}

/**
 * SUBSD
 * Subtract the low double precision floating point values
 */
IL_LIFTER(subsd) {
	return x86_il_sse_scalar_arith(ins, pc, analysis, RZ_FLOAT_IEEE754_BIN_64, rz_il_op_new_fsub);
}

/**
 * SUBSS
 * Subtract the low single precision floating point values
 */
IL_LIFTER(subss) {
	return x86_il_sse_scalar_arith(ins, pc, analysis, RZ_FLOAT_IEEE754_BIN_32, rz_il_op_new_fsub);
}

/**
 * MULSD
 * Multiply the low double precision floating point values
 */
IL_LIFTER(mulsd) {
	return x86_il_sse_scalar_arith(ins, pc, analysis, RZ_FLOAT_IEEE754_BIN_64, rz_il_op_new_fmul);
}

/**
 * MULSS
 * Multiply the low single precision floating point values
 */
IL_LIFTER(mulss) {
	return x86_il_sse_scalar_arith(ins, pc, analysis, RZ_FLOAT_IEEE754_BIN_32, rz_il_op_new_fmul);
}

/**
 * DIVSD
 * Divide the low double precision floating point values
 */
IL_LIFTER(divsd) {
	return x86_il_sse_scalar_arith(ins, pc, analysis, RZ_FLOAT_IEEE754_BIN_64, rz_il_op_new_fdiv);
}

/**
 * DIVSS
 * Divide the low single precision floating point values
 */
IL_LIFTER(divss) {
	return x86_il_sse_scalar_arith(ins, pc, analysis, RZ_FLOAT_IEEE754_BIN_32, rz_il_op_new_fdiv);
}

/* Integer to scalar float: CVTSI2SD, CVTSI2SS */

/**
 * \brief Lift signed integer to scalar float conversion (`dest[scalar] = (float) signed_int(src)`;
 * upper bits of dest preserved).
 */
static RzILOpEffect *x86_il_sse_cvt_si2f(const X86ILIns *ins, ut64 pc, RzAnalysis *analysis, RzFloatFormat fmt) {
	if (!x86_il_is_bound_xmm_reg(ins->operands[0], analysis->bits)) {
		return NULL;
	}
	RzILOpBitVector *int_val = x86_il_get_op(1);
	RzILOpFloat *res = SINT2F(fmt, RZ_FLOAT_RMODE_RNE, int_val);
	return x86_il_set_scalar_floating_op(ins->operands[0], res, fmt, analysis->bits, pc);
}

/**
 * CVTSI2SD
 * Convert a signed integer to a double precision floating point value
 */
IL_LIFTER(cvtsi2sd) {
	return x86_il_sse_cvt_si2f(ins, pc, analysis, RZ_FLOAT_IEEE754_BIN_64);
}

/**
 * CVTSI2SS
 * Convert a signed integer to a single precision floating point value
 */
IL_LIFTER(cvtsi2ss) {
	return x86_il_sse_cvt_si2f(ins, pc, analysis, RZ_FLOAT_IEEE754_BIN_32);
}

/* Scalar float to integer: CVTSD2SI, CVTSS2SI, CVTTSD2SI, CVTTSS2SI */

/**
 * \brief Lift scalar float to signed integer conversion (`dest = (signed int) src[scalar]`,
 * rounded using \p rmode).
 */
static RzILOpEffect *x86_il_sse_cvt_f2si(const X86ILIns *ins, ut64 pc, RzAnalysis *analysis, RzFloatFormat fmt, RzFloatRMode rmode) {
	if (!x86_il_is_scalar_xmm_op(ins->operands[1], analysis->bits)) {
		return NULL;
	}
	RzILOpFloat *f = x86_il_get_scalar_floating_op(ins->operands[1], fmt, analysis->bits, pc);
	ut32 width = ins->operands[0].size * BITS_PER_BYTE;
	ILPureEffectPair conv = x86_il_int_from_floating_rmode(fmt, width, rmode, f);
	return SEQ2(conv.eff, x86_il_set_op(0, conv.val));
}

/**
 * CVTSD2SI
 * Convert a double precision floating point value to a signed integer
 */
IL_LIFTER(cvtsd2si) {
	return x86_il_sse_cvt_f2si(ins, pc, analysis, RZ_FLOAT_IEEE754_BIN_64, RZ_FLOAT_RMODE_RNE);
}

/**
 * CVTSS2SI
 * Convert a single precision floating point value to a signed integer
 */
IL_LIFTER(cvtss2si) {
	return x86_il_sse_cvt_f2si(ins, pc, analysis, RZ_FLOAT_IEEE754_BIN_32, RZ_FLOAT_RMODE_RNE);
}

/**
 * CVTTSD2SI
 * Convert (with truncation) a double precision floating point value to a signed integer
 */
IL_LIFTER(cvttsd2si) {
	return x86_il_sse_cvt_f2si(ins, pc, analysis, RZ_FLOAT_IEEE754_BIN_64, RZ_FLOAT_RMODE_RTZ);
}

/**
 * CVTTSS2SI
 * Convert (with truncation) a single precision floating point value to a signed integer
 */
IL_LIFTER(cvttss2si) {
	return x86_il_sse_cvt_f2si(ins, pc, analysis, RZ_FLOAT_IEEE754_BIN_32, RZ_FLOAT_RMODE_RTZ);
}

/* Scalar float to scalar float: CVTSD2SS, CVTSS2SD */

/**
 * \brief Lift scalar float-to-float conversion (`dest[scalar] = convert(src[scalar])`
 * from \p src_fmt to \p dst_fmt).
 */
static RzILOpEffect *x86_il_sse_cvt_f2f(const X86ILIns *ins, ut64 pc, RzAnalysis *analysis, RzFloatFormat src_fmt, RzFloatFormat dst_fmt) {
	if (!x86_il_check_scalar_xmm_binop(ins, analysis)) {
		return NULL;
	}
	RzILOpFloat *f = x86_il_get_scalar_floating_op(ins->operands[1], src_fmt, analysis->bits, pc);
	RzILOpFloat *res = FCONVERT(dst_fmt, RZ_FLOAT_RMODE_RNE, f);
	return x86_il_set_scalar_floating_op(ins->operands[0], res, dst_fmt, analysis->bits, pc);
}

/**
 * CVTSD2SS
 * Convert a double precision floating point value to a single precision floating point value
 */
IL_LIFTER(cvtsd2ss) {
	return x86_il_sse_cvt_f2f(ins, pc, analysis, RZ_FLOAT_IEEE754_BIN_64, RZ_FLOAT_IEEE754_BIN_32);
}

/**
 * CVTSS2SD
 * Convert a single precision floating point value to a double precision floating point value
 */
IL_LIFTER(cvtss2sd) {
	return x86_il_sse_cvt_f2f(ins, pc, analysis, RZ_FLOAT_IEEE754_BIN_32, RZ_FLOAT_IEEE754_BIN_64);
}

/* Scalar comparisons: COMISD, COMISS, UCOMISD, UCOMISS and their VEX versions */

/**
 * \brief Compare the low scalar floats of the two operands and set the EFLAGS.
 *
 * | result        | ZF | PF | CF |
 * | unordered     |  1 |  1 |  1 |
 * | first greater |  0 |  0 |  0 |
 * | first smaller |  0 |  0 |  1 |
 * | equal         |  1 |  0 |  0 |
 *
 * OF, SF and AF are cleared. The operands are unordered when one of them is a NaN.
 *
 * \param ins The instruction to lift.
 * \param pc The address of the instruction.
 * \param analysis The current RzAnalysis.
 * \param fmt The format of the operands.
 *
 * \return The effect which sets the flags.
 */
static RZ_OWN RzILOpEffect *x86_il_scalar_compare(RZ_NONNULL const X86ILIns *ins, ut64 pc, RZ_NONNULL RzAnalysis *analysis, RzFloatFormat fmt) {
	if (!x86_il_check_scalar_xmm_binop(ins, analysis) ||
		ins->structure->encoding == ZYDIS_INSTRUCTION_ENCODING_EVEX) {
		return NULL;
	}
	/* The operands are saved, so the memory is read only once. */
	RzILOpEffect *op1 = SETL("_op1", x86_il_get_scalar_floating_op(ins->operands[0], fmt, analysis->bits, pc));
	RzILOpEffect *op2 = SETL("_op2", x86_il_get_scalar_floating_op(ins->operands[1], fmt, analysis->bits, pc));
	RzILOpEffect *unordered = SETL("_unordered", OR(IS_FNAN(VARL("_op1")), IS_FNAN(VARL("_op2"))));

	RzILOpBool *equal = INV(OR(FORDER(VARL("_op1"), VARL("_op2")), FORDER(VARL("_op2"), VARL("_op1"))));
	RzILOpEffect *set_flags = SEQ3(
		SETG(EFLAGS(ZF), OR(VARL("_unordered"), equal)),
		SETG(EFLAGS(PF), VARL("_unordered")),
		SETG(EFLAGS(CF), OR(VARL("_unordered"), FORDER(VARL("_op1"), VARL("_op2")))));
	RzILOpEffect *clear_flags = SEQ3(
		SETG(EFLAGS(OF), IL_FALSE),
		SETG(EFLAGS(SF), IL_FALSE),
		SETG(EFLAGS(AF), IL_FALSE));

	return SEQ5(op1, op2, unordered, set_flags, clear_flags);
}

/**
 * COMISD, UCOMISD, VCOMISD, VUCOMISD
 * Compare the low double precision floating point values and set the EFLAGS
 */
IL_LIFTER(comisd) {
	return x86_il_scalar_compare(ins, pc, analysis, RZ_FLOAT_IEEE754_BIN_64);
}

/**
 * COMISS, UCOMISS, VCOMISS, VUCOMISS
 * Compare the low single precision floating point values and set the EFLAGS
 */
IL_LIFTER(comiss) {
	return x86_il_scalar_compare(ins, pc, analysis, RZ_FLOAT_IEEE754_BIN_32);
}

/* Packed 128-bit integer SSE2 / SSSE3 instructions */

#define X86_XMM_BITS             128
#define X86_XMM_BYTES            (X86_XMM_BITS / BITS_PER_BYTE)
#define X86_XMM_HALF_BITS        64
#define X86_XMM_HALF_BYTES       (X86_XMM_HALF_BITS / BITS_PER_BYTE)
#define X86_PSHUFD_HALF_LANES    2
#define X86_PSHUFD_SEL_BITS      2
#define X86_PSHUFD_SEL_MASK      0x3
#define X86_PSHUFB_HALF_IDX_MASK 0x07
#define X86_PSHUFB_HI_HALF_BIT   0x08
#define X86_BYTE_BIT_SHIFT       3

/**
 * \brief Check whether \p op is a supported 128-bit XMM register or memory operand
 * in the given \p bits mode.
 */
static bool x86_il_is_xmm128_op(X86Op op, int bits) {
	if (bits < 32) {
		return false;
	}
	return x86_il_is_bound_xmm_reg(op, bits) || (op.type == X86_OP_MEM && op.size == X86_XMM_BYTES);
}

/**
 * \brief Read a 128-bit XMM register or memory operand \p op as a bitvector.
 */
static RzILOpBitVector *x86_il_get_xmm128_op(X86Op op, int bits, ut64 pc) {
	if (op.type == X86_OP_REG) {
		return x86_il_get_reg_bits(op.reg.value, bits, pc);
	}
	return LOADW(X86_XMM_BITS, x86_il_get_memaddr_bits(op.mem, bits, pc));
}

/**
 * \brief Write a 128-bit bitvector \p val into XMM register or memory operand \p op.
 */
static RzILOpEffect *x86_il_set_xmm128_op(X86Op op, RZ_OWN RZ_NONNULL RzILOpBitVector *val, int bits, ut64 pc) {
	if (op.type == X86_OP_REG) {
		return x86_il_set_reg_bits(op.reg.value, val, bits);
	}
	return x86_il_set_mem_bits(op.mem, val, bits, pc);
}

/**
 * \brief Extract lane \p idx of width \p lane_bits from 64-bit local variable \p name.
 */
static RzILOpBitVector *x86_il_extract_lane64(const char *name, ut32 idx, ut32 lane_bits) {
	if (idx == 0) {
		return CAST(lane_bits, IL_FALSE, VARLP(name));
	}
	return CAST(lane_bits, IL_FALSE, SHIFTR0(VARLP(name), U8((ut8)(idx * lane_bits))));
}

/**
 * \brief Wrap \p body in `let` bindings splitting 128-bit \p val into 64-bit low/high halves.
 */
static RzILOpBitVector *x86_il_let_xmm_halves(const char *full_name, const char *lo_name,
	const char *hi_name, RZ_OWN RZ_NONNULL RzILOpBitVector *val, RZ_OWN RZ_NONNULL RzILOpBitVector *body) {
	return LET(full_name, val,
		LET(lo_name, CAST(X86_XMM_HALF_BITS, IL_FALSE, VARLP(full_name)),
			LET(hi_name, CAST(X86_XMM_HALF_BITS, IL_FALSE, SHIFTR0(VARLP(full_name), U8(X86_XMM_HALF_BITS))), body)));
}

/**
 * MOVDQA, MOVDQU, MOVAPS, MOVUPS
 * Move 128-bit packed data between XMM registers and 128-bit memory operands.
 */
IL_LIFTER(sse_mov128) {
	if (!x86_il_is_xmm128_op(ins->operands[0], analysis->bits) ||
		!x86_il_is_xmm128_op(ins->operands[1], analysis->bits)) {
		return NULL;
	}
	RzILOpBitVector *src = x86_il_get_xmm128_op(ins->operands[1], analysis->bits, pc);
	return x86_il_set_xmm128_op(ins->operands[0], src, analysis->bits, pc);
}

/**
 * \brief Validate a 128-bit XMM register-destination binary op (rejects 16-bit, MMX, and unbound XMM).
 */
static bool x86_il_check_xmm_binop(const X86ILIns *ins, const RzAnalysis *analysis) {
	return x86_il_is_bound_xmm_reg(ins->operands[0], analysis->bits) &&
		x86_il_is_xmm128_op(ins->operands[1], analysis->bits);
}

typedef RzILOpBitVector *(*X86ILBitvBinOp)(RZ_NONNULL RzILOpBitVector *x, RZ_NONNULL RzILOpBitVector *y);

/**
 * \brief Build the bitwise AND-NOT expression `(~dst) & src` for `PANDN`.
 */
static RzILOpBitVector *x86_il_op_log_andnot(RZ_NONNULL RzILOpBitVector *dst, RZ_NONNULL RzILOpBitVector *src) {
	return LOGAND(LOGNOT(dst), src);
}

/**
 * \brief Lift a 128-bit bitwise binary op (`PXOR`, `PAND`, `PANDN`, `POR`) on XMM operands.
 */
static RzILOpEffect *x86_il_sse_packed_bitwise(const X86ILIns *ins, ut64 pc, RzAnalysis *analysis, X86ILBitvBinOp op_fn) {
	if (!x86_il_check_xmm_binop(ins, analysis)) {
		return NULL;
	}
	RzILOpBitVector *dst = x86_il_get_xmm128_op(ins->operands[0], analysis->bits, pc);
	RzILOpBitVector *src = x86_il_get_xmm128_op(ins->operands[1], analysis->bits, pc);
	return x86_il_set_xmm128_op(ins->operands[0], op_fn(dst, src), analysis->bits, pc);
}

/**
 * PXOR
 * Bitwise logical XOR of 128-bit XMM operands.
 */
IL_LIFTER(pxor) {
	return x86_il_sse_packed_bitwise(ins, pc, analysis, rz_il_op_new_log_xor);
}

/**
 * PAND
 * Bitwise logical AND of 128-bit XMM operands.
 */
IL_LIFTER(pand) {
	return x86_il_sse_packed_bitwise(ins, pc, analysis, rz_il_op_new_log_and);
}

/**
 * PANDN
 * Bitwise logical AND NOT (`(~dst) & src`) of 128-bit XMM operands.
 */
IL_LIFTER(pandn) {
	return x86_il_sse_packed_bitwise(ins, pc, analysis, x86_il_op_log_andnot);
}

/**
 * POR
 * Bitwise logical OR of 128-bit XMM operands.
 */
IL_LIFTER(por) {
	return x86_il_sse_packed_bitwise(ins, pc, analysis, rz_il_op_new_log_or);
}

/**
 * \brief Compute one 64-bit half of lane-wise packed integer addition or subtraction.
 */
static RzILOpBitVector *x86_il_sse_packed_arith_half(const char *dst_half, const char *src_half, ut32 lane_bits, bool is_sub) {
	ut32 half_lanes = X86_XMM_HALF_BITS / lane_bits;
	RzILOpBitVector *acc = NULL;
	for (ut32 i = 0; i < half_lanes; i++) {
		RzILOpBitVector *ld = x86_il_extract_lane64(dst_half, i, lane_bits);
		RzILOpBitVector *ls = x86_il_extract_lane64(src_half, i, lane_bits);
		RzILOpBitVector *res = is_sub ? SUB(ld, ls) : ADD(ld, ls);
		acc = acc ? APPEND(res, acc) : res;
	}
	return acc;
}

/**
 * \brief Lift lane-wise packed integer addition or subtraction across 128-bit XMM operands.
 */
static RzILOpEffect *x86_il_sse_packed_arith(const X86ILIns *ins, ut64 pc, RzAnalysis *analysis, ut32 lane_bits, bool is_sub) {
	if (!x86_il_check_xmm_binop(ins, analysis)) {
		return NULL;
	}
	RzILOpBitVector *dst = x86_il_get_xmm128_op(ins->operands[0], analysis->bits, pc);
	RzILOpBitVector *src = x86_il_get_xmm128_op(ins->operands[1], analysis->bits, pc);
	RzILOpBitVector *val;
	if (lane_bits == X86_XMM_HALF_BITS) {
		RzILOpBitVector *dlo = CAST(X86_XMM_HALF_BITS, IL_FALSE, VARLP("_dst"));
		RzILOpBitVector *slo = CAST(X86_XMM_HALF_BITS, IL_FALSE, VARLP("_src"));
		RzILOpBitVector *dhi = CAST(X86_XMM_HALF_BITS, IL_FALSE, SHIFTR0(VARLP("_dst"), U8(X86_XMM_HALF_BITS)));
		RzILOpBitVector *shi = CAST(X86_XMM_HALF_BITS, IL_FALSE, SHIFTR0(VARLP("_src"), U8(X86_XMM_HALF_BITS)));
		RzILOpBitVector *lo64 = is_sub ? SUB(dlo, slo) : ADD(dlo, slo);
		RzILOpBitVector *hi64 = is_sub ? SUB(dhi, shi) : ADD(dhi, shi);
		val = LET("_dst", dst, LET("_src", src, APPEND(hi64, lo64)));
	} else {
		RzILOpBitVector *lo64 = x86_il_sse_packed_arith_half("_dst_lo", "_src_lo", lane_bits, is_sub);
		RzILOpBitVector *hi64 = x86_il_sse_packed_arith_half("_dst_hi", "_src_hi", lane_bits, is_sub);
		val = x86_il_let_xmm_halves("_dst", "_dst_lo", "_dst_hi", dst,
			x86_il_let_xmm_halves("_src", "_src_lo", "_src_hi", src, APPEND(hi64, lo64)));
	}
	return x86_il_set_xmm128_op(ins->operands[0], val, analysis->bits, pc);
}

/**
 * PADDB
 * Packed byte integer addition (16 x 8-bit lanes).
 */
IL_LIFTER(paddb) {
	return x86_il_sse_packed_arith(ins, pc, analysis, 8, false);
}

/**
 * PADDW
 * Packed word integer addition (8 x 16-bit lanes).
 */
IL_LIFTER(paddw) {
	return x86_il_sse_packed_arith(ins, pc, analysis, 16, false);
}

/**
 * PADDD
 * Packed doubleword integer addition (4 x 32-bit lanes).
 */
IL_LIFTER(paddd) {
	return x86_il_sse_packed_arith(ins, pc, analysis, 32, false);
}

/**
 * PADDQ
 * Packed quadword integer addition (2 x 64-bit lanes).
 */
IL_LIFTER(paddq) {
	return x86_il_sse_packed_arith(ins, pc, analysis, 64, false);
}

/**
 * PSUBB
 * Packed byte integer subtraction (16 x 8-bit lanes).
 */
IL_LIFTER(psubb) {
	return x86_il_sse_packed_arith(ins, pc, analysis, 8, true);
}

/**
 * PSUBW
 * Packed word integer subtraction (8 x 16-bit lanes).
 */
IL_LIFTER(psubw) {
	return x86_il_sse_packed_arith(ins, pc, analysis, 16, true);
}

/**
 * PSUBD
 * Packed doubleword integer subtraction (4 x 32-bit lanes).
 */
IL_LIFTER(psubd) {
	return x86_il_sse_packed_arith(ins, pc, analysis, 32, true);
}

/**
 * PSUBQ
 * Packed quadword integer subtraction (2 x 64-bit lanes).
 */
IL_LIFTER(psubq) {
	return x86_il_sse_packed_arith(ins, pc, analysis, 64, true);
}

/**
 * \brief Compute one 64-bit half of byte-wise equality comparison (`PCMPEQB`).
 */
static RzILOpBitVector *x86_il_pcmpeqb_half(const char *dst_half, const char *src_half) {
	RzILOpBitVector *acc = NULL;
	for (ut32 i = 0; i < X86_XMM_HALF_BYTES; i++) {
		RzILOpBitVector *ld = x86_il_extract_lane64(dst_half, i, 8);
		RzILOpBitVector *ls = x86_il_extract_lane64(src_half, i, 8);
		RzILOpBitVector *res = ITE(EQ(ld, ls), U8(0xff), U8(0x00));
		acc = acc ? APPEND(res, acc) : res;
	}
	return acc;
}

/**
 * PCMPEQB
 * Compare packed bytes for equality (each lane becomes 0xff if equal, else 0x00).
 */
IL_LIFTER(pcmpeqb) {
	if (!x86_il_check_xmm_binop(ins, analysis)) {
		return NULL;
	}
	RzILOpBitVector *lo64 = x86_il_pcmpeqb_half("_dst_lo", "_src_lo");
	RzILOpBitVector *hi64 = x86_il_pcmpeqb_half("_dst_hi", "_src_hi");
	RzILOpBitVector *dst = x86_il_get_xmm128_op(ins->operands[0], analysis->bits, pc);
	RzILOpBitVector *src = x86_il_get_xmm128_op(ins->operands[1], analysis->bits, pc);
	RzILOpBitVector *val = x86_il_let_xmm_halves("_dst", "_dst_lo", "_dst_hi", dst,
		x86_il_let_xmm_halves("_src", "_src_lo", "_src_hi", src, APPEND(hi64, lo64)));
	return x86_il_set_xmm128_op(ins->operands[0], val, analysis->bits, pc);
}

/**
 * \brief Extract one 32-bit lane selected by 2-bit index \p sel from `_src_lo`/`_src_hi`.
 */
static RzILOpBitVector *x86_il_pshufd_lane(ut32 sel) {
	const char *half = (sel < X86_PSHUFD_HALF_LANES) ? "_src_lo" : "_src_hi";
	return x86_il_extract_lane64(half, sel & 1, 32);
}

/**
 * PSHUFD
 * Shuffle packed doublewords according to 8-bit immediate order selector.
 */
IL_LIFTER(pshufd) {
	if (!x86_il_check_xmm_binop(ins, analysis) || ins->operands[2].type != X86_OP_IMM) {
		return NULL;
	}
	ut8 order = (ut8)ins->operands[2].imm.value.u;
	RzILOpBitVector *l0 = x86_il_pshufd_lane(order & X86_PSHUFD_SEL_MASK);
	RzILOpBitVector *l1 = x86_il_pshufd_lane((order >> X86_PSHUFD_SEL_BITS) & X86_PSHUFD_SEL_MASK);
	RzILOpBitVector *l2 = x86_il_pshufd_lane((order >> (X86_PSHUFD_SEL_BITS * 2)) & X86_PSHUFD_SEL_MASK);
	RzILOpBitVector *l3 = x86_il_pshufd_lane((order >> (X86_PSHUFD_SEL_BITS * 3)) & X86_PSHUFD_SEL_MASK);
	RzILOpBitVector *lo64 = APPEND(l1, l0);
	RzILOpBitVector *hi64 = APPEND(l3, l2);
	RzILOpBitVector *src = x86_il_get_xmm128_op(ins->operands[1], analysis->bits, pc);
	RzILOpBitVector *val = x86_il_let_xmm_halves("_src", "_src_lo", "_src_hi", src, APPEND(hi64, lo64));
	return x86_il_set_xmm128_op(ins->operands[0], val, analysis->bits, pc);
}

/**
 * \brief Compute one 64-bit half of `PSHUFB` using 64-bit `_dst_lo`/`_dst_hi` selections.
 */
static RzILOpBitVector *x86_il_pshufb_half(const char *src_half) {
	RzILOpBitVector *acc = NULL;
	for (ut32 i = 0; i < X86_XMM_HALF_BYTES; i++) {
		RzILOpBitVector *ctrl = x86_il_extract_lane64(src_half, i, 8);
		RzILOpBitVector *dst_half = ITE(NON_ZERO(LOGAND(VARLP("_c"), U8(X86_PSHUFB_HI_HALF_BIT))),
			VARLP("_dst_hi"), VARLP("_dst_lo"));
		RzILOpBitVector *shift = SHIFTL0(LOGAND(VARLP("_c"), U8(X86_PSHUFB_HALF_IDX_MASK)), U8(X86_BYTE_BIT_SHIFT));
		RzILOpBitVector *picked = CAST(8, IL_FALSE, SHIFTR0(dst_half, shift));
		RzILOpBitVector *byte_val = LET("_c", ctrl, ITE(MSB(VARLP("_c")), U8(0x00), picked));
		acc = acc ? APPEND(byte_val, acc) : byte_val;
	}
	return acc;
}

/**
 * PSHUFB
 * Packed shuffle bytes in place using control mask bytes in source operand.
 */
IL_LIFTER(pshufb) {
	if (!x86_il_check_xmm_binop(ins, analysis)) {
		return NULL;
	}
	RzILOpBitVector *lo64 = x86_il_pshufb_half("_src_lo");
	RzILOpBitVector *hi64 = x86_il_pshufb_half("_src_hi");
	RzILOpBitVector *dst = x86_il_get_xmm128_op(ins->operands[0], analysis->bits, pc);
	RzILOpBitVector *src = x86_il_get_xmm128_op(ins->operands[1], analysis->bits, pc);
	RzILOpBitVector *val = x86_il_let_xmm_halves("_dst", "_dst_lo", "_dst_hi", dst,
		x86_il_let_xmm_halves("_src", "_src_lo", "_src_hi", src, APPEND(hi64, lo64)));
	return x86_il_set_xmm128_op(ins->operands[0], val, analysis->bits, pc);
}

#undef X86_BYTE_BIT_SHIFT
#undef X86_PSHUFB_HI_HALF_BIT
#undef X86_PSHUFB_HALF_IDX_MASK
#undef X86_PSHUFD_SEL_MASK
#undef X86_PSHUFD_SEL_BITS
#undef X86_PSHUFD_HALF_LANES
#undef X86_XMM_HALF_BYTES
#undef X86_XMM_HALF_BITS
#undef X86_XMM_BYTES
#undef X86_XMM_BITS

#include <rz_il/rz_il_opbuilder_end.h>
