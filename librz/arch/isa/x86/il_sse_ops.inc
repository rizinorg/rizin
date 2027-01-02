// SPDX-FileCopyrightText: 2025 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file il_sse_ops.inc
 *
 * Contains the IL implementations for x86 SSE/SSE2/SSSE3/SSE4.1 instructions:
 *  - Scalar floating-point arithmetic, conversions, and comparisons (`*sd`, `*ss`,
 *    `cvt*`, `comis*`, `ucomis*`).
 *  - 128-bit packed moves, bitwise logic, packed integer arithmetic, compares,
 *    blends, min/max, unpacks/saturating packs, shuffles, multiplies, saturating
 *    add/sub, masks, lane extract/insert, zero/sign-extending loads, shifts, and
 *    packed/scalar floating-point compares, sqrt, min/max, and arithmetic.
 *
 * Legacy (non-VEX) scalar encodings leave the upper bits of the destination XMM
 * register unmodified, which is what these lifters emulate.
 *
 * Rounding follows the MXCSR default (round to nearest, ties to even). MXCSR is
 * not modelled here, so a different rounding mode programmed into MXCSR is not
 * reflected, the same way the rest of the x86 lifter does not model every
 * control register.
 *
 * References:
 *  - Intel 64 and IA-32 Architectures Software Developer's Manual, Volume 2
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
	if (!x86_il_check_scalar_xmm_binop(ins, analysis)) {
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
#define X86_PSHUFW_HALF_LANES    4
#define X86_SHUFPS_SHIFT_L1      2
#define X86_SHUFPS_SHIFT_L2      4
#define X86_SHUFPS_SHIFT_L3      6
#define X86_PMADDWD_PAIRS        4
#define X86_FCMP_BASE_MASK       0x3
#define X86_FCMP_NEG_BIT         0x4
#define X86_FCMP_PRED_MASK       0x7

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
 * \brief Extract lane \p idx of width \p lane_bits from local variable \p name.
 */
static RzILOpBitVector *x86_il_extract_lane(const char *name, ut32 idx, ut32 lane_bits) {
	if (idx == 0) {
		return CAST(lane_bits, IL_FALSE, VARLP(name));
	}
	return CAST(lane_bits, IL_FALSE, SHIFTR0(VARLP(name), U8((ut8)(idx * lane_bits))));
}

/**
 * \brief Extract lane \p idx of width \p lane_bits from \p name and sign-extend to \p wide_bits.
 *
 * When \p idx > 0, binds the extracted lane via `let` so `SIGNED` does not duplicate the shift.
 */
static RzILOpBitVector *x86_il_extract_lane_signed(const char *name, ut32 idx, ut32 lane_bits, ut32 wide_bits) {
	RzILOpBitVector *lane = x86_il_extract_lane(name, idx, lane_bits);
	if (idx == 0) {
		return SIGNED(wide_bits, lane);
	}
	return LET("_sl", lane, SIGNED(wide_bits, VARLP("_sl")));
}

/**
 * \brief Extract lane \p idx of width \p lane_bits from 64-bit local variable \p name.
 */
static RzILOpBitVector *x86_il_extract_lane64(const char *name, ut32 idx, ut32 lane_bits) {
	return x86_il_extract_lane(name, idx, lane_bits);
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
 * MOVDQA, MOVDQU, MOVAPS, MOVUPS, MOVAPD, MOVUPD, MOVNTDQ, MOVNTDQA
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
 * \brief Lift `MOVD` (32-bit) and `MOVQ` (64-bit) moves involving XMM registers.
 *
 * Writing to an XMM register zero-extends the upper bits to 128 bits.
 * Writing to a GPR or memory operand writes the low \p width_bits bits
 * (32-bit GPR writes in 64-bit mode zero-extend to 64 bits via `x86_il_set_op`).
 */
static RzILOpEffect *x86_il_sse_mov_scalar_int(const X86ILIns *ins, ut64 pc, RzAnalysis *analysis, ut32 width_bits) {
	bool dst_xmm = x86_il_is_bound_xmm_reg(ins->operands[0], analysis->bits);
	bool src_xmm = x86_il_is_bound_xmm_reg(ins->operands[1], analysis->bits);
	if (!dst_xmm && !src_xmm) {
		return NULL;
	}
	if (dst_xmm) {
		RzILOpBitVector *val = src_xmm
			? CAST(width_bits, IL_FALSE, x86_il_get_reg_bits(ins->operands[1].reg.value, analysis->bits, pc))
			: x86_il_get_op(1);
		return x86_il_set_reg_bits(ins->operands[0].reg.value, UNSIGNED(128, val), analysis->bits);
	}
	RzILOpBitVector *val = CAST(width_bits, IL_FALSE, x86_il_get_reg_bits(ins->operands[1].reg.value, analysis->bits, pc));
	return x86_il_set_op(0, val);
}

/**
 * MOVD
 * Move doubleword between XMM register and 32-bit GPR or memory operand.
 */
IL_LIFTER(movd) {
	return x86_il_sse_mov_scalar_int(ins, pc, analysis, 32);
}

/**
 * MOVQ
 * Move quadword between XMM register and XMM/64-bit GPR/memory operand.
 */
IL_LIFTER(movq) {
	return x86_il_sse_mov_scalar_int(ins, pc, analysis, 64);
}

/**
 * \brief Lift scalar SSE `MOVSS` (32-bit) and `MOVSD` (64-bit).
 *
 * Register-to-register moves preserve the upper bits of the destination XMM;
 * memory loads zero-extend to 128 bits; memory stores write the low scalar.
 */
static RzILOpEffect *x86_il_sse_mov_scalar(const X86ILIns *ins, ut64 pc, RzAnalysis *analysis, ut32 width_bits) {
	bool dst_xmm = x86_il_is_bound_xmm_reg(ins->operands[0], analysis->bits);
	bool src_xmm = x86_il_is_bound_xmm_reg(ins->operands[1], analysis->bits);
	if (!dst_xmm && !src_xmm) {
		return NULL;
	}
	if (dst_xmm) {
		if (src_xmm) {
			RzILOpBitVector *low = CAST(width_bits, IL_FALSE,
				x86_il_get_reg_bits(ins->operands[1].reg.value, analysis->bits, pc));
			RzILOpBitVector *high = CAST(128 - width_bits, IL_FALSE,
				SHIFTR0(x86_il_get_reg_bits(ins->operands[0].reg.value, analysis->bits, pc), U8((ut8)width_bits)));
			return x86_il_set_reg_bits(ins->operands[0].reg.value, APPEND(high, low), analysis->bits);
		}
		if (ins->operands[1].type != X86_OP_MEM) {
			return NULL;
		}
		RzILOpBitVector *low = LOADW(width_bits, x86_il_get_memaddr_bits(ins->operands[1].mem, analysis->bits, pc));
		return x86_il_set_reg_bits(ins->operands[0].reg.value, UNSIGNED(128, low), analysis->bits);
	}
	if (ins->operands[0].type != X86_OP_MEM) {
		return NULL;
	}
	RzILOpBitVector *low = CAST(width_bits, IL_FALSE,
		x86_il_get_reg_bits(ins->operands[1].reg.value, analysis->bits, pc));
	return x86_il_set_mem_bits(ins->operands[0].mem, low, analysis->bits, pc);
}

/**
 * MOVSS
 * Move scalar single-precision floating-point value.
 */
IL_LIFTER(movss) {
	return x86_il_sse_mov_scalar(ins, pc, analysis, 32);
}

/**
 * MOVSD (string or SSE2 scalar double)
 * Dispatch SSE2 `movsd` (which always has at least one XMM register operand)
 * to `x86_il_sse_mov_scalar`, preserving string `movsd` (`A5`) otherwise.
 */
IL_LIFTER(sse_or_str_movsd) {
	if (ins->operands[0].type == X86_OP_REG || ins->operands[1].type == X86_OP_REG) {
		return x86_il_sse_mov_scalar(ins, pc, analysis, 64);
	}
	return x86_il_movsd(ins, pc, analysis, ctx);
}

/**
 * MOVDDUP
 * Duplicate low 64-bit lane from XMM/m64 into both 64-bit lanes of destination XMM.
 */
IL_LIFTER(movddup) {
	if (!x86_il_is_bound_xmm_reg(ins->operands[0], analysis->bits) ||
		!x86_il_is_scalar_xmm_op(ins->operands[1], analysis->bits)) {
		return NULL;
	}
	RzILOpBitVector *low = ins->operands[1].type == X86_OP_REG
		? CAST(64, IL_FALSE, x86_il_get_reg_bits(ins->operands[1].reg.value, analysis->bits, pc))
		: LOADW(64, x86_il_get_memaddr_bits(ins->operands[1].mem, analysis->bits, pc));
	RzILOpBitVector *val = LET("_lo", low, APPEND(VARLP("_lo"), VARLP("_lo")));
	return x86_il_set_reg_bits(ins->operands[0].reg.value, val, analysis->bits);
}

/**
 * MOVLHPS
 * Move low 64 bits of source XMM to high 64 bits of destination XMM (low 64 bits preserved).
 */
IL_LIFTER(movlhps) {
	if (!x86_il_is_bound_xmm_reg(ins->operands[0], analysis->bits) ||
		!x86_il_is_bound_xmm_reg(ins->operands[1], analysis->bits)) {
		return NULL;
	}
	RzILOpBitVector *dst_lo = CAST(64, IL_FALSE, x86_il_get_reg_bits(ins->operands[0].reg.value, analysis->bits, pc));
	RzILOpBitVector *src_lo = CAST(64, IL_FALSE, x86_il_get_reg_bits(ins->operands[1].reg.value, analysis->bits, pc));
	return x86_il_set_reg_bits(ins->operands[0].reg.value, APPEND(src_lo, dst_lo), analysis->bits);
}

/**
 * MOVHLPS
 * Move high 64 bits of source XMM to low 64 bits of destination XMM (high 64 bits preserved).
 */
IL_LIFTER(movhlps) {
	if (!x86_il_is_bound_xmm_reg(ins->operands[0], analysis->bits) ||
		!x86_il_is_bound_xmm_reg(ins->operands[1], analysis->bits)) {
		return NULL;
	}
	RzILOpBitVector *dst_hi = CAST(64, IL_FALSE,
		SHIFTR0(x86_il_get_reg_bits(ins->operands[0].reg.value, analysis->bits, pc), U8(64)));
	RzILOpBitVector *src_hi = CAST(64, IL_FALSE,
		SHIFTR0(x86_il_get_reg_bits(ins->operands[1].reg.value, analysis->bits, pc), U8(64)));
	return x86_il_set_reg_bits(ins->operands[0].reg.value, APPEND(dst_hi, src_hi), analysis->bits);
}

/**
 * \brief Lift `MOVLPS`/`MOVLPD` (\p high == false) and `MOVHPS`/`MOVHPD` (\p high == true).
 */
static RzILOpEffect *x86_il_sse_mov_half(const X86ILIns *ins, ut64 pc, RzAnalysis *analysis, bool high) {
	bool dst_xmm = x86_il_is_bound_xmm_reg(ins->operands[0], analysis->bits);
	bool src_xmm = x86_il_is_bound_xmm_reg(ins->operands[1], analysis->bits);
	if (!dst_xmm && !src_xmm) {
		return NULL;
	}
	if (dst_xmm) {
		if (ins->operands[1].type != X86_OP_MEM) {
			return NULL;
		}
		RzILOpBitVector *mem64 = LOADW(64, x86_il_get_memaddr_bits(ins->operands[1].mem, analysis->bits, pc));
		RzILOpBitVector *dst = x86_il_get_reg_bits(ins->operands[0].reg.value, analysis->bits, pc);
		RzILOpBitVector *val = high
			? APPEND(mem64, CAST(64, IL_FALSE, dst))
			: APPEND(CAST(64, IL_FALSE, SHIFTR0(dst, U8(64))), mem64);
		return x86_il_set_reg_bits(ins->operands[0].reg.value, val, analysis->bits);
	}
	if (ins->operands[0].type != X86_OP_MEM) {
		return NULL;
	}
	RzILOpBitVector *src = x86_il_get_reg_bits(ins->operands[1].reg.value, analysis->bits, pc);
	RzILOpBitVector *half = high
		? CAST(64, IL_FALSE, SHIFTR0(src, U8(64)))
		: CAST(64, IL_FALSE, src);
	return x86_il_set_mem_bits(ins->operands[0].mem, half, analysis->bits, pc);
}

/**
 * MOVLPS, MOVLPD
 * Move low 64-bit half between XMM register and m64 (preserving upper 64 bits on load).
 */
IL_LIFTER(movlps) {
	return x86_il_sse_mov_half(ins, pc, analysis, false);
}

/**
 * MOVHPS, MOVHPD
 * Move high 64-bit half between XMM register and m64 (preserving lower 64 bits on load).
 */
IL_LIFTER(movhps) {
	return x86_il_sse_mov_half(ins, pc, analysis, true);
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
 * PXOR, XORPS, XORPD
 * Bitwise logical XOR of 128-bit XMM operands.
 */
IL_LIFTER(pxor) {
	return x86_il_sse_packed_bitwise(ins, pc, analysis, rz_il_op_new_log_xor);
}

/**
 * PAND, ANDPS, ANDPD
 * Bitwise logical AND of 128-bit XMM operands.
 */
IL_LIFTER(pand) {
	return x86_il_sse_packed_bitwise(ins, pc, analysis, rz_il_op_new_log_and);
}

/**
 * PANDN, ANDNPS, ANDNPD
 * Bitwise logical AND NOT (`(~dst) & src`) of 128-bit XMM operands.
 */
IL_LIFTER(pandn) {
	return x86_il_sse_packed_bitwise(ins, pc, analysis, x86_il_op_log_andnot);
}

/**
 * POR, ORPS, ORPD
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
 * \brief Compute one 64-bit half of lane-wise packed integer comparison (`PCMPEQ*` / `PCMPGT*`).
 */
static RzILOpBitVector *x86_il_sse_packed_cmp_half(const char *dst_half, const char *src_half, ut32 lane_bits, bool is_gt) {
	ut32 half_lanes = X86_XMM_HALF_BITS / lane_bits;
	RzILOpBitVector *acc = NULL;
	for (ut32 i = 0; i < half_lanes; i++) {
		RzILOpBitVector *ld = x86_il_extract_lane64(dst_half, i, lane_bits);
		RzILOpBitVector *ls = x86_il_extract_lane64(src_half, i, lane_bits);
		RzILOpBool *cond = is_gt ? SGT(ld, ls) : EQ(ld, ls);
		RzILOpBitVector *res = ITE(cond, SN(lane_bits, -1), UN(lane_bits, 0));
		acc = acc ? APPEND(res, acc) : res;
	}
	return acc;
}

/**
 * \brief Lift lane-wise packed integer comparison (`PCMPEQ{B,W,D,Q}` and `PCMPGT{B,W,D,Q}`).
 *
 * Each lane becomes all-1s if the comparison holds, otherwise 0.
 * `PCMPGT*` performs a signed greater-than comparison.
 */
static RzILOpEffect *x86_il_sse_packed_cmp(const X86ILIns *ins, ut64 pc, RzAnalysis *analysis, ut32 lane_bits, bool is_gt) {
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
		RzILOpBitVector *lo64 = ITE(is_gt ? SGT(dlo, slo) : EQ(dlo, slo), SN(X86_XMM_HALF_BITS, -1), UN(X86_XMM_HALF_BITS, 0));
		RzILOpBitVector *hi64 = ITE(is_gt ? SGT(dhi, shi) : EQ(dhi, shi), SN(X86_XMM_HALF_BITS, -1), UN(X86_XMM_HALF_BITS, 0));
		val = LET("_dst", dst, LET("_src", src, APPEND(hi64, lo64)));
	} else {
		RzILOpBitVector *lo64 = x86_il_sse_packed_cmp_half("_dst_lo", "_src_lo", lane_bits, is_gt);
		RzILOpBitVector *hi64 = x86_il_sse_packed_cmp_half("_dst_hi", "_src_hi", lane_bits, is_gt);
		val = x86_il_let_xmm_halves("_dst", "_dst_lo", "_dst_hi", dst,
			x86_il_let_xmm_halves("_src", "_src_lo", "_src_hi", src, APPEND(hi64, lo64)));
	}
	return x86_il_set_xmm128_op(ins->operands[0], val, analysis->bits, pc);
}

/**
 * PCMPEQB
 * Compare packed bytes for equality (each lane becomes 0xff if equal, else 0x00).
 */
IL_LIFTER(pcmpeqb) {
	return x86_il_sse_packed_cmp(ins, pc, analysis, 8, false);
}

/**
 * PCMPEQW
 * Compare packed words for equality (each lane becomes 0xffff if equal, else 0x0000).
 */
IL_LIFTER(pcmpeqw) {
	return x86_il_sse_packed_cmp(ins, pc, analysis, 16, false);
}

/**
 * PCMPEQD
 * Compare packed doublewords for equality (each lane becomes 0xffffffff if equal, else 0).
 */
IL_LIFTER(pcmpeqd) {
	return x86_il_sse_packed_cmp(ins, pc, analysis, 32, false);
}

/**
 * PCMPEQQ
 * Compare packed quadwords for equality (each lane becomes all-1s if equal, else 0).
 */
IL_LIFTER(pcmpeqq) {
	return x86_il_sse_packed_cmp(ins, pc, analysis, 64, false);
}

/**
 * PCMPGTB
 * Compare packed signed bytes for greater-than.
 */
IL_LIFTER(pcmpgtb) {
	return x86_il_sse_packed_cmp(ins, pc, analysis, 8, true);
}

/**
 * PCMPGTW
 * Compare packed signed words for greater-than.
 */
IL_LIFTER(pcmpgtw) {
	return x86_il_sse_packed_cmp(ins, pc, analysis, 16, true);
}

/**
 * PCMPGTD
 * Compare packed signed doublewords for greater-than.
 */
IL_LIFTER(pcmpgtd) {
	return x86_il_sse_packed_cmp(ins, pc, analysis, 32, true);
}

/**
 * PCMPGTQ
 * Compare packed signed quadwords for greater-than.
 */
IL_LIFTER(pcmpgtq) {
	return x86_il_sse_packed_cmp(ins, pc, analysis, 64, true);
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

/**
 * PMOVMSKB
 * Create a 16-bit mask from the most significant bit of each byte lane in XMM,
 * zero-extended into the destination 32/64-bit GPR.
 */
IL_LIFTER(pmovmskb) {
	if (ins->operands[0].type != X86_OP_REG ||
		!x86_il_is_bound_xmm_reg(ins->operands[1], analysis->bits)) {
		return NULL;
	}
	RzILOpBitVector *acc = NULL;
	for (ut32 i = 0; i < 16; i++) {
		RzILOpBitVector *bit = BOOL_TO_BV(MSB(x86_il_extract_lane("_src", i, 8)), 1);
		acc = acc ? APPEND(bit, acc) : bit;
	}
	RzILOpBitVector *src = x86_il_get_reg_bits(ins->operands[1].reg.value, analysis->bits, pc);
	ut32 dst_bits = ins->operands[0].size * BITS_PER_BYTE;
	RzILOpBitVector *mask = UNSIGNED(dst_bits, LET("_src", src, acc));
	return x86_il_set_op(0, mask);
}

/**
 * \brief Lift `PEXTRB`, `PEXTRW`, `PEXTRD`, and `PEXTRQ` for a given \p lane_bits width.
 */
static RzILOpEffect *x86_il_sse_pextr(const X86ILIns *ins, ut64 pc, RzAnalysis *analysis, ut32 lane_bits) {
	if (!x86_il_is_bound_xmm_reg(ins->operands[1], analysis->bits) ||
		ins->operands[2].type != X86_OP_IMM ||
		(ins->operands[0].type != X86_OP_REG && ins->operands[0].type != X86_OP_MEM)) {
		return NULL;
	}
	ut32 lanes = 128 / lane_bits;
	ut32 idx = (ut32)ins->operands[2].imm.value.u & (lanes - 1);
	RzILOpBitVector *src = x86_il_get_reg_bits(ins->operands[1].reg.value, analysis->bits, pc);
	RzILOpBitVector *shifted = idx == 0 ? src : SHIFTR0(src, U8((ut8)(idx * lane_bits)));
	RzILOpBitVector *lane = CAST(lane_bits, IL_FALSE, shifted);
	if (ins->operands[0].type == X86_OP_REG) {
		ut32 dst_bits = ins->operands[0].size * BITS_PER_BYTE;
		if (dst_bits > lane_bits) {
			lane = UNSIGNED(dst_bits, lane);
		}
		return x86_il_set_reg_bits(ins->operands[0].reg.value, lane, analysis->bits);
	}
	return x86_il_set_mem_bits(ins->operands[0].mem, lane, analysis->bits, pc);
}

/**
 * PEXTRB
 * Extract byte lane from XMM register into GPR (zero-extended) or m8.
 */
IL_LIFTER(pextrb) {
	return x86_il_sse_pextr(ins, pc, analysis, 8);
}

/**
 * PEXTRW
 * Extract word lane from XMM register into GPR (zero-extended) or m16.
 */
IL_LIFTER(pextrw) {
	return x86_il_sse_pextr(ins, pc, analysis, 16);
}

/**
 * PEXTRD
 * Extract doubleword lane from XMM register into r32 or m32.
 */
IL_LIFTER(pextrd) {
	return x86_il_sse_pextr(ins, pc, analysis, 32);
}

/**
 * PEXTRQ
 * Extract quadword lane from XMM register into r64 or m64.
 */
IL_LIFTER(pextrq) {
	return x86_il_sse_pextr(ins, pc, analysis, 64);
}

/**
 * \brief Lift `PINSRB`, `PINSRW`, `PINSRD`, and `PINSRQ` for a given \p lane_bits width.
 */
static RzILOpEffect *x86_il_sse_pinsr(const X86ILIns *ins, ut64 pc, RzAnalysis *analysis, ut32 lane_bits) {
	if (!x86_il_is_bound_xmm_reg(ins->operands[0], analysis->bits) ||
		ins->operands[2].type != X86_OP_IMM ||
		(ins->operands[1].type != X86_OP_REG && ins->operands[1].type != X86_OP_MEM)) {
		return NULL;
	}
	ut32 lanes = X86_XMM_BITS / lane_bits;
	ut32 idx = (ut32)ins->operands[2].imm.value.u & (lanes - 1);
	ut8 shift = (ut8)(idx * lane_bits);
	RzILOpBitVector *val;
	if (ins->operands[1].type == X86_OP_REG) {
		RzILOpBitVector *raw = x86_il_get_reg_bits(ins->operands[1].reg.value, analysis->bits, pc);
		ut32 src_bits = ins->operands[1].size * BITS_PER_BYTE;
		val = src_bits == lane_bits ? raw : CAST(lane_bits, IL_FALSE, raw);
	} else {
		val = LOADW(lane_bits, x86_il_get_memaddr_bits(ins->operands[1].mem, analysis->bits, pc));
	}
	RzILOpBitVector *dst = x86_il_get_reg_bits(ins->operands[0].reg.value, analysis->bits, pc);
	ut64 lane_mask = lane_bits == X86_XMM_HALF_BITS ? UT64_MAX : ((1ULL << lane_bits) - 1ULL);
	ut64 lo_clear = shift < X86_XMM_HALF_BITS ? ~(lane_mask << shift) : UT64_MAX;
	ut64 hi_clear = shift >= X86_XMM_HALF_BITS ? ~(lane_mask << (shift - X86_XMM_HALF_BITS)) : UT64_MAX;
	RzILOpBitVector *clear_mask = APPEND(U64(hi_clear), U64(lo_clear));
	RzILOpBitVector *placed = UNSIGNED(X86_XMM_BITS, val);
	if (shift != 0) {
		placed = SHIFTL0(placed, U8(shift));
	}
	RzILOpBitVector *res = LOGOR(LOGAND(dst, clear_mask), placed);
	return x86_il_set_reg_bits(ins->operands[0].reg.value, res, analysis->bits);
}

/**
 * PINSRB
 * Insert byte from GPR/m8 into selected byte lane of destination XMM.
 */
IL_LIFTER(pinsrb) {
	return x86_il_sse_pinsr(ins, pc, analysis, 8);
}

/**
 * PINSRW
 * Insert word from GPR/m16 into selected word lane of destination XMM.
 */
IL_LIFTER(pinsrw) {
	return x86_il_sse_pinsr(ins, pc, analysis, 16);
}

/**
 * PINSRD
 * Insert doubleword from r32/m32 into selected doubleword lane of destination XMM.
 */
IL_LIFTER(pinsrd) {
	return x86_il_sse_pinsr(ins, pc, analysis, 32);
}

/**
 * PINSRQ
 * Insert quadword from r64/m64 into selected quadword lane of destination XMM.
 */
IL_LIFTER(pinsrq) {
	return x86_il_sse_pinsr(ins, pc, analysis, 64);
}

/**
 * \brief Lift SSE4.1 packed zero/sign-extending loads (`PMOVZX*` / `PMOVSX*`).
 */
static RzILOpEffect *x86_il_sse_pmovx(const X86ILIns *ins, ut64 pc, RzAnalysis *analysis, ut32 src_bits, ut32 dst_bits, bool is_signed) {
	if (!x86_il_is_bound_xmm_reg(ins->operands[0], analysis->bits) ||
		!x86_il_is_scalar_xmm_op(ins->operands[1], analysis->bits)) {
		return NULL;
	}
	ut32 lanes = 128 / dst_bits;
	ut32 total_src_bits = lanes * src_bits;
	RzILOpBitVector *src = ins->operands[1].type == X86_OP_REG
		? CAST(total_src_bits, IL_FALSE, x86_il_get_reg_bits(ins->operands[1].reg.value, analysis->bits, pc))
		: LOADW(total_src_bits, x86_il_get_memaddr_bits(ins->operands[1].mem, analysis->bits, pc));
	RzILOpBitVector *acc = NULL;
	for (ut32 i = 0; i < lanes; i++) {
		RzILOpBitVector *lane = x86_il_extract_lane("_src", i, src_bits);
		RzILOpBitVector *ext = is_signed ? SIGNED(dst_bits, lane) : UNSIGNED(dst_bits, lane);
		acc = acc ? APPEND(ext, acc) : ext;
	}
	RzILOpBitVector *val = LET("_src", src, acc);
	return x86_il_set_reg_bits(ins->operands[0].reg.value, val, analysis->bits);
}

/** PMOVZXBW: Zero-extend 8 packed bytes to 8 words. */
IL_LIFTER(pmovzxbw) {
	return x86_il_sse_pmovx(ins, pc, analysis, 8, 16, false);
}

/** PMOVZXBD: Zero-extend 4 packed bytes to 4 doublewords. */
IL_LIFTER(pmovzxbd) {
	return x86_il_sse_pmovx(ins, pc, analysis, 8, 32, false);
}

/** PMOVZXBQ: Zero-extend 2 packed bytes to 2 quadwords. */
IL_LIFTER(pmovzxbq) {
	return x86_il_sse_pmovx(ins, pc, analysis, 8, 64, false);
}

/** PMOVZXWD: Zero-extend 4 packed words to 4 doublewords. */
IL_LIFTER(pmovzxwd) {
	return x86_il_sse_pmovx(ins, pc, analysis, 16, 32, false);
}

/** PMOVZXWQ: Zero-extend 2 packed words to 2 quadwords. */
IL_LIFTER(pmovzxwq) {
	return x86_il_sse_pmovx(ins, pc, analysis, 16, 64, false);
}

/** PMOVZXDQ: Zero-extend 2 packed doublewords to 2 quadwords. */
IL_LIFTER(pmovzxdq) {
	return x86_il_sse_pmovx(ins, pc, analysis, 32, 64, false);
}

/** PMOVSXBW: Sign-extend 8 packed bytes to 8 words. */
IL_LIFTER(pmovsxbw) {
	return x86_il_sse_pmovx(ins, pc, analysis, 8, 16, true);
}

/** PMOVSXBD: Sign-extend 4 packed bytes to 4 doublewords. */
IL_LIFTER(pmovsxbd) {
	return x86_il_sse_pmovx(ins, pc, analysis, 8, 32, true);
}

/** PMOVSXBQ: Sign-extend 2 packed bytes to 2 quadwords. */
IL_LIFTER(pmovsxbq) {
	return x86_il_sse_pmovx(ins, pc, analysis, 8, 64, true);
}

/** PMOVSXWD: Sign-extend 4 packed words to 4 doublewords. */
IL_LIFTER(pmovsxwd) {
	return x86_il_sse_pmovx(ins, pc, analysis, 16, 32, true);
}

/** PMOVSXWQ: Sign-extend 2 packed words to 2 quadwords. */
IL_LIFTER(pmovsxwq) {
	return x86_il_sse_pmovx(ins, pc, analysis, 16, 64, true);
}

/** PMOVSXDQ: Sign-extend 2 packed doublewords to 2 quadwords. */
IL_LIFTER(pmovsxdq) {
	return x86_il_sse_pmovx(ins, pc, analysis, 32, 64, true);
}

typedef enum {
	X86_SSE_SHIFT_LEFT,
	X86_SSE_SHIFT_RIGHT_LOGICAL,
	X86_SSE_SHIFT_RIGHT_ARITH,
} X86SSEShiftKind;

/**
 * \brief Lift packed lane shifts (`PSLL{W,D,Q}`, `PSRL{W,D,Q}`, `PSRA{W,D}`).
 *
 * Supports both `imm8` and `xmm/m128` (64-bit unsigned count) forms.
 * Saturates counts >= \p lane_bits to \p lane_bits so 64-bit counts above 2^32
 * cannot wrap and logical/arithmetic shifts produce zero or sign-bit fill.
 */
static RzILOpEffect *x86_il_sse_packed_shift(const X86ILIns *ins, ut64 pc, RzAnalysis *analysis, ut32 lane_bits, X86SSEShiftKind kind) {
	if (!x86_il_is_bound_xmm_reg(ins->operands[0], analysis->bits)) {
		return NULL;
	}
	bool is_imm = ins->operands[1].type == X86_OP_IMM;
	ut8 imm_cnt = 0;
	RzILOpBitVector *cnt_expr = NULL;
	if (is_imm) {
		ut8 imm = (ut8)ins->operands[1].imm.value.u;
		if (kind != X86_SSE_SHIFT_RIGHT_ARITH && imm >= lane_bits) {
			return x86_il_set_reg_bits(ins->operands[0].reg.value, UN(X86_XMM_BITS, 0), analysis->bits);
		}
		imm_cnt = imm > lane_bits ? (ut8)lane_bits : imm;
	} else {
		if (!x86_il_is_xmm128_op(ins->operands[1], analysis->bits)) {
			return NULL;
		}
		RzILOpBitVector *src64 = CAST(64, IL_FALSE, x86_il_get_xmm128_op(ins->operands[1], analysis->bits, pc));
		cnt_expr = LET("_c64", src64,
			ITE(UGE(VARLP("_c64"), U64(lane_bits)), U8((ut8)lane_bits), CAST(8, IL_FALSE, VARLP("_c64"))));
	}
	ut32 lanes = X86_XMM_BITS / lane_bits;
	RzILOpBitVector *acc = NULL;
	for (ut32 i = 0; i < lanes; i++) {
		RzILOpBitVector *lane = x86_il_extract_lane("_dst", i, lane_bits);
		RzILOpBitVector *cnt = is_imm ? U8(imm_cnt) : VARLP("_cnt");
		RzILOpBitVector *res;
		if (kind == X86_SSE_SHIFT_LEFT) {
			res = SHIFTL0(lane, cnt);
		} else if (kind == X86_SSE_SHIFT_RIGHT_LOGICAL) {
			res = SHIFTR0(lane, cnt);
		} else {
			res = LET("_l", lane, SHIFTRA(VARLP("_l"), cnt));
		}
		acc = acc ? APPEND(res, acc) : res;
	}
	RzILOpBitVector *dst = x86_il_get_reg_bits(ins->operands[0].reg.value, analysis->bits, pc);
	RzILOpBitVector *val = is_imm ? LET("_dst", dst, acc) : LET("_dst", dst, LET("_cnt", cnt_expr, acc));
	return x86_il_set_reg_bits(ins->operands[0].reg.value, val, analysis->bits);
}

/** PSLLW: Packed shift words left logical. */
IL_LIFTER(psllw) {
	return x86_il_sse_packed_shift(ins, pc, analysis, 16, X86_SSE_SHIFT_LEFT);
}

/** PSLLD: Packed shift doublewords left logical. */
IL_LIFTER(pslld) {
	return x86_il_sse_packed_shift(ins, pc, analysis, 32, X86_SSE_SHIFT_LEFT);
}

/** PSLLQ: Packed shift quadwords left logical. */
IL_LIFTER(psllq) {
	return x86_il_sse_packed_shift(ins, pc, analysis, 64, X86_SSE_SHIFT_LEFT);
}

/** PSRLW: Packed shift words right logical. */
IL_LIFTER(psrlw) {
	return x86_il_sse_packed_shift(ins, pc, analysis, 16, X86_SSE_SHIFT_RIGHT_LOGICAL);
}

/** PSRLD: Packed shift doublewords right logical. */
IL_LIFTER(psrld) {
	return x86_il_sse_packed_shift(ins, pc, analysis, 32, X86_SSE_SHIFT_RIGHT_LOGICAL);
}

/** PSRLQ: Packed shift quadwords right logical. */
IL_LIFTER(psrlq) {
	return x86_il_sse_packed_shift(ins, pc, analysis, 64, X86_SSE_SHIFT_RIGHT_LOGICAL);
}

/** PSRAW: Packed shift words right arithmetic. */
IL_LIFTER(psraw) {
	return x86_il_sse_packed_shift(ins, pc, analysis, 16, X86_SSE_SHIFT_RIGHT_ARITH);
}

/** PSRAD: Packed shift doublewords right arithmetic. */
IL_LIFTER(psrad) {
	return x86_il_sse_packed_shift(ins, pc, analysis, 32, X86_SSE_SHIFT_RIGHT_ARITH);
}

/**
 * \brief Lift 128-bit double-quadword byte shifts (`PSLLDQ` and `PSRLDQ`).
 */
static RzILOpEffect *x86_il_sse_byte_shift(const X86ILIns *ins, ut64 pc, RzAnalysis *analysis, bool is_left) {
	if (!x86_il_is_bound_xmm_reg(ins->operands[0], analysis->bits) ||
		ins->operands[1].type != X86_OP_IMM) {
		return NULL;
	}
	ut8 count = (ut8)ins->operands[1].imm.value.u;
	if (count >= X86_XMM_BYTES) {
		return x86_il_set_reg_bits(ins->operands[0].reg.value, UN(X86_XMM_BITS, 0), analysis->bits);
	}
	ut8 bit_shift = (ut8)(count * BITS_PER_BYTE);
	RzILOpBitVector *dst = x86_il_get_reg_bits(ins->operands[0].reg.value, analysis->bits, pc);
	RzILOpBitVector *val = is_left ? SHIFTL0(dst, U8(bit_shift)) : SHIFTR0(dst, U8(bit_shift));
	return x86_il_set_reg_bits(ins->operands[0].reg.value, val, analysis->bits);
}

/** PSLLDQ: Shift 128-bit XMM register left logical by `imm8` bytes. */
IL_LIFTER(pslldq) {
	return x86_il_sse_byte_shift(ins, pc, analysis, true);
}

/** PSRLDQ: Shift 128-bit XMM register right logical by `imm8` bytes. */
IL_LIFTER(psrldq) {
	return x86_il_sse_byte_shift(ins, pc, analysis, false);
}

/**
 * PALIGNR
 * Concatenate `dst:src` (256 bits), shift right by `imm8` bytes, and store low 128 bits.
 */
IL_LIFTER(palignr) {
	if (!x86_il_check_xmm_binop(ins, analysis) ||
		ins->operands[2].type != X86_OP_IMM) {
		return NULL;
	}
	ut8 imm = (ut8)ins->operands[2].imm.value.u;
	if (imm >= X86_XMM_BYTES * 2) {
		return x86_il_set_reg_bits(ins->operands[0].reg.value, UN(X86_XMM_BITS, 0), analysis->bits);
	}
	if (imm == 0) {
		RzILOpBitVector *src = x86_il_get_xmm128_op(ins->operands[1], analysis->bits, pc);
		return x86_il_set_reg_bits(ins->operands[0].reg.value, src, analysis->bits);
	}
	if (imm >= X86_XMM_BYTES) {
		RzILOpBitVector *dst = x86_il_get_xmm128_op(ins->operands[0], analysis->bits, pc);
		RzILOpBitVector *val = imm == X86_XMM_BYTES
			? dst
			: SHIFTR0(dst, U8((ut8)((imm - X86_XMM_BYTES) * BITS_PER_BYTE)));
		return x86_il_set_reg_bits(ins->operands[0].reg.value, val, analysis->bits);
	}
	RzILOpBitVector *dst = x86_il_get_xmm128_op(ins->operands[0], analysis->bits, pc);
	RzILOpBitVector *src = x86_il_get_xmm128_op(ins->operands[1], analysis->bits, pc);
	RzILOpBitVector *val = CAST(X86_XMM_BITS, IL_FALSE, SHIFTR0(APPEND(dst, src), U8((ut8)(imm * BITS_PER_BYTE))));
	return x86_il_set_reg_bits(ins->operands[0].reg.value, val, analysis->bits);
}

/**
 * PTEST
 * Set `ZF = ((dst & src) == 0)` and `CF = (((~dst) & src) == 0)`; clear `OF`, `SF`, `AF`, `PF`.
 */
IL_LIFTER(ptest) {
	if (!x86_il_check_xmm_binop(ins, analysis)) {
		return NULL;
	}
	RzILOpBitVector *dst = x86_il_get_xmm128_op(ins->operands[0], analysis->bits, pc);
	RzILOpBitVector *src = x86_il_get_xmm128_op(ins->operands[1], analysis->bits, pc);
	return SEQ8(
		SETL("_dst", dst),
		SETL("_src", src),
		SETG(EFLAGS(ZF), IS_ZERO(LOGAND(VARL("_dst"), VARL("_src")))),
		SETG(EFLAGS(CF), IS_ZERO(LOGAND(LOGNOT(VARL("_dst")), VARL("_src")))),
		SETG(EFLAGS(OF), IL_FALSE),
		SETG(EFLAGS(SF), IL_FALSE),
		SETG(EFLAGS(AF), IL_FALSE),
		SETG(EFLAGS(PF), IL_FALSE));
}

/**
 * PBLENDVB
 * Byte-wise select from `src` if MSB of the corresponding byte in implicit `xmm0` is 1, else `dst`.
 */
IL_LIFTER(pblendvb) {
	if (!x86_il_check_xmm_binop(ins, analysis)) {
		return NULL;
	}
	RzILOpBitVector *acc = NULL;
	for (ut32 i = 0; i < 16; i++) {
		RzILOpBitVector *ld = x86_il_extract_lane("_dst", i, 8);
		RzILOpBitVector *ls = x86_il_extract_lane("_src", i, 8);
		RzILOpBitVector *lm = x86_il_extract_lane("_mask", i, 8);
		RzILOpBitVector *res = ITE(MSB(lm), ls, ld);
		acc = acc ? APPEND(res, acc) : res;
	}
	RzILOpBitVector *dst = x86_il_get_xmm128_op(ins->operands[0], analysis->bits, pc);
	RzILOpBitVector *src = x86_il_get_xmm128_op(ins->operands[1], analysis->bits, pc);
	RzILOpBitVector *mask = x86_il_get_reg_bits(X86_REG_XMM0, analysis->bits, pc);
	RzILOpBitVector *val = LET("_dst", dst, LET("_src", src, LET("_mask", mask, acc)));
	return x86_il_set_xmm128_op(ins->operands[0], val, analysis->bits, pc);
}

/**
 * PBLENDW
 * Word-wise select from `src` or `dst` according to bits 0..7 of `imm8`.
 */
IL_LIFTER(pblendw) {
	if (!x86_il_check_xmm_binop(ins, analysis) || ins->operands[2].type != X86_OP_IMM) {
		return NULL;
	}
	ut8 mask = (ut8)ins->operands[2].imm.value.u;
	if (mask == 0x00) {
		RzILOpBitVector *dst = x86_il_get_xmm128_op(ins->operands[0], analysis->bits, pc);
		return x86_il_set_xmm128_op(ins->operands[0], dst, analysis->bits, pc);
	}
	if (mask == 0xff) {
		RzILOpBitVector *src = x86_il_get_xmm128_op(ins->operands[1], analysis->bits, pc);
		return x86_il_set_xmm128_op(ins->operands[0], src, analysis->bits, pc);
	}
	RzILOpBitVector *acc = NULL;
	for (ut32 i = 0; i < 8; i++) {
		const char *src_name = (mask & (1u << i)) ? "_src" : "_dst";
		RzILOpBitVector *lane = x86_il_extract_lane(src_name, i, 16);
		acc = acc ? APPEND(lane, acc) : lane;
	}
	RzILOpBitVector *dst = x86_il_get_xmm128_op(ins->operands[0], analysis->bits, pc);
	RzILOpBitVector *src = x86_il_get_xmm128_op(ins->operands[1], analysis->bits, pc);
	RzILOpBitVector *val = LET("_dst", dst, LET("_src", src, acc));
	return x86_il_set_xmm128_op(ins->operands[0], val, analysis->bits, pc);
}

/**
 * \brief Lift lane-wise packed integer minimum/maximum (`PMIN*` / `PMAX*`).
 */
static RzILOpEffect *x86_il_sse_packed_minmax(const X86ILIns *ins, ut64 pc, RzAnalysis *analysis, ut32 lane_bits, bool is_signed, bool is_max) {
	if (!x86_il_check_xmm_binop(ins, analysis)) {
		return NULL;
	}
	ut32 lanes = 128 / lane_bits;
	RzILOpBitVector *acc = NULL;
	for (ut32 i = 0; i < lanes; i++) {
		RzILOpBitVector *ld = x86_il_extract_lane("_dst", i, lane_bits);
		RzILOpBitVector *ls = x86_il_extract_lane("_src", i, lane_bits);
		RzILOpBool *cond;
		if (is_max) {
			cond = is_signed ? SGT(VARLP("_d"), VARLP("_s")) : UGT(VARLP("_d"), VARLP("_s"));
		} else {
			cond = is_signed ? SLT(VARLP("_d"), VARLP("_s")) : ULT(VARLP("_d"), VARLP("_s"));
		}
		RzILOpBitVector *res = LET("_d", ld, LET("_s", ls, ITE(cond, VARLP("_d"), VARLP("_s"))));
		acc = acc ? APPEND(res, acc) : res;
	}
	RzILOpBitVector *dst = x86_il_get_xmm128_op(ins->operands[0], analysis->bits, pc);
	RzILOpBitVector *src = x86_il_get_xmm128_op(ins->operands[1], analysis->bits, pc);
	RzILOpBitVector *val = LET("_dst", dst, LET("_src", src, acc));
	return x86_il_set_xmm128_op(ins->operands[0], val, analysis->bits, pc);
}

/** PMINUB: Packed unsigned byte minimum. */
IL_LIFTER(pminub) {
	return x86_il_sse_packed_minmax(ins, pc, analysis, 8, false, false);
}

/** PMINSB: Packed signed byte minimum. */
IL_LIFTER(pminsb) {
	return x86_il_sse_packed_minmax(ins, pc, analysis, 8, true, false);
}

/** PMINUW: Packed unsigned word minimum. */
IL_LIFTER(pminuw) {
	return x86_il_sse_packed_minmax(ins, pc, analysis, 16, false, false);
}

/** PMINSW: Packed signed word minimum. */
IL_LIFTER(pminsw) {
	return x86_il_sse_packed_minmax(ins, pc, analysis, 16, true, false);
}

/** PMINUD: Packed unsigned doubleword minimum. */
IL_LIFTER(pminud) {
	return x86_il_sse_packed_minmax(ins, pc, analysis, 32, false, false);
}

/** PMINSD: Packed signed doubleword minimum. */
IL_LIFTER(pminsd) {
	return x86_il_sse_packed_minmax(ins, pc, analysis, 32, true, false);
}

/** PMAXUB: Packed unsigned byte maximum. */
IL_LIFTER(pmaxub) {
	return x86_il_sse_packed_minmax(ins, pc, analysis, 8, false, true);
}

/** PMAXSB: Packed signed byte maximum. */
IL_LIFTER(pmaxsb) {
	return x86_il_sse_packed_minmax(ins, pc, analysis, 8, true, true);
}

/** PMAXUW: Packed unsigned word maximum. */
IL_LIFTER(pmaxuw) {
	return x86_il_sse_packed_minmax(ins, pc, analysis, 16, false, true);
}

/** PMAXSW: Packed signed word maximum. */
IL_LIFTER(pmaxsw) {
	return x86_il_sse_packed_minmax(ins, pc, analysis, 16, true, true);
}

/** PMAXUD: Packed unsigned doubleword maximum. */
IL_LIFTER(pmaxud) {
	return x86_il_sse_packed_minmax(ins, pc, analysis, 32, false, true);
}

/** PMAXSD: Packed signed doubleword maximum. */
IL_LIFTER(pmaxsd) {
	return x86_il_sse_packed_minmax(ins, pc, analysis, 32, true, true);
}

/**
 * \brief Lift packed unpack/interleave instructions (`PUNPCK{L,H}{BW,WD,DQ,QDQ}`).
 */
static RzILOpEffect *x86_il_sse_punpck(const X86ILIns *ins, ut64 pc, RzAnalysis *analysis, ut32 lane_bits, bool is_high) {
	if (!x86_il_check_xmm_binop(ins, analysis)) {
		return NULL;
	}
	ut32 half_lanes = 64 / lane_bits;
	ut32 base = is_high ? half_lanes : 0;
	RzILOpBitVector *acc = NULL;
	for (ut32 i = 0; i < half_lanes; i++) {
		RzILOpBitVector *ld = x86_il_extract_lane("_dst", base + i, lane_bits);
		RzILOpBitVector *ls = x86_il_extract_lane("_src", base + i, lane_bits);
		RzILOpBitVector *pair = APPEND(ls, ld);
		acc = acc ? APPEND(pair, acc) : pair;
	}
	RzILOpBitVector *dst = x86_il_get_xmm128_op(ins->operands[0], analysis->bits, pc);
	RzILOpBitVector *src = x86_il_get_xmm128_op(ins->operands[1], analysis->bits, pc);
	RzILOpBitVector *val = LET("_dst", dst, LET("_src", src, acc));
	return x86_il_set_xmm128_op(ins->operands[0], val, analysis->bits, pc);
}

/** PUNPCKLBW: Interleave low bytes of destination and source. */
IL_LIFTER(punpcklbw) {
	return x86_il_sse_punpck(ins, pc, analysis, 8, false);
}

/** PUNPCKLWD: Interleave low words of destination and source. */
IL_LIFTER(punpcklwd) {
	return x86_il_sse_punpck(ins, pc, analysis, 16, false);
}

/** PUNPCKLDQ: Interleave low doublewords of destination and source. */
IL_LIFTER(punpckldq) {
	return x86_il_sse_punpck(ins, pc, analysis, 32, false);
}

/** PUNPCKLQDQ: Interleave low quadwords of destination and source. */
IL_LIFTER(punpcklqdq) {
	return x86_il_sse_punpck(ins, pc, analysis, 64, false);
}

/** PUNPCKHBW: Interleave high bytes of destination and source. */
IL_LIFTER(punpckhbw) {
	return x86_il_sse_punpck(ins, pc, analysis, 8, true);
}

/** PUNPCKHWD: Interleave high words of destination and source. */
IL_LIFTER(punpckhwd) {
	return x86_il_sse_punpck(ins, pc, analysis, 16, true);
}

/** PUNPCKHDQ: Interleave high doublewords of destination and source. */
IL_LIFTER(punpckhdq) {
	return x86_il_sse_punpck(ins, pc, analysis, 32, true);
}

/** PUNPCKHQDQ: Interleave high quadwords of destination and source. */
IL_LIFTER(punpckhqdq) {
	return x86_il_sse_punpck(ins, pc, analysis, 64, true);
}

/**
 * \brief Saturate a signed \p src_bits lane from \p src_var into [\p lo, \p hi] of width \p dst_bits.
 */
static RzILOpBitVector *x86_il_sse_pack_lane(const char *src_var, ut32 idx, ut32 src_bits, ut32 dst_bits, st64 lo, st64 hi) {
	RzILOpBitVector *lane = x86_il_extract_lane(src_var, idx, src_bits);
	return LET("_v", lane,
		ITE(SLT(VARLP("_v"), SN(src_bits, lo)),
			SN(dst_bits, lo),
			ITE(SGT(VARLP("_v"), SN(src_bits, hi)),
				UN(dst_bits, (ut64)hi),
				CAST(dst_bits, IL_FALSE, VARLP("_v")))));
}

/**
 * \brief Lift saturating pack instructions (`PACKSSWB`, `PACKSSDW`, `PACKUSWB`, `PACKUSDW`).
 */
static RzILOpEffect *x86_il_sse_pack(const X86ILIns *ins, ut64 pc, RzAnalysis *analysis, ut32 src_bits, bool dst_unsigned) {
	if (!x86_il_check_xmm_binop(ins, analysis)) {
		return NULL;
	}
	ut32 dst_bits = src_bits / 2;
	ut32 half_lanes = 128 / src_bits;
	st64 lo = dst_unsigned ? 0 : -(1LL << (dst_bits - 1));
	st64 hi = dst_unsigned ? ((1LL << dst_bits) - 1) : ((1LL << (dst_bits - 1)) - 1);
	RzILOpBitVector *acc = NULL;
	for (ut32 i = 0; i < half_lanes; i++) {
		RzILOpBitVector *sat = x86_il_sse_pack_lane("_dst", i, src_bits, dst_bits, lo, hi);
		acc = acc ? APPEND(sat, acc) : sat;
	}
	for (ut32 i = 0; i < half_lanes; i++) {
		RzILOpBitVector *sat = x86_il_sse_pack_lane("_src", i, src_bits, dst_bits, lo, hi);
		acc = APPEND(sat, acc);
	}
	RzILOpBitVector *dst = x86_il_get_xmm128_op(ins->operands[0], analysis->bits, pc);
	RzILOpBitVector *src = x86_il_get_xmm128_op(ins->operands[1], analysis->bits, pc);
	RzILOpBitVector *val = LET("_dst", dst, LET("_src", src, acc));
	return x86_il_set_xmm128_op(ins->operands[0], val, analysis->bits, pc);
}

/** PACKSSWB: Pack signed words to signed bytes with saturation. */
IL_LIFTER(packsswb) {
	return x86_il_sse_pack(ins, pc, analysis, 16, false);
}

/** PACKSSDW: Pack signed doublewords to signed words with saturation. */
IL_LIFTER(packssdw) {
	return x86_il_sse_pack(ins, pc, analysis, 32, false);
}

/** PACKUSWB: Pack signed words to unsigned bytes with saturation. */
IL_LIFTER(packuswb) {
	return x86_il_sse_pack(ins, pc, analysis, 16, true);
}

/** PACKUSDW: Pack signed doublewords to unsigned words with saturation. */
IL_LIFTER(packusdw) {
	return x86_il_sse_pack(ins, pc, analysis, 32, true);
}

/**
 * \brief Lift `PSHUFLW` (\p is_high == false) and `PSHUFHW` (\p is_high == true).
 */
static RzILOpEffect *x86_il_sse_pshufw_half(const X86ILIns *ins, ut64 pc, RzAnalysis *analysis, bool is_high) {
	if (!x86_il_check_xmm_binop(ins, analysis) || ins->operands[2].type != X86_OP_IMM) {
		return NULL;
	}
	ut8 order = (ut8)ins->operands[2].imm.value.u;
	ut32 base = is_high ? X86_PSHUFW_HALF_LANES : 0;
	RzILOpBitVector *shuffled = NULL;
	for (ut32 i = 0; i < X86_PSHUFW_HALF_LANES; i++) {
		ut32 sel = base + ((order >> (X86_PSHUFD_SEL_BITS * i)) & X86_PSHUFD_SEL_MASK);
		RzILOpBitVector *lane = x86_il_extract_lane("_src", sel, 16);
		shuffled = shuffled ? APPEND(lane, shuffled) : lane;
	}
	RzILOpBitVector *other = x86_il_extract_lane("_src", is_high ? 0 : 1, 64);
	RzILOpBitVector *combined = is_high ? APPEND(shuffled, other) : APPEND(other, shuffled);
	RzILOpBitVector *src = x86_il_get_xmm128_op(ins->operands[1], analysis->bits, pc);
	RzILOpBitVector *val = LET("_src", src, combined);
	return x86_il_set_xmm128_op(ins->operands[0], val, analysis->bits, pc);
}

/** PSHUFLW: Shuffle packed low words according to `imm8`, copying upper 64 bits from `src`. */
IL_LIFTER(pshuflw) {
	return x86_il_sse_pshufw_half(ins, pc, analysis, false);
}

/** PSHUFHW: Shuffle packed high words according to `imm8`, copying lower 64 bits from `src`. */
IL_LIFTER(pshufhw) {
	return x86_il_sse_pshufw_half(ins, pc, analysis, true);
}

/**
 * SHUFPS
 * Select low 2 dwords from `dst` (`imm8[1:0]`, `imm8[3:2]`) and high 2 dwords from `src` (`imm8[5:4]`, `imm8[7:6]`).
 */
IL_LIFTER(shufps) {
	if (!x86_il_check_xmm_binop(ins, analysis) || ins->operands[2].type != X86_OP_IMM) {
		return NULL;
	}
	ut8 imm = (ut8)ins->operands[2].imm.value.u;
	RzILOpBitVector *l0 = x86_il_extract_lane("_dst", imm & X86_PSHUFD_SEL_MASK, 32);
	RzILOpBitVector *l1 = x86_il_extract_lane("_dst", (imm >> X86_SHUFPS_SHIFT_L1) & X86_PSHUFD_SEL_MASK, 32);
	RzILOpBitVector *l2 = x86_il_extract_lane("_src", (imm >> X86_SHUFPS_SHIFT_L2) & X86_PSHUFD_SEL_MASK, 32);
	RzILOpBitVector *l3 = x86_il_extract_lane("_src", (imm >> X86_SHUFPS_SHIFT_L3) & X86_PSHUFD_SEL_MASK, 32);
	RzILOpBitVector *dst = x86_il_get_xmm128_op(ins->operands[0], analysis->bits, pc);
	RzILOpBitVector *src = x86_il_get_xmm128_op(ins->operands[1], analysis->bits, pc);
	RzILOpBitVector *val = LET("_dst", dst, LET("_src", src, APPEND(l3, APPEND(l2, APPEND(l1, l0)))));
	return x86_il_set_xmm128_op(ins->operands[0], val, analysis->bits, pc);
}

/**
 * SHUFPD
 * Select low qword from `dst` (`imm8[0]`) and high qword from `src` (`imm8[1]`).
 */
IL_LIFTER(shufpd) {
	if (!x86_il_check_xmm_binop(ins, analysis) || ins->operands[2].type != X86_OP_IMM) {
		return NULL;
	}
	ut8 imm = (ut8)ins->operands[2].imm.value.u;
	RzILOpBitVector *l0 = x86_il_extract_lane("_dst", imm & 0x1, 64);
	RzILOpBitVector *l1 = x86_il_extract_lane("_src", (imm >> 1) & 0x1, 64);
	RzILOpBitVector *dst = x86_il_get_xmm128_op(ins->operands[0], analysis->bits, pc);
	RzILOpBitVector *src = x86_il_get_xmm128_op(ins->operands[1], analysis->bits, pc);
	RzILOpBitVector *val = LET("_dst", dst, LET("_src", src, APPEND(l1, l0)));
	return x86_il_set_xmm128_op(ins->operands[0], val, analysis->bits, pc);
}

/**
 * \brief Lift low-half packed integer multiplication (`PMULLW` and `PMULLD`).
 */
static RzILOpEffect *x86_il_sse_pmull(const X86ILIns *ins, ut64 pc, RzAnalysis *analysis, ut32 lane_bits) {
	if (!x86_il_check_xmm_binop(ins, analysis)) {
		return NULL;
	}
	ut32 lanes = 128 / lane_bits;
	RzILOpBitVector *acc = NULL;
	for (ut32 i = 0; i < lanes; i++) {
		RzILOpBitVector *ld = x86_il_extract_lane("_dst", i, lane_bits);
		RzILOpBitVector *ls = x86_il_extract_lane("_src", i, lane_bits);
		RzILOpBitVector *res = MUL(ld, ls);
		acc = acc ? APPEND(res, acc) : res;
	}
	RzILOpBitVector *dst = x86_il_get_xmm128_op(ins->operands[0], analysis->bits, pc);
	RzILOpBitVector *src = x86_il_get_xmm128_op(ins->operands[1], analysis->bits, pc);
	RzILOpBitVector *val = LET("_dst", dst, LET("_src", src, acc));
	return x86_il_set_xmm128_op(ins->operands[0], val, analysis->bits, pc);
}

/** PMULLW: Multiply packed 16-bit integers and store low 16 bits. */
IL_LIFTER(pmullw) {
	return x86_il_sse_pmull(ins, pc, analysis, 16);
}

/** PMULLD: Multiply packed 32-bit integers and store low 32 bits. */
IL_LIFTER(pmulld) {
	return x86_il_sse_pmull(ins, pc, analysis, 32);
}

/**
 * \brief Lift high-half packed word multiplication (`PMULHW` signed, `PMULHUW` unsigned).
 */
static RzILOpEffect *x86_il_sse_pmulh(const X86ILIns *ins, ut64 pc, RzAnalysis *analysis, bool is_signed) {
	if (!x86_il_check_xmm_binop(ins, analysis)) {
		return NULL;
	}
	RzILOpBitVector *acc = NULL;
	for (ut32 i = 0; i < 8; i++) {
		RzILOpBitVector *wd = is_signed
			? x86_il_extract_lane_signed("_dst", i, 16, 32)
			: UNSIGNED(32, x86_il_extract_lane("_dst", i, 16));
		RzILOpBitVector *ws = is_signed
			? x86_il_extract_lane_signed("_src", i, 16, 32)
			: UNSIGNED(32, x86_il_extract_lane("_src", i, 16));
		RzILOpBitVector *res = CAST(16, IL_FALSE, SHIFTR0(MUL(wd, ws), U8(16)));
		acc = acc ? APPEND(res, acc) : res;
	}
	RzILOpBitVector *dst = x86_il_get_xmm128_op(ins->operands[0], analysis->bits, pc);
	RzILOpBitVector *src = x86_il_get_xmm128_op(ins->operands[1], analysis->bits, pc);
	RzILOpBitVector *val = LET("_dst", dst, LET("_src", src, acc));
	return x86_il_set_xmm128_op(ins->operands[0], val, analysis->bits, pc);
}

/** PMULHW: Multiply packed signed 16-bit integers and store high 16 bits. */
IL_LIFTER(pmulhw) {
	return x86_il_sse_pmulh(ins, pc, analysis, true);
}

/** PMULHUW: Multiply packed unsigned 16-bit integers and store high 16 bits. */
IL_LIFTER(pmulhuw) {
	return x86_il_sse_pmulh(ins, pc, analysis, false);
}

/**
 * PMULUDQ
 * Multiply unsigned even 32-bit lanes (0 and 2) to produce two 64-bit products.
 */
IL_LIFTER(pmuludq) {
	if (!x86_il_check_xmm_binop(ins, analysis)) {
		return NULL;
	}
	RzILOpBitVector *p0 = MUL(UNSIGNED(64, x86_il_extract_lane("_dst", 0, 32)),
		UNSIGNED(64, x86_il_extract_lane("_src", 0, 32)));
	RzILOpBitVector *p1 = MUL(UNSIGNED(64, x86_il_extract_lane("_dst", 2, 32)),
		UNSIGNED(64, x86_il_extract_lane("_src", 2, 32)));
	RzILOpBitVector *dst = x86_il_get_xmm128_op(ins->operands[0], analysis->bits, pc);
	RzILOpBitVector *src = x86_il_get_xmm128_op(ins->operands[1], analysis->bits, pc);
	RzILOpBitVector *val = LET("_dst", dst, LET("_src", src, APPEND(p1, p0)));
	return x86_il_set_xmm128_op(ins->operands[0], val, analysis->bits, pc);
}

/**
 * PMADDWD
 * Multiply signed 16-bit lanes and add adjacent pairs into four 32-bit doublewords.
 */
IL_LIFTER(pmaddwd) {
	if (!x86_il_check_xmm_binop(ins, analysis)) {
		return NULL;
	}
	RzILOpBitVector *acc = NULL;
	for (ut32 i = 0; i < X86_PMADDWD_PAIRS; i++) {
		RzILOpBitVector *p0 = MUL(x86_il_extract_lane_signed("_dst", 2 * i, 16, 32),
			x86_il_extract_lane_signed("_src", 2 * i, 16, 32));
		RzILOpBitVector *p1 = MUL(x86_il_extract_lane_signed("_dst", 2 * i + 1, 16, 32),
			x86_il_extract_lane_signed("_src", 2 * i + 1, 16, 32));
		RzILOpBitVector *sum = ADD(p0, p1);
		acc = acc ? APPEND(sum, acc) : sum;
	}
	RzILOpBitVector *dst = x86_il_get_xmm128_op(ins->operands[0], analysis->bits, pc);
	RzILOpBitVector *src = x86_il_get_xmm128_op(ins->operands[1], analysis->bits, pc);
	RzILOpBitVector *val = LET("_dst", dst, LET("_src", src, acc));
	return x86_il_set_xmm128_op(ins->operands[0], val, analysis->bits, pc);
}

/**
 * \brief Lift packed saturating integer add/sub (`PADD{S,US}{B,W}`, `PSUB{S,US}{B,W}`).
 */
static RzILOpEffect *x86_il_sse_packed_sat_arith(const X86ILIns *ins, ut64 pc, RzAnalysis *analysis, ut32 lane_bits, bool is_sub, bool is_signed) {
	if (!x86_il_check_xmm_binop(ins, analysis)) {
		return NULL;
	}
	ut32 lanes = 128 / lane_bits;
	ut32 wide_bits = lane_bits * 2;
	st64 slo = -(1LL << (lane_bits - 1));
	st64 shi = (1LL << (lane_bits - 1)) - 1;
	ut64 uhi = (1ULL << lane_bits) - 1;
	RzILOpBitVector *acc = NULL;
	for (ut32 i = 0; i < lanes; i++) {
		RzILOpBitVector *res;
		if (is_signed) {
			RzILOpBitVector *wd = x86_il_extract_lane_signed("_dst", i, lane_bits, wide_bits);
			RzILOpBitVector *ws = x86_il_extract_lane_signed("_src", i, lane_bits, wide_bits);
			RzILOpBitVector *raw = is_sub ? SUB(wd, ws) : ADD(wd, ws);
			res = LET("_r", raw,
				ITE(SLT(VARLP("_r"), SN(wide_bits, slo)),
					SN(lane_bits, slo),
					ITE(SGT(VARLP("_r"), SN(wide_bits, shi)),
						SN(lane_bits, shi),
						CAST(lane_bits, IL_FALSE, VARLP("_r")))));
		} else if (is_sub) {
			RzILOpBitVector *ld = x86_il_extract_lane("_dst", i, lane_bits);
			RzILOpBitVector *ls = x86_il_extract_lane("_src", i, lane_bits);
			res = LET("_d", ld,
				LET("_s", ls,
					ITE(ULT(VARLP("_d"), VARLP("_s")),
						UN(lane_bits, 0),
						SUB(VARLP("_d"), VARLP("_s")))));
		} else {
			RzILOpBitVector *ld = x86_il_extract_lane("_dst", i, lane_bits);
			RzILOpBitVector *ls = x86_il_extract_lane("_src", i, lane_bits);
			RzILOpBitVector *raw = ADD(UNSIGNED(wide_bits, ld), UNSIGNED(wide_bits, ls));
			res = LET("_r", raw,
				ITE(UGT(VARLP("_r"), UN(wide_bits, uhi)),
					UN(lane_bits, uhi),
					CAST(lane_bits, IL_FALSE, VARLP("_r"))));
		}
		acc = acc ? APPEND(res, acc) : res;
	}
	RzILOpBitVector *dst = x86_il_get_xmm128_op(ins->operands[0], analysis->bits, pc);
	RzILOpBitVector *src = x86_il_get_xmm128_op(ins->operands[1], analysis->bits, pc);
	RzILOpBitVector *val = LET("_dst", dst, LET("_src", src, acc));
	return x86_il_set_xmm128_op(ins->operands[0], val, analysis->bits, pc);
}

/** PADDSB: Packed signed saturating byte addition. */
IL_LIFTER(paddsb) {
	return x86_il_sse_packed_sat_arith(ins, pc, analysis, 8, false, true);
}

/** PADDSW: Packed signed saturating word addition. */
IL_LIFTER(paddsw) {
	return x86_il_sse_packed_sat_arith(ins, pc, analysis, 16, false, true);
}

/** PADDUSB: Packed unsigned saturating byte addition. */
IL_LIFTER(paddusb) {
	return x86_il_sse_packed_sat_arith(ins, pc, analysis, 8, false, false);
}

/** PADDUSW: Packed unsigned saturating word addition. */
IL_LIFTER(paddusw) {
	return x86_il_sse_packed_sat_arith(ins, pc, analysis, 16, false, false);
}

/** PSUBSB: Packed signed saturating byte subtraction. */
IL_LIFTER(psubsb) {
	return x86_il_sse_packed_sat_arith(ins, pc, analysis, 8, true, true);
}

/** PSUBSW: Packed signed saturating word subtraction. */
IL_LIFTER(psubsw) {
	return x86_il_sse_packed_sat_arith(ins, pc, analysis, 16, true, true);
}

/** PSUBUSB: Packed unsigned saturating byte subtraction. */
IL_LIFTER(psubusb) {
	return x86_il_sse_packed_sat_arith(ins, pc, analysis, 8, true, false);
}

/** PSUBUSW: Packed unsigned saturating word subtraction. */
IL_LIFTER(psubusw) {
	return x86_il_sse_packed_sat_arith(ins, pc, analysis, 16, true, false);
}

/**
 * \brief Lift scalar floating-point square root (`SQRTSS`, `SQRTSD`); upper bits of dest preserved.
 */
static RzILOpEffect *x86_il_sse_scalar_sqrt(const X86ILIns *ins, ut64 pc, RzAnalysis *analysis, RzFloatFormat fmt) {
	if (!x86_il_check_scalar_xmm_binop(ins, analysis)) {
		return NULL;
	}
	RzILOpFloat *src = x86_il_get_scalar_floating_op(ins->operands[1], fmt, analysis->bits, pc);
	RzILOpFloat *res = FSQRT(RZ_FLOAT_RMODE_RNE, src);
	return x86_il_set_scalar_floating_op(ins->operands[0], res, fmt, analysis->bits, pc);
}

/** SQRTSS: Compute square root of low single-precision float. */
IL_LIFTER(sqrtss) {
	return x86_il_sse_scalar_sqrt(ins, pc, analysis, RZ_FLOAT_IEEE754_BIN_32);
}

/** SQRTSD: Compute square root of low double-precision float. */
IL_LIFTER(sqrtsd) {
	return x86_il_sse_scalar_sqrt(ins, pc, analysis, RZ_FLOAT_IEEE754_BIN_64);
}

/**
 * \brief Lift scalar floating-point min/max (`MINSS`, `MINSD`, `MAXSS`, `MAXSD`).
 *
 * Matches Intel SDM NaN and signed-zero rules: if either operand is NaN or both
 * compare equal (including `-0.0` vs `+0.0`), the second operand (`src`) is returned.
 */
static RzILOpEffect *x86_il_sse_scalar_minmax(const X86ILIns *ins, ut64 pc, RzAnalysis *analysis, RzFloatFormat fmt, bool is_max) {
	if (!x86_il_check_scalar_xmm_binop(ins, analysis)) {
		return NULL;
	}
	RzILOpFloat *dst = x86_il_get_scalar_floating_op(ins->operands[0], fmt, analysis->bits, pc);
	RzILOpFloat *src = x86_il_get_scalar_floating_op(ins->operands[1], fmt, analysis->bits, pc);
	RzILOpBool *cond = is_max ? FGT(VARLP("_dst"), VARLP("_src")) : FLT(VARLP("_dst"), VARLP("_src"));
	RzILOpFloat *res = LET("_dst", dst, LET("_src", src, ITE(cond, VARLP("_dst"), VARLP("_src"))));
	return x86_il_set_scalar_floating_op(ins->operands[0], res, fmt, analysis->bits, pc);
}

/** MINSS: Return minimum of low single-precision floats (or `src` on NaN / equal zeros). */
IL_LIFTER(minss) {
	return x86_il_sse_scalar_minmax(ins, pc, analysis, RZ_FLOAT_IEEE754_BIN_32, false);
}

/** MINSD: Return minimum of low double-precision floats (or `src` on NaN / equal zeros). */
IL_LIFTER(minsd) {
	return x86_il_sse_scalar_minmax(ins, pc, analysis, RZ_FLOAT_IEEE754_BIN_64, false);
}

/** MAXSS: Return maximum of low single-precision floats (or `src` on NaN / equal zeros). */
IL_LIFTER(maxss) {
	return x86_il_sse_scalar_minmax(ins, pc, analysis, RZ_FLOAT_IEEE754_BIN_32, true);
}

/** MAXSD: Return maximum of low double-precision floats (or `src` on NaN / equal zeros). */
IL_LIFTER(maxsd) {
	return x86_il_sse_scalar_minmax(ins, pc, analysis, RZ_FLOAT_IEEE754_BIN_64, true);
}

/**
 * \brief Lift packed 128-bit floating-point binary arithmetic (`ADD{PS,PD}`, `SUB{PS,PD}`, `MUL{PS,PD}`, `DIV{PS,PD}`).
 */
static RzILOpEffect *x86_il_sse_packed_fp_arith(const X86ILIns *ins, ut64 pc, RzAnalysis *analysis, RzFloatFormat fmt, X86ILFloatBinOp op_fn) {
	if (!x86_il_check_xmm_binop(ins, analysis)) {
		return NULL;
	}
	ut32 lane_bits = x86_format_to_width(fmt);
	ut32 lanes = 128 / lane_bits;
	RzILOpBitVector *acc = NULL;
	for (ut32 i = 0; i < lanes; i++) {
		RzILOpFloat *ld = BV2F(fmt, x86_il_extract_lane("_dst", i, lane_bits));
		RzILOpFloat *ls = BV2F(fmt, x86_il_extract_lane("_src", i, lane_bits));
		RzILOpBitVector *res = F2BV(op_fn(RZ_FLOAT_RMODE_RNE, ld, ls));
		acc = acc ? APPEND(res, acc) : res;
	}
	RzILOpBitVector *dst = x86_il_get_xmm128_op(ins->operands[0], analysis->bits, pc);
	RzILOpBitVector *src = x86_il_get_xmm128_op(ins->operands[1], analysis->bits, pc);
	RzILOpBitVector *val = LET("_dst", dst, LET("_src", src, acc));
	return x86_il_set_xmm128_op(ins->operands[0], val, analysis->bits, pc);
}

/** ADDPS: Add packed single-precision floats (4 x 32-bit lanes). */
IL_LIFTER(addps) {
	return x86_il_sse_packed_fp_arith(ins, pc, analysis, RZ_FLOAT_IEEE754_BIN_32, rz_il_op_new_fadd);
}

/** ADDPD: Add packed double-precision floats (2 x 64-bit lanes). */
IL_LIFTER(addpd) {
	return x86_il_sse_packed_fp_arith(ins, pc, analysis, RZ_FLOAT_IEEE754_BIN_64, rz_il_op_new_fadd);
}

/** SUBPS: Subtract packed single-precision floats (4 x 32-bit lanes). */
IL_LIFTER(subps) {
	return x86_il_sse_packed_fp_arith(ins, pc, analysis, RZ_FLOAT_IEEE754_BIN_32, rz_il_op_new_fsub);
}

/** SUBPD: Subtract packed double-precision floats (2 x 64-bit lanes). */
IL_LIFTER(subpd) {
	return x86_il_sse_packed_fp_arith(ins, pc, analysis, RZ_FLOAT_IEEE754_BIN_64, rz_il_op_new_fsub);
}

/** MULPS: Multiply packed single-precision floats (4 x 32-bit lanes). */
IL_LIFTER(mulps) {
	return x86_il_sse_packed_fp_arith(ins, pc, analysis, RZ_FLOAT_IEEE754_BIN_32, rz_il_op_new_fmul);
}

/** MULPD: Multiply packed double-precision floats (2 x 64-bit lanes). */
IL_LIFTER(mulpd) {
	return x86_il_sse_packed_fp_arith(ins, pc, analysis, RZ_FLOAT_IEEE754_BIN_64, rz_il_op_new_fmul);
}

/** DIVPS: Divide packed single-precision floats (4 x 32-bit lanes). */
IL_LIFTER(divps) {
	return x86_il_sse_packed_fp_arith(ins, pc, analysis, RZ_FLOAT_IEEE754_BIN_32, rz_il_op_new_fdiv);
}

/** DIVPD: Divide packed double-precision floats (2 x 64-bit lanes). */
IL_LIFTER(divpd) {
	return x86_il_sse_packed_fp_arith(ins, pc, analysis, RZ_FLOAT_IEEE754_BIN_64, rz_il_op_new_fdiv);
}

/**
 * \brief Lift packed 128-bit floating-point square root (`SQRTPS`, `SQRTPD`).
 */
static RzILOpEffect *x86_il_sse_packed_sqrt(const X86ILIns *ins, ut64 pc, RzAnalysis *analysis, RzFloatFormat fmt) {
	if (!x86_il_check_xmm_binop(ins, analysis)) {
		return NULL;
	}
	ut32 lane_bits = x86_format_to_width(fmt);
	ut32 lanes = 128 / lane_bits;
	RzILOpBitVector *acc = NULL;
	for (ut32 i = 0; i < lanes; i++) {
		RzILOpFloat *ls = BV2F(fmt, x86_il_extract_lane("_src", i, lane_bits));
		RzILOpBitVector *res = F2BV(FSQRT(RZ_FLOAT_RMODE_RNE, ls));
		acc = acc ? APPEND(res, acc) : res;
	}
	RzILOpBitVector *src = x86_il_get_xmm128_op(ins->operands[1], analysis->bits, pc);
	RzILOpBitVector *val = LET("_src", src, acc);
	return x86_il_set_xmm128_op(ins->operands[0], val, analysis->bits, pc);
}

/** SQRTPS: Compute square roots of packed single-precision floats (4 x 32-bit lanes). */
IL_LIFTER(sqrtps) {
	return x86_il_sse_packed_sqrt(ins, pc, analysis, RZ_FLOAT_IEEE754_BIN_32);
}

/** SQRTPD: Compute square roots of packed double-precision floats (2 x 64-bit lanes). */
IL_LIFTER(sqrtpd) {
	return x86_il_sse_packed_sqrt(ins, pc, analysis, RZ_FLOAT_IEEE754_BIN_64);
}

/**
 * \brief Build an SSE/SSE2 floating-point predicate (Intel SDM `imm8[2:0]`) over `_a` and `_b`.
 *
 * Predicates 0..3 are ordered EQ, LT, LE, and UNORD; predicates 4..7 are their exact
 * logical negations (NEQ_UQ, NLT_US, NLE_US, ORD_Q).
 */
static RzILOpBool *x86_il_sse_fcmp_pred(ut8 imm8) {
	ut8 base = imm8 & X86_FCMP_BASE_MASK;
	bool neg = (imm8 & X86_FCMP_NEG_BIT) != 0;
	if (base == 0 && neg) {
		return FNE(VARLP("_a"), VARLP("_b"));
	}
	RzILOpBool *cond = NULL;
	if (base == 0) {
		cond = FEQ(VARLP("_a"), VARLP("_b"));
	} else if (base == 1) {
		cond = FLT(VARLP("_a"), VARLP("_b"));
	} else if (base == 2) {
		cond = FLE(VARLP("_a"), VARLP("_b"));
	} else {
		cond = OR(IS_FNAN(VARLP("_a")), IS_FNAN(VARLP("_b")));
	}
	return neg ? INV(cond) : cond;
}

/**
 * \brief Lift scalar floating-point predicate compare (`CMPSS`, `CMPSD`).
 *
 * Writes an all-1s or all-0s mask into the low scalar lane and preserves upper bits.
 */
static RzILOpEffect *x86_il_sse_scalar_fcmp(const X86ILIns *ins, ut64 pc, RzAnalysis *analysis, RzFloatFormat fmt) {
	if (!x86_il_check_scalar_xmm_binop(ins, analysis) || ins->operands[2].type != X86_OP_IMM) {
		return NULL;
	}
	ut8 width = x86_format_to_width(fmt);
	ut8 pred = (ut8)(ins->operands[2].imm.value.u & X86_FCMP_PRED_MASK);
	RzILOpBitVector *old = x86_il_get_reg_bits(ins->operands[0].reg.value, analysis->bits, pc);
	RzILOpFloat *dst_f = BV2F(fmt, CAST(width, IL_FALSE, VARLP("_old")));
	RzILOpFloat *src_f = x86_il_get_scalar_floating_op(ins->operands[1], fmt, analysis->bits, pc);
	RzILOpBitVector *mask = LET("_a", dst_f,
		LET("_b", src_f, ITE(x86_il_sse_fcmp_pred(pred), SN(width, -1), UN(width, 0))));
	RzILOpBitVector *upper = SHIFTL0(SHIFTR0(VARLP("_old"), UN(8, width)), UN(8, width));
	RzILOpBitVector *val = LET("_old", old, LOGOR(upper, UNSIGNED(X86_XMM_BITS, mask)));
	return x86_il_set_reg_bits(ins->operands[0].reg.value, val, analysis->bits);
}

/** CMPSS: Compare low single-precision floats by `imm8` predicate into a 32-bit mask. */
IL_LIFTER(cmpss) {
	return x86_il_sse_scalar_fcmp(ins, pc, analysis, RZ_FLOAT_IEEE754_BIN_32);
}

/**
 * CMPSD (string or SSE2 scalar double compare)
 * Dispatch SSE2 `cmpsd xmm, xmm/m64, imm8` to `x86_il_sse_scalar_fcmp`,
 * preserving string `cmpsd` (`A7`) otherwise.
 */
IL_LIFTER(sse_or_str_cmpsd) {
	if (ins->operands[0].type == X86_OP_REG) {
		return x86_il_sse_scalar_fcmp(ins, pc, analysis, RZ_FLOAT_IEEE754_BIN_64);
	}
	return x86_il_cmpsd(ins, pc, analysis, ctx);
}

/**
 * \brief Lift packed floating-point predicate compare (`CMPPS`, `CMPPD`).
 */
static RzILOpEffect *x86_il_sse_packed_fcmp(const X86ILIns *ins, ut64 pc, RzAnalysis *analysis, RzFloatFormat fmt) {
	if (!x86_il_check_xmm_binop(ins, analysis) || ins->operands[2].type != X86_OP_IMM) {
		return NULL;
	}
	ut32 lane_bits = x86_format_to_width(fmt);
	ut32 lanes = X86_XMM_BITS / lane_bits;
	ut8 pred = (ut8)(ins->operands[2].imm.value.u & X86_FCMP_PRED_MASK);
	RzILOpBitVector *acc = NULL;
	for (ut32 i = 0; i < lanes; i++) {
		RzILOpFloat *ld = BV2F(fmt, x86_il_extract_lane("_dst", i, lane_bits));
		RzILOpFloat *ls = BV2F(fmt, x86_il_extract_lane("_src", i, lane_bits));
		RzILOpBitVector *mask = LET("_a", ld,
			LET("_b", ls, ITE(x86_il_sse_fcmp_pred(pred), SN(lane_bits, -1), UN(lane_bits, 0))));
		acc = acc ? APPEND(mask, acc) : mask;
	}
	RzILOpBitVector *dst = x86_il_get_xmm128_op(ins->operands[0], analysis->bits, pc);
	RzILOpBitVector *src = x86_il_get_xmm128_op(ins->operands[1], analysis->bits, pc);
	RzILOpBitVector *val = LET("_dst", dst, LET("_src", src, acc));
	return x86_il_set_xmm128_op(ins->operands[0], val, analysis->bits, pc);
}

/** CMPPS: Compare packed single-precision floats by `imm8` predicate (4 x 32-bit masks). */
IL_LIFTER(cmpps) {
	return x86_il_sse_packed_fcmp(ins, pc, analysis, RZ_FLOAT_IEEE754_BIN_32);
}

/** CMPPD: Compare packed double-precision floats by `imm8` predicate (2 x 64-bit masks). */
IL_LIFTER(cmppd) {
	return x86_il_sse_packed_fcmp(ins, pc, analysis, RZ_FLOAT_IEEE754_BIN_64);
}

#undef X86_FCMP_PRED_MASK
#undef X86_FCMP_NEG_BIT
#undef X86_FCMP_BASE_MASK
#undef X86_PMADDWD_PAIRS
#undef X86_SHUFPS_SHIFT_L3
#undef X86_SHUFPS_SHIFT_L2
#undef X86_SHUFPS_SHIFT_L1
#undef X86_PSHUFW_HALF_LANES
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
