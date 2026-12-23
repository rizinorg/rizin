// SPDX-FileCopyrightText: 2024 billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

/// The maximum of IEEE-754-2008 16-bit half precision floating point
static const float HP_MAX_VALUE = 65504.f;
/// The minimum positive normalized number of IEEE-754-2008 16-bit half precision floating point
static const float HP_MIN_NORMAL = 0x1p-14f;
/// This represents all negative numbers with an absolute value that is too big to be represented accurately as a normalized number.
static const ut32 HP_NEG_INFINITY = 0xfc00;
/// This represents all positive numbers that are too big to be represented accurately as a normalized number.
static const ut32 HP_POS_INFINITY = 0x7c00;

/// The NaN written by the instructions when one of the operands is a NaN, or for the invalid operations
#define QUIET_NAN 0x7fc00000
#define ADD_NAN   0x7fc00001
#define MUL_NAN   0x7fc00002
#define SQRT_NAN  0x7fc00004
#define DIV_NAN   0x7fc00008

#define F2SINT32(x, m) F2SINT(32, m, x)

#define denorm_to_zere_(T, x) \
	LET("tmp", x, \
		ITE(AND(FLT(VARLP("tmp"), T(0.0)), FGT(VARLP("tmp"), T(-0x1p-126))), FNEG(T(0)), \
			ITE(AND(FGT(VARLP("tmp"), T(0)), FLT(VARLP("tmp"), T(0x1p-126))), T(0), \
				VARLP("tmp"))))

#define denorm_to_zere64(x) denorm_to_zere_(F64, x)

#define F6432(x)  FCONVERT(RZ_FLOAT_IEEE754_BIN_32, 0, x)
#define F3264(x)  FCONVERT(RZ_FLOAT_IEEE754_BIN_64, 0, x)
#define _32F64(x) F3264(FLOATV32(x))

static inline RzILOpPure *is_denorm(RzILOpPure *x) {
	return AND(IS_ZERO(BITS32(x, 23, 8)), NON_ZERO(BITS32(DUP(x), 0, 23)));
}

/**
 * \brief Returns 2^(exponent), where the exponent is \p bias plus or minus the signed 9 bit number in \p x
 *
 * The result is exact, since it is written directly in the exponent of a 64 bit float.
 */
static RzILOpFloat *power_of_2(RZ_NONNULL RZ_OWN RzILOpPure *x, st32 bias, bool negate) {
	RzILOpPure *n = SIGNED(32, UNSIGNED(9, x));
	RzILOpPure *base = U32(1023 + bias);
	RzILOpPure *exponent = negate ? SUB(base, n) : ADD(base, n);
	return FLOATV64(SHIFTL0(UNSIGNED(64, exponent), U32(52)));
}

/**
 * \brief Evaluates a cast with the rounding mode of PSW.RM
 *
 * 0: to the nearest (even), 1: toward +infinity, 2: toward -infinity, 3: toward zero.
 */
#define FCAST_(f, _1, x, mode) \
	LET("_mode", UNSIGNED(8, mode), \
		LET("_x", x, \
			ITE(EQ(VARLP("_mode"), U8(0)), \
				f(_1, RZ_FLOAT_RMODE_RNE, VARLP("_x")), \
				ITE(EQ(VARLP("_mode"), U8(1)), \
					f(_1, RZ_FLOAT_RMODE_RTP, VARLP("_x")), \
					ITE(EQ(VARLP("_mode"), U8(2)), \
						f(_1, RZ_FLOAT_RMODE_RTN, VARLP("_x")), \
						f(_1, RZ_FLOAT_RMODE_RTZ, VARLP("_x")))))))

#define FCAST32(f, _1, x, mode) FCAST_(f, _1, x, mode)
#define round_to_integer(x, m)  FCAST_(F2SINT, 32, x, m)
#define round_to_unsigned(x, m) FCAST_(F2INT, 32, x, m)
#define F2UINT32(x, m)          F2INT(32, m, x)

/**
 * \brief Saturates the conversion \p x of the 64 bit float variable \p k to the range \p min - \p max
 */
static RzILOpPure *minmax(RZ_NONNULL const char *k, st64 min, st64 max, RZ_NONNULL RZ_OWN RzILOpPure *x) {
	return ITE(IS_FNAN(VARL(k)),
		U32(0),
		ITE(FGT(VARL(k), F64(max)),
			U32(max),
			ITE(FLT(VARL(k), F64(min)),
				U32(min),
				x)));
}

/**
 * \brief Checks if the 64 bit float variable \p k is NaN or out of the range \p min - \p max
 */
static RzILOpBool *not_in(RZ_NONNULL const char *k, st64 min, st64 max) {
	return OR(OR(FGT(VARL(k), F64(max)), FLT(VARL(k), F64(min))), IS_FNAN(VARL(k)));
}

#define set_FPU(k, x) SEQ2( \
	SETG("set_" #k, x), \
	BRANCH(VARG("set_" #k), set_PSW_##k(U32(1)), NOP()))

#define set_PSW_FSb(x)        set_PSW_FS(BOOL_TO_BV32(x))
#define set_FS_or_FI_FV_FU_FX set_PSW_FSb(f_op2_chain4(rz_il_op_new_bool_or, VARG("set_FI"), VARG("set_FV"), VARG("set_FU"), VARG("set_FX")))

/**
 * \brief Updates the PSW after the conversion of the 64 bit float variable \p k to an integer in the range \p min - \p max
 *
 * \p result is the converted value as a 64 bit float. The result of an invalid conversion is not reported as inexact.
 */
static RzILOpEffect *set_status_f2i(RZ_NONNULL const char *k, st64 min, st64 max, RZ_NONNULL RZ_OWN RzILOpFloat *result) {
	return SEQ3(set_FPU(FI, not_in(k, min, max)),
		set_FPU(FX, AND(INV(VARG("set_FI")), FNE(VARL(k), result))),
		set_PSW_FSb(OR(VARG("set_FX"), VARG("set_FI"))));
}

/**
 * \brief Convert single precision to a half precision
 *
 * Convert the contents of data register D[a] from IEEE-754-2008 32-bit single precision floating point to IEEE-754-2008
 * 16-bit half precision (data interchange) floating point format. The rounded result is put in data register D[c][15:0].
 * D[c][31:16] is set to zero.
 */
static RzAnalysisLiftedILOp ftohp(RzAsmTriCoreContext *ctx) {
	const char *a = R(1);
	const char *c = R(0);

	// D[c][15] = sign_32bit(D[a]); D[c][14:10] = 1FH; D[c][9:8] = D[a][22:21]; D[c][7:0] = D[a][7:0];
	// if ((D[c][9:0] == 0)) then D[c][8] = 1B; (the NaN is preserved)
	RzILOpPure *nan = SHL0(SHR0(VARG(a), 31), 15);
	nan = LOGOR(nan, U32(HP_POS_INFINITY));
	nan = LOGOR(nan, SHL0(BITS32(VARG(a), 21, 2), 8));
	nan = LOGOR(nan, BITS32(VARG(a), 0, 8));
	RzILOpPure *is_empty = IS_ZERO(LOGAND(VARG(a), U32(0x006000ff)));
	nan = LOGOR(nan, ITE(is_empty, U32(1 << 8), U32(0)));

	RzILOpPure *inf = ITE(MSB(VARG(a)), U32(HP_NEG_INFINITY), U32(HP_POS_INFINITY));
	RzILOpPure *result = ITE(IS_FINF(VARL("_fa")), inf,
		ITE(IS_FNAN(VARL("_fa")), nan, UNSIGNED(32, F2BV(VARL("_f_rounded")))));

	RzILOpEffect *set_status = SEQ5(
		set_FPU(FX, AND(INV(IS_FNAN(VARL("_fa"))), FNE(VARL("_fa"), FCONVERT(RZ_FLOAT_IEEE754_BIN_32, 0, VARL("_f_rounded"))))),
		set_FPU(FU, AND(FLT(FABS(VARL("_fa")), F32(HP_MIN_NORMAL)), VARG("set_FX"))),
		set_FPU(FV, AND(INV(IS_FINF(VARL("_fa"))), FGT(FABS(VARL("_fa")), F32(HP_MAX_VALUE)))),
		set_FPU(FI, IS_FNAN(VARL("_fa"))),
		set_FS_or_FI_FV_FU_FX);

	return SEQ4(
		SETL("_fa", denorm_to_zere_(F32, FLOATV32(VARG(a)))),
		SETL("_f_rounded", FCAST_(FCONVERT, RZ_FLOAT_IEEE754_BIN_16, VARL("_fa"), PSW_RM())),
		SETG(c, result),
		set_status);
}

/**
 * HPTOF D[c], D[a] (RR)
 * hp = D[a][15:0];
 * if (is_inf_16bit(hp)) then {
 *   // Signed Infinity
 *   if(sign_16bit(hp)) then {
 *     D[c][31:0] = NEG_INFINITY;
 *   } else {
 *     D[c][31:0] = POS_INFINITY;
 *   }
 * } else if (is_nan_16bit(hp)) then {
 *     // Signed NaN
 *     D[c][31] = sign_16bit(hp);
 *     D[c][30:23] = FFH;
 *     D[c][22:21] = D[a][9:8];
 *     D[c][20:8] = 0;
 *     D[c][7:0] = D[a][7:0];
 * } else {
 *   f = f_real_16bit(hp);
 *   D[c] = ieee754_32bit_format(f);
 * }
 */
static RzAnalysisLiftedILOp hptof(RzAsmTriCoreContext *ctx) {
	RzILOpPure *nan = LOGOR(SHL0(BITS32(VARL("_hp"), 15, 1), 31), U32(0x7f800000));
	nan = LOGOR(nan, SHL0(BITS32(VARL("_hp"), 8, 2), 21));
	nan = LOGOR(nan, BITS32(VARL("_hp"), 0, 8));
	return SEQ4(
		SETL("_hp", VARG(R(1))),
		SETL("_fa", FLOATV16(UNSIGNED(16, VARL("_hp")))),
		SETG(R(0), ITE(IS_FNAN(VARL("_fa")), nan, F2BV(FCONVERT(RZ_FLOAT_IEEE754_BIN_32, RZ_FLOAT_RMODE_RNE, VARL("_fa"))))),
		SEQ2(set_FPU(FI, IS_FNAN(VARL("_fa"))),
			set_PSW_FSb((VARG("set_FI")))));
}

/**
 * D[c], D[a] (RR)
 * if(is_nan(D[a])) then result = 0;
 * else if(f_real(D[a]) > 2^31-1) then result = 7FFFFFFFH;
 * else if(f_real(D[a]) < -2^31) then result = 80000000H;
 * else result = round_to_integer(D[a], PSW.RM);
 * D[c] = result[31:0];
 */
static RzAnalysisLiftedILOp ftoi(RzAsmTriCoreContext *ctx) {
	return SEQ4(
		SETL("_fa", _32F64(VARG(R(1)))),
		SETL("_result_i", minmax("_fa", ST32_MIN, ST32_MAX, round_to_integer(VARL("_fa"), PSW_RM()))),
		SETG(R(0), VARL("_result_i")),
		set_status_f2i("_fa", ST32_MIN, ST32_MAX, SINT2F(RZ_FLOAT_IEEE754_BIN_64, 0, VARL("_result_i"))));
}

/**
 * FTOIZ D[c], D[a] (RR)
 * if(is_nan(D[a])) then result = 0;
 * else if(f_real(D[a]) > 2^31-1) then result = 7FFFFFFFH;
 * else if(f_real(D[a]) < -2^31) then result = 80000000H;
 * else result = round_to_integer(D[a], 11B);
 * D[c] = result[31:0];
 */
static RzAnalysisLiftedILOp ftoiz(RzAsmTriCoreContext *ctx) {
	return SEQ4(
		SETL("_fa", _32F64(VARG(R(1)))),
		SETL("_result_i", minmax("_fa", ST32_MIN, ST32_MAX, F2SINT32(VARL("_fa"), RZ_FLOAT_RMODE_RTZ))),
		SETG(R(0), VARL("_result_i")),
		set_status_f2i("_fa", ST32_MIN, ST32_MAX, SINT2F(RZ_FLOAT_IEEE754_BIN_64, 0, VARL("_result_i"))));
}

/**
 * D[c], D[a] (RR)
 *
 * rounded_result = ieee754_round(i_real(D[a]), PSW.RM);
 * result = ieee754_32bit_format(rounded_result);
 * D[c] = result[31:0];
 */
static RzAnalysisLiftedILOp itof(RzAsmTriCoreContext *ctx) {
	return SEQ4(
		SETL("_fa", SINT2F(RZ_FLOAT_IEEE754_BIN_64, 0, VARG(R(1)))),
		SETL("_result", FCAST32(FCONVERT, RZ_FLOAT_IEEE754_BIN_32, VARL("_fa"), PSW_RM())),
		SETG(R(0), F2BV(VARL("_result"))),
		SEQ2(set_FPU(FX, FNE(VARL("_fa"), F3264(VARL("_result")))),
			set_PSW_FSb(VARG("set_FX"))));
}

static RzAnalysisLiftedILOp ftou(RzAsmTriCoreContext *ctx) {
	return SEQ4(
		SETL("_fa", _32F64(VARG(R(1)))),
		SETL("_result_i", minmax("_fa", 0, UT32_MAX, round_to_unsigned(VARL("_fa"), PSW_RM()))),
		SETG(R(0), VARL("_result_i")),
		set_status_f2i("_fa", 0, UT32_MAX, INT2F(RZ_FLOAT_IEEE754_BIN_64, 0, VARL("_result_i"))));
}

static RzAnalysisLiftedILOp ftouz(RzAsmTriCoreContext *ctx) {
	return SEQ4(
		SETL("_fa", _32F64(VARG(R(1)))),
		SETL("_result_i", minmax("_fa", 0, UT32_MAX, F2UINT32(VARL("_fa"), RZ_FLOAT_RMODE_RTZ))),
		SETG(R(0), VARL("_result_i")),
		set_status_f2i("_fa", 0, UT32_MAX, INT2F(RZ_FLOAT_IEEE754_BIN_64, 0, VARL("_result_i"))));
}

static RzAnalysisLiftedILOp utof(RzAsmTriCoreContext *ctx) {
	return SEQ4(
		SETL("_fa", INT2F(RZ_FLOAT_IEEE754_BIN_64, 0, VARG(R(1)))),
		SETL("_result", FCAST32(FCONVERT, RZ_FLOAT_IEEE754_BIN_32, VARL("_fa"), PSW_RM())),
		SETG(R(0), F2BV(VARL("_result"))),
		SEQ2(set_FPU(FX, FNE(VARL("_fa"), F3264(VARL("_result")))),
			set_PSW_FSb(VARG("set_FX"))));
}

/**
 * FTOQ31 D[c], D[a], D[b] (RR)
 * arg_a = denorm_to_zere64(f_real(D[a]);
 * if(is_nan(D[a])) then result = 0;
 * else precise_result = mul(arg_a, 2^-D[b][8:0]);
 * if(precise_result > q_real(7FFFFFFFH)) then result = 7FFFFFFFH;
 * else if(precise_result < -1.0) then result = 80000000H;
 * else result = round_to_q31(precise_result);
 * D[c] = result[31:0];
 *
 * The value of a Q31 number is n / 2^31, so here the result is scaled by 2^31 to be an integer.
 */
static RzAnalysisLiftedILOp ftoq31(RzAsmTriCoreContext *ctx) {
	return SEQ4(
		SETL("_scaled", FMUL(0, denorm_to_zere64(_32F64(VARG(R(1)))), power_of_2(VARG(R(2)), 31, true))),
		SETL("_result_i", minmax("_scaled", ST32_MIN, ST32_MAX, round_to_integer(VARL("_scaled"), PSW_RM()))),
		SETG(R(0), VARL("_result_i")),
		set_status_f2i("_scaled", ST32_MIN, ST32_MAX, SINT2F(RZ_FLOAT_IEEE754_BIN_64, 0, VARL("_result_i"))));
}

static RzAnalysisLiftedILOp ftoq31z(RzAsmTriCoreContext *ctx) {
	return SEQ4(
		SETL("_scaled", FMUL(0, denorm_to_zere64(_32F64(VARG(R(1)))), power_of_2(VARG(R(2)), 31, true))),
		SETL("_result_i", minmax("_scaled", ST32_MIN, ST32_MAX, F2SINT32(VARL("_scaled"), RZ_FLOAT_RMODE_RTZ))),
		SETG(R(0), VARL("_result_i")),
		set_status_f2i("_scaled", ST32_MIN, ST32_MAX, SINT2F(RZ_FLOAT_IEEE754_BIN_64, 0, VARL("_result_i"))));
}

/**
 * Q31TOF D[c], D[a], D[b] (RR)
 *
 * precise_result = mul(q_real(D[a]),2^D[b][8:0]);
 * rounded_result = ieee754_round(precise_result, PSW.RM);
 * result = ieee754_32bit_format(rounded_result);
 * D[c] = result[31:0];
 *
 * A subnormal result is replaced with a zero of the same sign.
 */
static RzAnalysisLiftedILOp q31tof(RzAsmTriCoreContext *ctx) {
	return SEQ5(
		SETL("_precise_result", FMUL(0, SINT2F(RZ_FLOAT_IEEE754_BIN_64, 0, VARG(R(1))), power_of_2(VARG(R(2)), -31, false))),
		SETL("_rounded_result", FCAST32(FCONVERT, RZ_FLOAT_IEEE754_BIN_32, VARL("_precise_result"), PSW_RM())),
		SETL("_result", denorm_to_zere_(F32, VARL("_rounded_result"))),
		SETG(R(0), F2BV(VARL("_result"))),
		SEQ3(set_FPU(FX, FNE(VARL("_precise_result"), F3264(VARL("_result")))),
			set_FPU(FU, AND(INV(IS_FZERO(VARL("_precise_result"))), FLT(FABS(VARL("_precise_result")), F64(0x1p-126)))),
			set_PSW_FSb(OR(VARG("set_FX"), VARG("set_FU")))));
}

static RzAnalysisLiftedILOp cmp_f(RzAsmTriCoreContext *ctx) {
	const char *rc = R(0);
	const char *ra = R(1);
	const char *rb = R(2);
	return SETG(rc,
		f_op2_chain6(rz_il_op_new_log_or,
			BOOL_TO_BV32(FLT(FLOATV32(VARG(ra)), FLOATV32(VARG(rb)))),
			SHL0(BOOL_TO_BV32(FEQ(FLOATV32(VARG(ra)), FLOATV32(VARG(rb)))), 1),
			SHL0(BOOL_TO_BV32(FGT(FLOATV32(VARG(ra)), FLOATV32(VARG(rb)))), 2),
			SHL0(BOOL_TO_BV32(OR(IS_FNAN(FLOATV32(VARG(ra))), IS_FNAN(FLOATV32(VARG(rb))))), 3),
			SHL0(BOOL_TO_BV32(is_denorm(VARG(ra))), 4),
			SHL0(BOOL_TO_BV32(is_denorm(VARG(rb))), 5)));
}

#define SEQ10(e0, e1, e2, e3, e4, e5, e6, e7, e8, e9) SEQN(10, e0, e1, e2, e3, e4, e5, e6, e7, e8, e9)

/**
 * ADD.F D[c], D[d], D[a] (RRR)
 * arg_a = denorm_to_zere64(f_real(D[a]);
 * arg_b = denorm_to_zere64(f_real(D[d]);
 * if(is_nan(D[a]) OR is_nan(D[d])) then result = QUIET_NAN;
 * else if(is_pos_inf(D[a]) AND is_neg_inf(D[d])) then result = ADD_NAN;
 * else if(is_neg_inf(D[a]) AND is_pos_inf(D[d])) then result = ADD_NAN;
 * else {
 *   precise_result = add(arg_a,arg_b);
 *   normal_result = denorm_to_zere64(precise_result);
 *   rounded_result = ieee754_round(normal_result, PSW.RM);
 *   result = ieee754_32bit_format(rounded_result);
 * }
 * D[c] = result[31:0];
 */
static RzAnalysisLiftedILOp add_f(RzAsmTriCoreContext *ctx) {
	RzAnalysisLiftedILOp set_status = SEQ5(
		set_FPU(FI, IS_FNAN(VARL("_result"))),
		set_FPU(FV, IS_FINF(VARL("_rounded_result"))),
		set_FPU(FU, FLT(FABS(VARL("_precise_result")), F64(0x1p-126))),
		set_FPU(FX, AND(FNE(VARL("_precise_result"), F3264(VARL("_result"))), INV(VARG("set_FI")))),
		set_FS_or_FI_FV_FU_FX);

	return SEQ10(
		SETL("_fa", _32F64(VARG(R(1)))),
		SETL("_fb", _32F64(VARG(R(2)))),
		SETL("_arg_a", denorm_to_zere64(VARL("_fa"))),
		SETL("_arg_b", denorm_to_zere64(VARL("_fb"))),
		SETL("_precise_result", FADD(0, VARL("_arg_a"), VARL("_arg_b"))),
		SETL("_normal_result", denorm_to_zere64(VARL("_precise_result"))),
		SETL("_rounded_result", FCAST32(FCONVERT, RZ_FLOAT_IEEE754_BIN_32, VARL("_normal_result"), PSW_RM())),
		SETL("_result",
			ITE(OR(IS_FNAN(VARL("_fa")), IS_FNAN(VARL("_fb"))),
				FLOATV32(U32(QUIET_NAN)),
				ITE(IS_FNAN(VARL("_precise_result")),
					FLOATV32(U32(ADD_NAN)),
					VARL("_rounded_result")))),
		SETG(R(0), F2BV(VARL("_result"))),
		set_status);
}

static RzAnalysisLiftedILOp sub_f(RzAsmTriCoreContext *ctx) {
	RzAnalysisLiftedILOp set_status = SEQ5(
		set_FPU(FI, IS_FNAN(VARL("_result"))),
		set_FPU(FV, IS_FINF(VARL("_rounded_result"))),
		set_FPU(FU, FLT(FABS(VARL("_precise_result")), F64(0x1p-126))),
		set_FPU(FX, AND(FNE(VARL("_precise_result"), F3264(VARL("_result"))), INV(VARG("set_FI")))),
		set_FS_or_FI_FV_FU_FX);

	return SEQ10(
		SETL("_fa", _32F64(VARG(R(1)))),
		SETL("_fb", _32F64(VARG(R(2)))),
		SETL("_arg_a", denorm_to_zere64(VARL("_fa"))),
		SETL("_arg_b", denorm_to_zere64(VARL("_fb"))),
		SETL("_precise_result", FSUB(0, VARL("_arg_a"), VARL("_arg_b"))),
		SETL("_normal_result", denorm_to_zere64(VARL("_precise_result"))),
		SETL("_rounded_result", FCAST32(FCONVERT, RZ_FLOAT_IEEE754_BIN_32, VARL("_normal_result"), PSW_RM())),
		SETL("_result",
			ITE(OR(IS_FNAN(VARL("_fa")), IS_FNAN(VARL("_fb"))),
				FLOATV32(U32(QUIET_NAN)),
				ITE(IS_FNAN(VARL("_precise_result")),
					FLOATV32(U32(ADD_NAN)),
					VARL("_rounded_result")))),
		SETG(R(0), F2BV(VARL("_result"))),
		set_status);
}

static RzAnalysisLiftedILOp mul_f(RzAsmTriCoreContext *ctx) {
	RzAnalysisLiftedILOp set_status = SEQ5(
		set_FPU(FI, OR(OR(IS_FNAN(VARL("_fa")), IS_FNAN(VARL("_fb"))), IS_FNAN(VARL("_result")))),
		set_FPU(FV, IS_FINF(VARL("_rounded_result"))),
		set_FPU(FU, FLT(FABS(VARL("_precise_result")), F64(0x1p-126))),
		set_FPU(FX, AND(FNE(VARL("_precise_result"), F3264(VARL("_result"))), INV(VARG("set_FI")))),
		set_FS_or_FI_FV_FU_FX);

	return SEQ10(
		SETL("_fa", _32F64(VARG(R(1)))),
		SETL("_fb", _32F64(VARG(R(2)))),
		SETL("_arg_a", denorm_to_zere64(VARL("_fa"))),
		SETL("_arg_b", denorm_to_zere64(VARL("_fb"))),
		SETL("_precise_result", FMUL(0, VARL("_arg_a"), VARL("_arg_b"))),
		SETL("_normal_result", denorm_to_zere64(VARL("_precise_result"))),
		SETL("_rounded_result", FCAST32(FCONVERT, RZ_FLOAT_IEEE754_BIN_32, VARL("_normal_result"), PSW_RM())),
		SETL("_result",
			ITE(OR(IS_FNAN(VARL("_fa")), IS_FNAN(VARL("_fb"))),
				FLOATV32(U32(QUIET_NAN)),
				ITE(IS_FNAN(VARL("_precise_result")),
					FLOATV32(U32(MUL_NAN)),
					VARL("_rounded_result")))),
		SETG(R(0), F2BV(VARL("_result"))),
		set_status);
}

static RzAnalysisLiftedILOp div_f(RzAsmTriCoreContext *ctx) {
	RzAnalysisLiftedILOp set_status = SEQ6(
		set_FPU(FI, OR(OR(IS_FNAN(VARL("_fa")), IS_FNAN(VARL("_fb"))), IS_FNAN(VARL("_result")))),
		set_FPU(FV, IS_FINF(VARL("_rounded_result"))),
		set_FPU(FZ, AND(IS_FZERO(VARL("_fb")), INV(IS_FINF(VARL("_fa"))))),
		set_FPU(FU, FLT(FABS(VARL("_precise_result")), F64(0x1p-126))),
		set_FPU(FX, AND(FNE(VARL("_precise_result"), F3264(VARL("_result"))), INV(VARG("set_FI")))),
		set_FS_or_FI_FV_FU_FX);

	return SEQ10(
		SETL("_fa", _32F64(VARG(R(1)))),
		SETL("_fb", _32F64(VARG(R(2)))),
		SETL("_arg_a", denorm_to_zere64(VARL("_fa"))),
		SETL("_arg_b", denorm_to_zere64(VARL("_fb"))),
		SETL("_precise_result", FDIV(0, VARL("_arg_a"), VARL("_arg_b"))),
		SETL("_normal_result", denorm_to_zere64(VARL("_precise_result"))),
		SETL("_rounded_result", FCAST32(FCONVERT, RZ_FLOAT_IEEE754_BIN_32, VARL("_normal_result"), PSW_RM())),
		SETL("_result",
			ITE(OR(IS_FNAN(VARL("_fa")), IS_FNAN(VARL("_fb"))),
				FLOATV32(U32(QUIET_NAN)),
				ITE(IS_FNAN(VARL("_precise_result")),
					FLOATV32(U32(DIV_NAN)),
					VARL("_rounded_result")))),
		SETG(R(0), F2BV(VARL("_result"))),
		set_status);
}

static RzAnalysisLiftedILOp qseed_f(RzAsmTriCoreContext *ctx) {
	RzAnalysisLiftedILOp set_status = SEQ2(
		set_FPU(FI, OR(IS_FNAN(VARL("_fa")), IS_FNAN(VARL("_result")))),
		set_PSW_FSb(VARG("set_FI")));

	return SEQ6(
		SETL("_fa", _32F64(VARG(R(1)))),
		SETL("_arg_a", denorm_to_zere64(VARL("_fa"))),
		SETL("_normal_result", FCAST32(FCONVERT, RZ_FLOAT_IEEE754_BIN_32, FDIV(0, F64(1.0), FSQRT(0, VARL("_arg_a"))), PSW_RM())),
		SETL("_result",
			ITE(IS_FNAN(VARL("_fa")),
				FLOATV32(U32(QUIET_NAN)),
				ITE(IS_FZERO(VARL("_arg_a")),
					FLOATV32(LOGOR(LOGAND(VARG(R(1)), U32(0x80000000)), U32(0x7f800000))),
					ITE(FLT(VARL("_fa"), F64(0)),
						FLOATV32(U32(SQRT_NAN)),
						VARL("_normal_result"))))),
		SETG(R(0), F2BV(VARL("_result"))),
		set_status);
}

static RzAnalysisLiftedILOp madd_f(RzAsmTriCoreContext *ctx) {
	RzAnalysisLiftedILOp set_status = SEQ5(
		set_FPU(FI, OR(OR(OR(IS_FNAN(VARL("_fa")), IS_FNAN(VARL("_fb"))), IS_FNAN(VARL("_fc"))), IS_FNAN(VARL("_result")))),
		set_FPU(FV, IS_FINF(VARL("_rounded_result"))),
		set_FPU(FU, FLT(FABS(VARL("_precise_result")), F64(0x1p-126))),
		set_FPU(FX, AND(FNE(VARL("_precise_result"), F3264(VARL("_result"))), INV(VARG("set_FI")))),
		set_FS_or_FI_FV_FU_FX);

	return SEQN(13,
		SETL("_fa", _32F64(VARG(R(2)))),
		SETL("_fb", _32F64(VARG(R(3)))),
		SETL("_fc", _32F64(VARG(R(1)))),
		SETL("_arg_a", denorm_to_zere64(VARL("_fa"))),
		SETL("_arg_b", denorm_to_zere64(VARL("_fb"))),
		SETL("_arg_c", denorm_to_zere64(VARL("_fc"))),
		SETL("_precise_mul_result", FMUL(0, VARL("_arg_a"), VARL("_arg_b"))),
		SETL("_precise_result", FADD(0, VARL("_precise_mul_result"), VARL("_arg_c"))),
		SETL("_normal_result", denorm_to_zere64(VARL("_precise_result"))),
		SETL("_rounded_result", FCAST32(FCONVERT, RZ_FLOAT_IEEE754_BIN_32, VARL("_normal_result"), PSW_RM())),
		SETL("_result",
			ITE(OR(OR(IS_FNAN(VARL("_fa")), IS_FNAN(VARL("_fb"))), IS_FNAN(VARL("_fc"))),
				FLOATV32(U32(QUIET_NAN)),
				ITE(IS_FNAN(VARL("_precise_mul_result")),
					FLOATV32(U32(MUL_NAN)),
					ITE(IS_FNAN(VARL("_precise_result")),
						FLOATV32(U32(ADD_NAN)),
						VARL("_rounded_result"))))),
		SETG(R(0), F2BV(VARL("_result"))),
		set_status);
}

static RzAnalysisLiftedILOp msub_f(RzAsmTriCoreContext *ctx) {
	RzAnalysisLiftedILOp set_status = SEQ5(
		set_FPU(FI, OR(OR(OR(IS_FNAN(VARL("_fa")), IS_FNAN(VARL("_fb"))), IS_FNAN(VARL("_fc"))), IS_FNAN(VARL("_result")))),
		set_FPU(FV, IS_FINF(VARL("_rounded_result"))),
		set_FPU(FU, FLT(FABS(VARL("_precise_result")), F64(0x1p-126))),
		set_FPU(FX, AND(FNE(VARL("_precise_result"), F3264(VARL("_result"))), INV(VARG("set_FI")))),
		set_FS_or_FI_FV_FU_FX);

	return SEQN(13,
		SETL("_fa", _32F64(VARG(R(2)))),
		SETL("_fb", _32F64(VARG(R(3)))),
		SETL("_fc", _32F64(VARG(R(1)))),
		SETL("_arg_a", denorm_to_zere64(VARL("_fa"))),
		SETL("_arg_b", denorm_to_zere64(VARL("_fb"))),
		SETL("_arg_c", denorm_to_zere64(VARL("_fc"))),
		SETL("_precise_mul_result", FMUL(0, VARL("_arg_a"), VARL("_arg_b"))),
		SETL("_precise_result", FSUB(0, VARL("_arg_c"), VARL("_precise_mul_result"))),
		SETL("_normal_result", denorm_to_zere64(VARL("_precise_result"))),
		SETL("_rounded_result", FCAST32(FCONVERT, RZ_FLOAT_IEEE754_BIN_32, VARL("_normal_result"), PSW_RM())),
		SETL("_result",
			ITE(OR(OR(IS_FNAN(VARL("_fa")), IS_FNAN(VARL("_fb"))), IS_FNAN(VARL("_fc"))),
				FLOATV32(U32(QUIET_NAN)),
				ITE(IS_FNAN(VARL("_precise_mul_result")),
					FLOATV32(U32(MUL_NAN)),
					ITE(IS_FNAN(VARL("_precise_result")),
						FLOATV32(U32(ADD_NAN)),
						VARL("_rounded_result"))))),
		SETG(R(0), F2BV(VARL("_result"))),
		set_status);
}
