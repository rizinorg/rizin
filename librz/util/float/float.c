// SPDX-FileCopyrightText: 2022 heersin <teablearcher@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file float.c
 * This file implements IEEE-754 binary float number operations (32/64/128)
 * IEEE binary representations, use binary digits to represent float. machine-friendly
 * binary32 format (single) : use a 32 bits bitvector to represent float
 * 	32 bits = 1 (sign bit) + 8 (exponent bits) + 23 (mantissa bits)
 * 	exponent value range : -126 ~ 127
 * binary64 format (double) : use a 64 bits bitvector to represent float
 *  	64 bits = 1 (sign bit) + 11 (exponent bits) + 52 (mantissa bits)
 * 	exponent value range : -1022 ~ 1023
 * binary128 format, use a 128 bits bitvector to represent float
 *  	128 bits = 1 (sign bit) + 15 (exponent bits) + 112 (mantissa bits)
 * 	exponent value range : -16382 ~ 16383
 **/

#include "rz_util/rz_float.h"
#include <rz_util/rz_alloc_i.h>

static RzFloat *float_overflow_result(RzFloatFormat format, bool sign, RzFloatRMode mode);

#include "float_internal.c"
#include <rz_userconf.h>
#include <math.h>
#include <fenv.h>
#include <softfloat.h>

RZ_API RzFloatRPrecision rz_float_ext80_get_rounding_precision(void) {
	switch (extF80_roundingPrecision) {
	case RZ_FLOAT_RPREC_32:
	case RZ_FLOAT_RPREC_64:
	case RZ_FLOAT_RPREC_80:
		return (RzFloatRPrecision)extF80_roundingPrecision;
	default:
		return RZ_FLOAT_RPREC_UNK;
	}
}

RZ_API bool rz_float_ext80_set_rounding_precision(RzFloatRPrecision precision) {
	switch (precision) {
	case RZ_FLOAT_RPREC_32:
	case RZ_FLOAT_RPREC_64:
	case RZ_FLOAT_RPREC_80:
		extF80_roundingPrecision = precision;
		return true;
	default:
		return false;
	}
}

/**
 * \defgroup rz_float_special_group Special values
 * generates NaN and infinity for float/double/long double
 * \{
 */
#define define_types_gen_nan(fname, ftype) \
	RZ_API ftype rz_types_gen_##fname##_nan() { \
		/* The static modifier is on purpose and necessary for all compilers \
		 * to avoid optimizing them and generate NaN values portably */ \
		static ftype zero = 0; \
		ftype ret = zero / zero; \
		feclearexcept(FE_ALL_EXCEPT); \
		return ret; \
	}

#define define_types_gen_inf(fname, ftype) \
	RZ_API ftype rz_types_gen_##fname##_inf() { \
		/* The static modifier is on purpose and necessary for all compilers \
		 * to avoid optimizing them and generate INF values portably */ \
		static ftype zero = 0; \
		static ftype one = 1.0; \
		ftype ret = one / zero; \
		feclearexcept(FE_ALL_EXCEPT); \
		return ret; \
	}

define_types_gen_nan(f32, float);
define_types_gen_nan(f64, double);
define_types_gen_nan(f128, long double);
define_types_gen_inf(f32, float);
define_types_gen_inf(f64, double);
define_types_gen_inf(f128, long double);
/** \} */ // end rz_float_special_group

/**
 * \defgroup rz_float_softfloat_group SoftFloat helpers
 * utilities to inter-operate with SoftFloat
 * \{
 */
static inline float16_t to_float16(RzFloat *f16) {
	rz_warn_if_fail(f16->r == RZ_FLOAT_IEEE754_BIN_16);
	float16_t ret = {
		.v = (ut16)rz_bv_to_ut32(f16->s)
	};
	return ret;
}

static inline float32_t to_float32(RzFloat *f32) {
	rz_warn_if_fail(f32->r == RZ_FLOAT_IEEE754_BIN_32);
	float32_t ret = {
		.v = rz_bv_to_ut32(f32->s)
	};
	return ret;
}

static inline float64_t to_float64(RzFloat *f64) {
	rz_warn_if_fail(f64->r == RZ_FLOAT_IEEE754_BIN_64);
	float64_t ret = {
		.v = rz_bv_to_ut64(f64->s)
	};
	return ret;
}

static inline extFloat80_t to_float80(RzFloat *f80) {
	rz_warn_if_fail(f80->r == RZ_FLOAT_IEEE754_BIN_80);

	extFloat80_t ret;
	ret.signif = rz_bv_to_ut64(f80->s);

	ut16 upper = 0;
	for (ut8 i = 79; i >= 64; i--) {
		upper <<= 1;
		upper |= rz_bv_get(f80->s, i);
	}
	ret.signExp = upper;

	return ret;
}

static inline float128_t to_float128(RzFloat *f128) {
	rz_warn_if_fail(f128->r == RZ_FLOAT_IEEE754_BIN_128);

	float128_t ret;
	ret.v[0] = rz_bv_to_ut64(f128->s);

	ut64 upper = 0;
	for (ut8 i = 127; i >= 64; i--) {
		upper <<= 1;
		upper |= rz_bv_get(f128->s, i);
	}
	ret.v[1] = upper;

	return ret;
}

static inline RzFloat *set_exception_flags(RzFloat *f) {
	if (softfloat_exceptionFlags & softfloat_flag_inexact) {
		f->exception |= RZ_FLOAT_E_INEXACT;
	}
	if (softfloat_exceptionFlags & softfloat_flag_underflow) {
		f->exception |= RZ_FLOAT_E_UNDERFLOW;
	}
	if (softfloat_exceptionFlags & softfloat_flag_overflow) {
		f->exception |= RZ_FLOAT_E_OVERFLOW;
	}
	if (softfloat_exceptionFlags & softfloat_flag_infinite) {
		f->exception |= RZ_FLOAT_E_DIV_ZERO;
	}
	if (softfloat_exceptionFlags & softfloat_flag_invalid) {
		f->exception |= RZ_FLOAT_E_INVALID_OP;
	}

	softfloat_exceptionFlags = 0;
	return f;
}

static inline RzFloat *of_float16(float16_t f16) {
	RzFloat *ret = rz_float_new(RZ_FLOAT_IEEE754_BIN_16);

	rz_bv_set_from_ut64(ret->s, f16.v);
	return set_exception_flags(ret);
}

static inline RzFloat *of_float32(float32_t f32) {
	RzFloat *ret = rz_float_new(RZ_FLOAT_IEEE754_BIN_32);

	rz_bv_set_from_ut64(ret->s, f32.v);
	return set_exception_flags(ret);
}

static inline RzFloat *of_float64(float64_t f64) {
	RzFloat *ret = rz_float_new(RZ_FLOAT_IEEE754_BIN_64);

	rz_bv_set_from_ut64(ret->s, f64.v);
	return set_exception_flags(ret);
}

static inline RzFloat *of_float80(extFloat80_t f80) {
	RzFloat *ret = rz_float_new(RZ_FLOAT_IEEE754_BIN_80);

	rz_bv_set_from_ut64(ret->s, f80.signif);

	ut16 upper = f80.signExp;
	for (ut8 i = 0; i < 16; i++) {
		rz_bv_set(ret->s, 64 + i, upper & 1);
		upper >>= 1;
	}

	return set_exception_flags(ret);
}

static inline RzFloat *of_float128(float128_t f128) {
	RzFloat *ret = rz_float_new(RZ_FLOAT_IEEE754_BIN_128);

	rz_bv_set_from_ut64(ret->s, f128.v[0]);

	ut64 upper = f128.v[1];
	for (ut8 i = 0; i < 64; i++) {
		rz_bv_set(ret->s, 64 + i, upper & 1);
		upper >>= 1;
	}

	return set_exception_flags(ret);
}

static int8_t rounding_mode_mapping[] = {
	[RZ_FLOAT_RMODE_RNE] = softfloat_round_near_even,
	[RZ_FLOAT_RMODE_RNA] = softfloat_round_near_maxMag,
	[RZ_FLOAT_RMODE_RTP] = softfloat_round_max,
	[RZ_FLOAT_RMODE_RTN] = softfloat_round_min,
	[RZ_FLOAT_RMODE_RTZ] = softfloat_round_minMag,
};

static inline bool set_float_rounding_mode(RzFloatRMode mode) {
	if (mode < RZ_FLOAT_RMODE_RNE || mode >= RZ_FLOAT_RMODE_UNK) {
		return false;
	}
	softfloat_roundingMode = rounding_mode_mapping[mode];
	return true;
}

static RzFloat *float_overflow_result(RzFloatFormat format, bool sign, RzFloatRMode mode) {
	bool to_infinity = mode == RZ_FLOAT_RMODE_RNE || mode == RZ_FLOAT_RMODE_RNA ||
		(!sign && mode == RZ_FLOAT_RMODE_RTP) || (sign && mode == RZ_FLOAT_RMODE_RTN);
	RzFloat *ret = to_infinity ? rz_float_new_inf(format, sign) : rz_float_new(format);
	if (!ret) {
		return NULL;
	}
	if (!to_infinity) {
		ut32 total_len = rz_float_get_format_info(format, RZ_FLOAT_INFO_TOTAL_LEN);
		ut32 exp_len = rz_float_get_format_info(format, RZ_FLOAT_INFO_EXP_LEN);
		ut32 man_len = rz_float_get_format_info(format, RZ_FLOAT_INFO_MAN_LEN);
		rz_bv_set_range(ret->s, 0, man_len - 1, true);
		rz_bv_set_range(ret->s, man_len + 1, man_len + exp_len - 1, true);
		if (format == RZ_FLOAT_IEEE754_BIN_80) {
			rz_bv_set(ret->s, man_len - 1, true);
		}
		rz_bv_set(ret->s, total_len - 1, sign);
	}
	ret->exception = RZ_FLOAT_E_OVERFLOW | RZ_FLOAT_E_INEXACT;
	return ret;
}

static inline bool f128_is_special(float128_t value) {
	return (value.v[1] & UINT64_C(0x7fff000000000000)) == UINT64_C(0x7fff000000000000);
}

static inline bool f128_is_zero(float128_t value) {
	return !value.v[0] && !(value.v[1] & UINT64_C(0x7fffffffffffffff));
}

static inline bool ext_f80_is_special(extFloat80_t value) {
	return (value.signExp & 0x7fff) == 0x7fff;
}
/** \} */ // end rz_float_softfloat_group

/**
 * \brief return the bitvector string of a float
 * \param f float
 * \return char* string of bitvector
 */
RZ_API RZ_OWN char *rz_float_as_bit_string(RZ_NULLABLE RzFloat *f) {
	if (!f || !f->s) {
		return NULL;
	}
	return rz_bv_as_string(f->s);
}

/**
 * \brief return the bitvector hex string of a float
 * \param f float
 * \param use_pad use padding before the hex string
 * \return char* hex string of bitvector
 */
RZ_API RZ_OWN char *rz_float_as_hex_string(RZ_NULLABLE RzFloat *f, bool use_pad) {
	if (!f || !f->s) {
		return NULL;
	}
	return rz_bv_as_hex_string(f->s, use_pad);
}

/**
 * \brief return a human-readable string of float
 * \param f float
 * \return a human-readable string of float.
 * exponent part and mantissa part would be split as follows:
 * 'sign' 'exponent part' | 'mantissa part'
 *  1.0f would be shown as +01111111|00000000000000000000000
 */
RZ_API RZ_OWN char *rz_float_as_string(RZ_NULLABLE RzFloat *f) {
	if (!f || !f->s) {
		return NULL;
	}

	ut32 man_len = rz_float_get_format_info(f->r, RZ_FLOAT_INFO_MAN_LEN);
	ut32 exp_len = rz_float_get_format_info(f->r, RZ_FLOAT_INFO_EXP_LEN);
	ut32 total = rz_float_get_format_info(f->r, RZ_FLOAT_INFO_TOTAL_LEN);

	char *str = (char *)malloc(total + 2);
	if (!str) {
		return NULL;
	}

	ut32 pos = rz_bv_len(f->s) - 1;
	ut32 i;

	str[0] = rz_float_is_negative(f) ? '-' : '+';
	pos -= 1;

	for (i = 0; i < exp_len; ++i) {
		str[1 + i] = rz_bv_get(f->s, pos - i) ? '1' : '0';
	}
	str[1 + exp_len] = '|';

	for (i = 0; i < man_len; ++i) {
		str[exp_len + 2 + i] = rz_bv_get(f->s, pos - exp_len - i) ? '1' : '0';
	}

	str[total + 1] = '\0';
	return str;
}

static int float_exponent(RzFloat *f) {
	RzBitVector *expt = rz_float_get_exponent_squashed(f);
	if (!expt) {
		return 0;
	}
	int value = (int)rz_bv_to_ut32(expt);
	rz_bv_free(expt);
	return value;
}

static bool float_is_mantissa_zero(RzFloat *f) {
	RzBitVector *mantissa = rz_float_get_mantissa_squashed(f);
	if (!mantissa) {
		return false;
	}
	bool is_zero = rz_bv_is_zero_vector(mantissa);
	rz_bv_free(mantissa);
	return is_zero;
}

#define define_cast_to_type(fname, ftype, f_ldexp) \
	static ftype cast_to_##fname(RzFloat *f) { \
		const ftype zero = 0.0; \
		const ftype one = 1.0; \
		const ftype two = 2.0; \
		bool is_negative = rz_float_is_negative(f); \
		if (rz_float_is_inf(f)) { \
			return is_negative ? (one / zero) : (-one / zero); \
		} else if (rz_float_is_nan(f)) { \
			return zero / zero; \
		} else if (rz_float_is_zero(f)) { \
			return zero; \
		} \
		int bias = rz_float_get_format_info(f->r, RZ_FLOAT_INFO_BIAS) - 1; \
		ut32 manl = rz_float_get_format_info(f->r, RZ_FLOAT_INFO_MAN_LEN); \
		if (f->r == RZ_FLOAT_IEEE754_BIN_80) { \
			/* Special case, see [rz_float_info_bin80] for more. */ \
			manl--; \
		} \
		int exponent = float_exponent(f) - bias; \
		ftype fractional = 0.0; \
		for (ut32 i = 0; i < manl; ++i) { \
			if (rz_bv_get(f->s, i)) { \
				fractional += one; \
			} \
			fractional /= two; \
		} \
		if (!(!float_exponent(f) && !float_is_mantissa_zero(f))) { \
			fractional += one; \
			fractional /= two; \
		} \
		ftype result = f_ldexp(fractional, exponent); \
		return is_negative ? -result : result; \
	}

define_cast_to_type(float, float, ldexpf);
define_cast_to_type(double, double, ldexp);
define_cast_to_type(long_double, long double, ldexpl);

/**
 * \brief return a decimal number (like -1.56) in string form of the float
 * \param f  Float
 * \return   A human-readable decimal in string form of float.
 */
RZ_API RZ_OWN char *rz_float_as_dec_string(RZ_NULLABLE RzFloat *f) {
	if (!f || !f->s) {
		return NULL;
	}

	RzFloatSpec type = rz_float_detect_spec(f);
	switch (type) {
	case RZ_FLOAT_SPEC_ZERO:
		return rz_str_dup("0.0");
	case RZ_FLOAT_SPEC_PINF:
		return rz_str_dup("+inf");
	case RZ_FLOAT_SPEC_NINF:
		return rz_str_dup("-inf");
	case RZ_FLOAT_SPEC_QNAN:
		/* fall-thru */
	case RZ_FLOAT_SPEC_SNAN:
		return rz_str_dup("nan");
	default:
		break;
	}

	long double result = 0;
	switch (f->r) {
	case RZ_FLOAT_IEEE754_BIN_32:
		result = cast_to_float(f);
		break;
	case RZ_FLOAT_IEEE754_BIN_64:
		result = cast_to_double(f);
		break;
	case RZ_FLOAT_IEEE754_BIN_80:
		result = cast_to_long_double(f);
		break;
	case RZ_FLOAT_IEEE754_BIN_128:
		result = cast_to_long_double(f);
		break;
	case RZ_FLOAT_IEEE754_DEC_64:
		/* fall-thru */
	case RZ_FLOAT_IEEE754_DEC_128:
		/* fall-thru */
	default:
		RZ_LOG_ERROR("float: string: unsupported format %u\n", f->r);
		return NULL;
	}

	return rz_str_newf("%" LDBLFMTg, result);
}

/**
 * \brief Get const attributes from float
 * \param format RzFloatFormat, format of a float
 * \param which_info Specify an attribute
 * \return ut32 const value bind with `which_info`
 */
RZ_API ut32 rz_float_get_format_info(RzFloatFormat format, RzFloatInfo which_info) {
	switch (format) {
	case RZ_FLOAT_IEEE754_BIN_16:
		return rz_float_info_bin16(which_info);
	case RZ_FLOAT_IEEE754_BIN_32:
		return rz_float_info_bin32(which_info);
	case RZ_FLOAT_IEEE754_BIN_64:
		return rz_float_info_bin64(which_info);
	case RZ_FLOAT_IEEE754_BIN_80:
		return rz_float_info_bin80(which_info);
	case RZ_FLOAT_IEEE754_BIN_128:
		return rz_float_info_bin128(which_info);
	case RZ_FLOAT_IEEE754_DEC_64:
	case RZ_FLOAT_IEEE754_DEC_128:
	default:
		RZ_LOG_ERROR("float: info: Unsupported format %u\n", format);
		return 0;
	}
}

/**
 * Finish the bv inside the float, and set all to NULL
 * \param f float
 */
RZ_API void rz_float_fini(RZ_NONNULL RzFloat *f) {
	rz_return_if_fail(f);
	rz_bv_free(f->s);
	memset(f, 0, sizeof(RzFloat));
}

/**
 * Destroy the float structure
 * \param f float
 */
RZ_API void rz_float_free(RZ_NULLABLE RzFloat *f) {
	if (!f) {
		return;
	}
	rz_float_fini(f);
	rz_alloc_free(f);
}

/**
 * Init the bitvector inside float, allocated using \p alloc.
 */
static bool rz_float_init_a(RzFloat *f, RzFloatFormat format, RZ_NONNULL RzAlloc *alloc) {
	rz_return_val_if_fail(f && alloc, false);
	rz_float_fini(f);

	ut32 total = rz_float_get_format_info(format, RZ_FLOAT_INFO_TOTAL_LEN);
	f->s = rz_bv_new_a(total, alloc);
	if (!f->s) {
		return false;
	}

	return true;
}

/**
 * Init the bitvector inside float
 * \param f float
 * \param format format of the float
 * \return return true if init success else return false
 */
RZ_API bool rz_float_init(RZ_NONNULL RzFloat *f, RzFloatFormat format) {
	return rz_float_init_a(f, format, rz_alloc_default_allocator());
}

/**
 * Create float and init it
 * \param format float format
 * \return return an RzFloat instance with zero value
 */
RZ_API RZ_OWN RzFloat *rz_float_new(RzFloatFormat format) {
	return rz_float_new_a(format, rz_alloc_default_allocator());
}

/**
 * Create float and init it, allocating both the float and its internal
 * bitvector using \p alloc.
 * \param format float format
 * \param alloc the allocator to use for the float and its bitvector
 * \return return an RzFloat instance with zero value
 */
RZ_API RZ_OWN RzFloat *rz_float_new_a(RzFloatFormat format, RZ_NONNULL RzAlloc *alloc) {
	rz_return_val_if_fail(alloc, NULL);
	RzFloat *f = rz_alloc_new0(alloc, sizeof(RzFloat));
	if (!f) {
		return NULL;
	}
	f->s = NULL;

	if (!rz_float_init_a(f, format, alloc)) {
		rz_float_free(f);
		return NULL;
	}

	f->r = format;

	return f;
}

/**
 * Duplicate a float
 * \param f float
 * \return a copy of float
 */
RZ_API RZ_OWN RzFloat *rz_float_dup(RZ_NONNULL RzFloat *f) {
	rz_return_val_if_fail(f, NULL);
	RzFloat *cp = rz_alloc_new0(rz_alloc_default_allocator(), sizeof(RzFloat));
	if (!cp) {
		RZ_LOG_ERROR("float: dup: Cannot allocate RzFloat\n");
		return NULL;
	}

	cp->r = f->r;
	cp->s = rz_bv_dup(f->s);
	cp->exception = f->exception;

	return cp;
}

#define define_cast_from_value(fname, ftype, f_frexp) \
	static bool cast_from_##fname##_value(RzFloat *f, ftype value) { \
		const ftype zero = 0.0; \
		const ftype one = 1.0; \
		const ftype two = 2.0; \
		bool is_negative = false; \
		if (value <= zero) { \
			is_negative = true; \
			value = -value; \
		} \
		int exponent = 0; \
		ftype fractional = f_frexp(value, &exponent); \
		int bias = rz_float_get_format_info(f->r, RZ_FLOAT_INFO_BIAS) - 1; \
		ut32 expl = rz_float_get_format_info(f->r, RZ_FLOAT_INFO_EXP_LEN); \
		ut32 manl = rz_float_get_format_info(f->r, RZ_FLOAT_INFO_MAN_LEN); \
		if (exponent <= -bias) { \
			exponent--; \
		} \
		exponent += bias; \
		while (exponent < 0) { \
			/* denormalize */ \
			fractional /= two; \
			exponent++; \
		} \
		/* manbv is the significand's bitvector. */ \
		RzBitVector *manbv = rz_bv_new_from_ut64(manl + 1, 0); \
		if (!manbv) { \
			return false; \
		} \
		for (ut32 i = 0; i < manl && fractional != zero; ++i) { \
			fractional *= two; \
			if (fractional >= one) { \
				fractional -= one; \
				rz_bv_set(manbv, manl - i, true); \
			} \
		} \
		if (roundl(fractional) > 0.5l) { \
			rz_bv_set(manbv, 0, true); \
		} \
		RzBitVector *expbv = rz_bv_new_from_ut64(expl, exponent); \
		if (!expbv) { \
			return false; \
		} \
		rz_bv_free(f->s); \
		f->s = pack_float_bv(is_negative, expbv, manbv, f->r); \
		rz_bv_free(manbv); \
		rz_bv_free(expbv); \
		return true; \
	}

define_cast_from_value(float, float, frexpf);
define_cast_from_value(double, double, frexp);
define_cast_from_value(long_double, long double, frexpl);

/**
 * Set float bv from C type `float`
 * \param f      A normal float
 * \param value  Value of type `float`
 * \return       True if success
 */
RZ_API bool rz_float_set_from_f32(RZ_NONNULL RzFloat *f, float value) {
	rz_return_val_if_fail(f, false);

	// TODO : should we support single float to a given format float ?
	ut32 exp_len = rz_float_get_format_info(f->r, RZ_FLOAT_INFO_EXP_LEN);
	ut32 man_len = rz_float_get_format_info(f->r, RZ_FLOAT_INFO_MAN_LEN);
	if (exp_len != 8 || man_len != 23) {
		RZ_LOG_ERROR("float: failed to cast float32 to other float conversion\n");
		return false;
	}

	return cast_from_float_value(f, value);
}

/**
 * Set float bv from C type `double`
 * \param f      A normal float
 * \param value  Value of type `double`
 * \return       True if success
 */
RZ_API bool rz_float_set_from_f64(RZ_NONNULL RzFloat *f, double value) {
	rz_return_val_if_fail(f, false);

	// TODO : should we support double float to a given format float ?
	ut32 exp_len = rz_float_get_format_info(f->r, RZ_FLOAT_INFO_EXP_LEN);
	ut32 man_len = rz_float_get_format_info(f->r, RZ_FLOAT_INFO_MAN_LEN);
	if (exp_len != 11 || man_len != 52) {
		RZ_LOG_ERROR("float: failed to cast float64 to other float conversion\n");
		return false;
	}

	return cast_from_double_value(f, value);
}

/**
 * Set float bv from C type `long double`
 * \param f      A normal float
 * \param value  Value of type `long double`
 * \return       True if success
 */
RZ_API bool rz_float_set_from_f80(RZ_NONNULL RzFloat *f, long double value) {
	rz_return_val_if_fail(f, false);

	// TODO : should we support quadruple float to a given format float ?
	ut32 exp_len = rz_float_get_format_info(f->r, RZ_FLOAT_INFO_EXP_LEN);
	ut32 man_len = rz_float_get_format_info(f->r, RZ_FLOAT_INFO_MAN_LEN);
	if (exp_len != 15 || man_len != 64) {
		RZ_LOG_ERROR("float: failed to cast float80 to other float conversion\n");
		return false;
	}

	return cast_from_long_double_value(f, value);
}

/**
 * Set float bv from C type `long double`
 * \param f      A normal float
 * \param value  Value of type `long double`
 * \return       True if success
 */
RZ_API bool rz_float_set_from_f128(RZ_NONNULL RzFloat *f, long double value) {
	rz_return_val_if_fail(f, false);

	// TODO : should we support quadruple float to a given format float ?
	ut32 exp_len = rz_float_get_format_info(f->r, RZ_FLOAT_INFO_EXP_LEN);
	ut32 man_len = rz_float_get_format_info(f->r, RZ_FLOAT_INFO_MAN_LEN);
	if (exp_len != 15 || man_len != 112) {
		RZ_LOG_ERROR("float: failed to cast float128 to other float conversion\n");
		return false;
	}

	return cast_from_long_double_value(f, value);
}

/**
 * \brief create a float by given the single float value
 * \param value single float value
 * \return RzFloat representation of single float
 */
RZ_API RZ_OWN RzFloat *rz_float_new_from_f32(float value) {
	return rz_float_new_from_f32_a(value, rz_alloc_default_allocator());
}

/**
 * \brief create a float by given the single float value, allocated using \p alloc
 * \param value single float value
 * \param alloc the allocator to use for the float
 * \return RzFloat representation of single float
 */
RZ_API RZ_OWN RzFloat *rz_float_new_from_f32_a(float value, RZ_NONNULL RzAlloc *alloc) {
	rz_return_val_if_fail(alloc, NULL);
	if (isinf(value)) {
		return rz_float_new_inf_a(RZ_FLOAT_IEEE754_BIN_32, value != F32_PINF, alloc);
	} else if (isnan(value)) {
		return rz_float_new_qnan_a(RZ_FLOAT_IEEE754_BIN_32, alloc);
	} else if (value == 0) {
		return rz_float_new_zero_a(RZ_FLOAT_IEEE754_BIN_32, IS_NEG_ZERO32(value), alloc);
	}

	RzFloat *f = rz_float_new_a(RZ_FLOAT_IEEE754_BIN_32, alloc);
	if (!f) {
		RZ_LOG_ERROR("float: failed to allocate float32\n");
		return NULL;
	}
	if (!rz_float_set_from_f32(f, value)) {
		RZ_LOG_ERROR("float: failed converting to float32\n");
		rz_float_free(f);
		return NULL;
	}
	return f;
}

/**
 * \brief create a float64 by given the double value
 * \param value  Double value
 * \return       RzFloat representation of double
 */
RZ_API RZ_OWN RzFloat *rz_float_new_from_f64(double value) {
	return rz_float_new_from_f64_a(value, rz_alloc_default_allocator());
}

/**
 * \brief create a float64 by given the double value, allocated using \p alloc
 * \param value  Double value
 * \param alloc the allocator to use for the float
 * \return       RzFloat representation of double
 */
RZ_API RZ_OWN RzFloat *rz_float_new_from_f64_a(double value, RZ_NONNULL RzAlloc *alloc) {
	rz_return_val_if_fail(alloc, NULL);
	if (isinf(value)) {
		return rz_float_new_inf_a(RZ_FLOAT_IEEE754_BIN_64, value != F64_PINF, alloc);
	} else if (isnan(value)) {
		return rz_float_new_qnan_a(RZ_FLOAT_IEEE754_BIN_64, alloc);
	} else if (value == 0) {
		return rz_float_new_zero_a(RZ_FLOAT_IEEE754_BIN_64, IS_NEG_ZERO64(value), alloc);
	}

	RzFloat *f = rz_float_new_a(RZ_FLOAT_IEEE754_BIN_64, alloc);
	if (!f) {
		RZ_LOG_ERROR("float: failed to allocate float64\n");
		return NULL;
	}

	if (!rz_float_set_from_f64(f, value)) {
		RZ_LOG_ERROR("float: failed converting to float64\n");
		rz_float_free(f);
		return NULL;
	}

	return f;
}

/**
 * \brief Create a float80 by given the long double value
 * \param value  Long double value
 * \return       RzFloat representation of long double
 */
RZ_API RZ_OWN RzFloat *rz_float_new_from_f80(long double value) {
	return rz_float_new_from_f80_a(value, rz_alloc_default_allocator());
}

/**
 * \brief Create a float80 by given the long double value, allocated using \p alloc
 * \param value  Long double value
 * \param alloc the allocator to use for the float
 * \return       RzFloat representation of long double
 */
RZ_API RZ_OWN RzFloat *rz_float_new_from_f80_a(long double value, RZ_NONNULL RzAlloc *alloc) {
	rz_return_val_if_fail(alloc, NULL);
	if (isinf(value)) {
		return rz_float_new_inf_a(RZ_FLOAT_IEEE754_BIN_80, value != F128_PINF, alloc);
	} else if (isnan(value)) {
		return rz_float_new_qnan_a(RZ_FLOAT_IEEE754_BIN_80, alloc);
	} else if (value == 0) {
		return rz_float_new_zero_a(RZ_FLOAT_IEEE754_BIN_80, IS_NEG_ZEROLD(value), alloc);
	}

	RzFloat *f = rz_float_new_a(RZ_FLOAT_IEEE754_BIN_80, alloc);
	if (!f) {
		RZ_LOG_ERROR("float: failed to allocate float80\n");
		return NULL;
	}

	if (!rz_float_set_from_f80(f, value)) {
		RZ_LOG_ERROR("float: failed converting to float80\n");
		rz_float_free(f);
		return NULL;
	}

	return f;
}

/**
 * \brief Create a float128 by given the long double value
 * \param value  Long double value
 * \return       RzFloat representation of long double
 */
RZ_API RZ_OWN RzFloat *rz_float_new_from_f128(long double value) {
	if (isinf(value)) {
		return rz_float_new_inf(RZ_FLOAT_IEEE754_BIN_128, value != F128_PINF);
	} else if (isnan(value)) {
		return rz_float_new_qnan(RZ_FLOAT_IEEE754_BIN_128);
	} else if (value == 0) {
		return rz_float_new_zero(RZ_FLOAT_IEEE754_BIN_128, IS_NEG_ZEROLD(value));
	}

	RzFloat *f = rz_float_new(RZ_FLOAT_IEEE754_BIN_128);
	if (!f) {
		RZ_LOG_ERROR("float: failed to allocate float128\n");
		return NULL;
	}

	if (!rz_float_set_from_f128(f, value)) {
		RZ_LOG_ERROR("float: failed converting to float128\n");
		rz_float_free(f);
		return NULL;
	}

	return f;
}

/**
 * \brief      Tries to convert a bitvector with a fixed size into a float number
 *
 * \param[in]  bv    The bitvector to cast
 *
 * \return     On success returns a valid pointer, otherwise NULL.
 */
RZ_API RZ_OWN RzFloat *rz_float_new_from_bv(RZ_NONNULL const RzBitVector *bv) {
	rz_return_val_if_fail(bv, NULL);

	RzFloat *f = NULL;
	switch (bv->len) {
	case 16:
		f = rz_float_new(RZ_FLOAT_IEEE754_BIN_16);
		break;
	case 32:
		f = rz_float_new(RZ_FLOAT_IEEE754_BIN_32);
		break;
	case 64:
		f = rz_float_new(RZ_FLOAT_IEEE754_BIN_64);
		break;
	case 80:
		f = rz_float_new(RZ_FLOAT_IEEE754_BIN_80);
		break;
	case 128:
		f = rz_float_new(RZ_FLOAT_IEEE754_BIN_128);
		break;
	default:
		RZ_LOG_ERROR("float: Error in casting bitvector with size %u to float\n", bv->len);
		return NULL;
	}

	if (!f) {
		return NULL;
	}

	rz_bv_copy(f->s, bv);
	return f;
}

/**
 * \brief create RzFloat by giving hex value, most used in writing testcases
 * ref : http://www.jhauser.us/arithmetic/TestFloat-3/doc/TestFloat-general.html
 * \param value 32-bit/64-bit value to represent 32-bit/64-bit bitvector (big endian)
 * \param format float format
 * \return new RzFloat
 */
static RZ_OWN RzFloat *float_new_from_ut64(ut64 value, RzFloatFormat format) {
	RzFloat *ret = NULL;
	switch (format) {
	case RZ_FLOAT_IEEE754_BIN_32:
		/* fall-thru */
	case RZ_FLOAT_IEEE754_BIN_64:
		ret = rz_alloc_new0(rz_alloc_default_allocator(), sizeof(RzFloat));
		if (!ret) {
			RZ_LOG_ERROR("float: Cannot allocate RzFloat\n");
			break;
		}
		ret->r = format;
		ret->s = rz_bv_new_from_ut64(rz_float_get_format_info(format, RZ_FLOAT_INFO_TOTAL_LEN), value);
		break;
	default:
		// could not carry hex value larger than ut64 max
		RZ_LOG_ERROR("float: unsupported float format type %u\n", format);
		break;
	}
	return ret;
}

/**
 * \brief create RzFloat by giving 64-bit hex value, most used in writing testcases
 * \param value 64-bit value to represent 64-bit bitvector (big endian)
 * \return RzFloat-binary64
 */
RZ_API RZ_OWN RzFloat *rz_float_new_from_ut64_as_f64(ut64 value) {
	return float_new_from_ut64(value, RZ_FLOAT_IEEE754_BIN_64);
}

/**
 * \brief create RzFloat by giving 32-bit hex value, most used in writing testcases
 * \param value 32-bit value to represent 32-bit bitvector (big endian)
 * \return RzFloat-binary32
 */
RZ_API RZ_OWN RzFloat *rz_float_new_from_ut32_as_f32(ut32 value) {
	return float_new_from_ut64(value, RZ_FLOAT_IEEE754_BIN_32);
}

/**
 * \brief Cut out the exponent part of float bitvector, get a bitvector representation of exponent.
 * 	The length is depending on the exponent width (specified by `format`)
 * \param f float
 * \return bitvector representation of exponent part
 */
RZ_API RZ_OWN RzBitVector *rz_float_get_exponent_squashed(RZ_NONNULL RzFloat *f) {
	rz_return_val_if_fail(f, NULL);
	return get_exp_squashed(f->s, f->r);
}

/**
 * \brief Cut out the mantissa part of float bitvector, get a bitvector representation of mantissa part.
 * 	The length is depending on the mantissa width (specified by `format`)
 * \param f float
 * \return bitvector representation of mantissa part
 */
RZ_API RZ_OWN RzBitVector *rz_float_get_mantissa_squashed(RZ_NONNULL RzFloat *f) {
	rz_return_val_if_fail(f, NULL);
	return get_man_squashed(f->s, f->r);
}

/**
 * \brief  Get a bitvector representation of mantissa, twice as long as `bv` length.
 * 	   padding zero before mantissa bits.
 * \param f float number
 * \return bitvector representation of mantissa part with twice the length
 */
RZ_API RZ_OWN RzBitVector *rz_float_get_mantissa_stretched(RZ_NONNULL RzFloat *f) {
	rz_return_val_if_fail(f, NULL);
	return get_man_stretched(f->s, f->r);
}

/**
 * \brief Get a bitvector representation of exponent, as long as `bv` length
 * 	  padding zero before squashed exponent bits
 * \param f float number
 * \return bitvector representation of exponent part with the same length of float `bv`
 */
RZ_API RZ_OWN RzBitVector *rz_float_get_exponent(RZ_NONNULL RzFloat *f) {
	rz_return_val_if_fail(f, NULL);
	return get_exp(f->s, f->r);
}

/**
 * \brief Get a bitvector representation of mantissa, as long as `bv` length
 * \param f float number
 * \return bitvector representation of mantissa part with the same length of float `bv`
 */
RZ_API RZ_OWN RzBitVector *rz_float_get_mantissa(RZ_NONNULL RzFloat *f) {
	rz_return_val_if_fail(f, NULL);
	return get_man(f->s, f->r);
}

/**
 * \brief Get sign bit of float
 * \param f float num
 * \return bool value of sign bit
 */
RZ_API bool rz_float_is_negative(RZ_NONNULL RzFloat *f) {
	rz_return_val_if_fail(f, false);
	return get_sign(f->s, f->r);
}

/**
 * \brief alias of rz_float_is_negative, return sign bit
 * \param f float num
 * \return bool value of sign bit
 */
RZ_API bool rz_float_get_sign(RZ_NONNULL RzFloat *f) {
	return rz_float_is_negative(f);
}

/**
 * \brief set sign bit of a given float
 * \param f float num
 * \param new_sign sign bit
 * \return true if success
 */
RZ_API bool rz_float_set_sign(RZ_NONNULL RzFloat *f, bool new_sign) {
	rz_return_val_if_fail(f, false);
	rz_bv_set(f->s, rz_bv_len(f->s) - 1, new_sign);
	return true;
}

/**
 * \brief return the unsigned value of exponent part bitvector, aka biased exp in ieee
 * \param f float
 * \return biased exponent value, as unsigned integer
 */
RZ_API RZ_OWN ut32 rz_float_get_exponent_val(RZ_NONNULL RzFloat *f) {
	rz_return_val_if_fail(f, 0);
	return float_exponent(f);
}

/**
 * \brief assume float number has the form of (sig * 2^exp), return real exponent
 * \param f float number
 * \return real exponent value (without bias), as unsigned integer
 */
RZ_API RZ_OWN st32 rz_float_get_exponent_val_no_bias(RZ_NONNULL RzFloat *f) {
	rz_return_val_if_fail(f, 0);
	RzFloatFormat format = f->r;
	ut32 bias = rz_float_get_format_info(format, RZ_FLOAT_INFO_BIAS);
	ut32 exp = float_exponent(f);
	st32 exp_no_bias = exp == 0 ? (1 - bias) : (exp - bias);

	return exp_no_bias;
}

/**
 * \brief detect special num type of a float
 * \param f float
 * \return RZ_FLOAT_SPEC_NOT if f is not NaN/Zero/Infinity, else return a RzFloatSpec enum
 */
RZ_API RzFloatSpec rz_float_detect_spec(RZ_NONNULL RzFloat *f) {
	rz_return_val_if_fail(f, RZ_FLOAT_SPEC_NOT);

	RzFloatSpec ret = RZ_FLOAT_SPEC_NOT;
	RzBitVector *exp_squashed = get_exp_squashed(f->s, f->r);
	RzBitVector *mantissa_squashed = get_man_squashed(f->s, f->r);
	bool sign = get_sign(f->s, f->r);

	if (rz_bv_is_all_one(exp_squashed)) {
		bool mantissa_is_zero;
		bool is_quiet;
		if (f->r == RZ_FLOAT_IEEE754_BIN_80) {
			/* The binary80 integer bit is explicit. Infinity and NaN encodings
			 * require it to be set; a clear integer bit is non-canonical. */
			bool integer_bit = rz_bv_get(mantissa_squashed, 63);
			rz_bv_set(mantissa_squashed, 63, false);
			mantissa_is_zero = integer_bit && rz_bv_is_zero_vector(mantissa_squashed);
			is_quiet = !integer_bit || rz_bv_get(mantissa_squashed, 62);
		} else {
			mantissa_is_zero = rz_bv_is_zero_vector(mantissa_squashed);
			is_quiet = rz_bv_msb(mantissa_squashed);
		}
		// full exp with 0 mantissa -> inf
		if (mantissa_is_zero) {
			ret = sign ? RZ_FLOAT_SPEC_NINF : RZ_FLOAT_SPEC_PINF;
		} else {
			// detect signal or quiet nan
			ret = is_quiet ? RZ_FLOAT_SPEC_QNAN : RZ_FLOAT_SPEC_SNAN;
		}
	}

	if (rz_bv_is_zero_vector(exp_squashed)) {
		bool mantissa_is_zero = rz_bv_is_zero_vector(mantissa_squashed);
		if (f->r == RZ_FLOAT_IEEE754_BIN_80) {
			mantissa_is_zero = !rz_bv_get(mantissa_squashed, 63) && mantissa_is_zero;
		}
		if (mantissa_is_zero) {
			ret = RZ_FLOAT_SPEC_ZERO;
		}
	}

	rz_bv_free(exp_squashed);
	rz_bv_free(mantissa_squashed);

	return ret;
}

/**
 * detect if the float number is infinite
 * \param f float
 * \return true if it's an infinity, else false
 */
RZ_API bool rz_float_is_inf(RZ_NONNULL RzFloat *f) {
	RzFloatSpec type = rz_float_detect_spec(f);
	if ((type == RZ_FLOAT_SPEC_PINF) || (type == RZ_FLOAT_SPEC_NINF))
		return true;
	return false;
}

/**
 * detect if the float number is NaN
 * \param f float
 * \return true if it's NaN, else false
 */
RZ_API bool rz_float_is_nan(RZ_NONNULL RzFloat *f) {
	RzFloatSpec type = rz_float_detect_spec(f);
	if ((type == RZ_FLOAT_SPEC_SNAN) || (type == RZ_FLOAT_SPEC_QNAN))
		return true;
	return false;
}

/**
 * detect if the float number is zero
 * \param f  Float
 * \return   True if it's zero, else false
 */
RZ_API bool rz_float_is_zero(RZ_NONNULL RzFloat *f) {
	RzFloatSpec type = rz_float_detect_spec(f);
	return type == RZ_FLOAT_SPEC_ZERO;
}

static inline bool is_f80_infinity(RzFloat *f) {
	if (f->r != RZ_FLOAT_IEEE754_BIN_80) {
		return false;
	}
	RzFloatSpec spec = rz_float_detect_spec(f);
	return spec == RZ_FLOAT_SPEC_PINF || spec == RZ_FLOAT_SPEC_NINF;
}

/**
 * \brief      Compares 2 float numbers allowing imperfect bits
 *
 * \param      x    The float X
 * \param      y    The float Y
 *
 * \return     True if the two floats are equal, otherwise false
 */
RZ_API bool rz_float_is_equal(RZ_NONNULL RzFloat *x, RZ_NONNULL RzFloat *y) {
	rz_return_val_if_fail(x && y, false);
	RzBitVector *xb = x->s;
	RzBitVector *yb = y->s;

	if (xb->len != yb->len) {
		rz_warn_if_reached();
		return false;
	}

	/* Only binary80 needs the pseudo-infinity canonicalization below; keep
	 * other formats on the plain bit-wise compare. */
	bool x_f80_inf = false;
	bool y_f80_inf = false;
	ut32 f80_integer_bit = 0;
	if (x->r == RZ_FLOAT_IEEE754_BIN_80) {
		x_f80_inf = is_f80_infinity(x);
		y_f80_inf = is_f80_infinity(y);
		f80_integer_bit = rz_float_get_format_info(RZ_FLOAT_IEEE754_BIN_80, RZ_FLOAT_INFO_MAN_LEN) - 1;
	}
	if (rz_float_is_zero(x) && rz_float_is_zero(y)) {
		return true;
	}

	for (ut32 i = 1; i < xb->len; ++i) {
		bool x_bit = x_f80_inf && i == f80_integer_bit ? true : rz_bv_get(xb, i);
		bool y_bit = y_f80_inf && i == f80_integer_bit ? true : rz_bv_get(yb, i);
		if (x_bit != y_bit) {
			return false;
		}
	}

	return true;
}

static bool set_inf(RzFloat *f, bool is_negative) {
	rz_return_val_if_fail(f && f->s, false);
	RzBitVector *bv = f->s;
	ut32 exp_start = rz_float_get_format_info(f->r, RZ_FLOAT_INFO_MAN_LEN);
	ut32 exp_end = exp_start + rz_float_get_format_info(f->r, RZ_FLOAT_INFO_EXP_LEN);
	if (!exp_end) {
		return false;
	}

	rz_bv_set_all(bv, false);
	// set exponent part to all 1
	rz_bv_set_range(bv, exp_start, exp_end - 1, true);
	if (f->r == RZ_FLOAT_IEEE754_BIN_80) {
		// binary80 stores its integer bit explicitly.
		rz_bv_set(bv, exp_start - 1, true);
	}

	// set sign bit (MSB), keep the fractional mantissa as zero-bv
	rz_bv_set(bv, bv->len - 1, is_negative);
	return true;
}

static void set_qnan(RzFloat *f) {
	RzBitVector *bv = f->s;
	ut32 exp_start = rz_float_get_format_info(f->r, RZ_FLOAT_INFO_MAN_LEN);
	ut32 exp_end = exp_start + rz_float_get_format_info(f->r, RZ_FLOAT_INFO_EXP_LEN);

	rz_bv_set_all(bv, false);
	// set exponent part to all 1
	rz_bv_set_range(bv, exp_start, exp_end - 1, true);

	if (f->r == RZ_FLOAT_IEEE754_BIN_80) {
		// Set the explicit integer bit and the distinct quiet bit.
		rz_bv_set(bv, exp_start - 1, true);
		rz_bv_set(bv, exp_start - 2, true);
	} else {
		// set is_quiet to 1
		rz_bv_set(bv, exp_start - 1, true);
	}

	// set sig as non-zero
	rz_bv_set(bv, 0, true);
}

static void set_snan(RzFloat *f) {
	RzBitVector *bv = f->s;
	ut32 exp_start = rz_float_get_format_info(f->r, RZ_FLOAT_INFO_MAN_LEN);
	ut32 exp_end = exp_start + rz_float_get_format_info(f->r, RZ_FLOAT_INFO_EXP_LEN);

	rz_bv_set_all(bv, false);
	// set exponent part to all 1
	rz_bv_set_range(bv, exp_start, exp_end - 1, true);

	if (f->r == RZ_FLOAT_IEEE754_BIN_80) {
		// The explicit integer bit is set; the quiet bit remains clear.
		rz_bv_set(bv, exp_start - 1, true);
	}

	// set sig as non-zero
	rz_bv_set(bv, 0, true);
}

/**
 * Sets the float to infinity and specify the sign bit
 * \param f            Float
 * \param is_negative  Sign bit of infinity, negative flag
 * \return             On success returns true, otherwise false
 */
RZ_API bool rz_float_set_from_inf(RZ_NONNULL RzFloat *f, bool is_negative) {
	rz_return_val_if_fail(f, false);
	return set_inf(f, is_negative);
}

/**
 * Sets the float to zero
 * \param f  Float
 * \return   On success returns true, otherwise false
 */
RZ_API bool rz_float_set_from_zero(RZ_NONNULL RzFloat *f) {
	rz_return_val_if_fail(f, false);
	return rz_bv_set_all(f->s, false);
}

/**
 * Sets the float to quiet NaN
 * \param f  Float
 * \return   On success returns true, otherwise false
 */
RZ_API bool rz_float_set_from_qnan(RZ_NONNULL RzFloat *f) {
	rz_return_val_if_fail(f, false);
	set_qnan(f);
	return true;
}

/**
 * Sets the float to signal NaN
 * \param f  Float
 * \return   On success returns true, otherwise false
 */
RZ_API bool rz_float_set_from_snan(RZ_NONNULL RzFloat *f) {
	rz_return_val_if_fail(f, false);
	set_snan(f);
	return true;
}

/**
 * Generate a infinity float and specify the sign bit
 * \param format       Format of float to generate
 * \param is_negative  Sign bit of infinity, negative flag
 * \return             An infinity float
 */
RZ_API RZ_OWN RzFloat *rz_float_new_inf(RzFloatFormat format, bool is_negative) {
	return rz_float_new_inf_a(format, is_negative, rz_alloc_default_allocator());
}

/**
 * Generate a infinity float and specify the sign bit, allocated using \p alloc.
 * \param format       Format of float to generate
 * \param is_negative  Sign bit of infinity, negative flag
 * \param alloc        the allocator to use for the float
 * \return             An infinity float
 */
RZ_API RZ_OWN RzFloat *rz_float_new_inf_a(RzFloatFormat format, bool is_negative, RZ_NONNULL RzAlloc *alloc) {
	rz_return_val_if_fail(alloc, NULL);
	// gen an Infinite num for return
	RzFloat *ret = rz_float_new_a(format, alloc);
	if (!ret || !set_inf(ret, is_negative)) {
		rz_float_free(ret);
		return NULL;
	}
	return ret;
}

/**
 * Generate a negative zero
 * \param format float format
 * \param negative If true, the zero is a negative zero.
 * \return zero float
 */
RZ_API RZ_OWN RzFloat *rz_float_new_zero(RzFloatFormat format, bool negative) {
	return rz_float_new_zero_a(format, negative, rz_alloc_default_allocator());
}

/**
 * Generate a negative zero, allocated using \p alloc.
 * \param format float format
 * \param negative If true, the zero is a negative zero.
 * \param alloc the allocator to use for the float
 * \return zero float
 */
RZ_API RZ_OWN RzFloat *rz_float_new_zero_a(RzFloatFormat format, bool negative, RZ_NONNULL RzAlloc *alloc) {
	rz_return_val_if_fail(alloc, NULL);
	RzFloat *zero = rz_float_new_a(format, alloc);
	if (negative && zero) {
		rz_bv_toggle(zero->s, rz_bv_len(zero->s) - 1);
	}
	return zero;
}

/**
 * Generate a quiet NaN
 * \param format float format
 * \return Quiet NaN float
 */
RZ_API RZ_OWN RzFloat *rz_float_new_qnan(RzFloatFormat format) {
	return rz_float_new_qnan_a(format, rz_alloc_default_allocator());
}

/**
 * Generate a quiet NaN, allocated using \p alloc.
 * \param format float format
 * \param alloc the allocator to use for the float
 * \return Quiet NaN float
 */
RZ_API RZ_OWN RzFloat *rz_float_new_qnan_a(RzFloatFormat format, RZ_NONNULL RzAlloc *alloc) {
	rz_return_val_if_fail(alloc, NULL);
	// gen a quiet NaN for return
	RzFloat *ret = rz_float_new_a(format, alloc);
	if (!ret || !ret->s) {
		rz_float_free(ret);
		return NULL;
	}
	set_qnan(ret);
	return ret;
}

/**
 * Generate a signal NaN
 * \param format float format
 * \return Signal NaN float
 */
RZ_API RZ_OWN RzFloat *rz_float_new_snan(RzFloatFormat format) {
	return rz_float_new_snan_a(format, rz_alloc_default_allocator());
}

/**
 * Generate a signal NaN, allocated using \p alloc.
 * \param format float format
 * \param alloc the allocator to use for the float
 * \return Signal NaN float
 */
RZ_API RZ_OWN RzFloat *rz_float_new_snan_a(RzFloatFormat format, RZ_NONNULL RzAlloc *alloc) {
	rz_return_val_if_fail(alloc, NULL);
	// gen a signal NaN for return
	RzFloat *ret = rz_float_new_a(format, alloc);
	if (!ret || !ret->s) {
		rz_float_free(ret);
		return NULL;
	}
	set_snan(ret);
	return ret;
}

/**
 * \defgroup rz_float_arithmetic_group Arithmetic Operations
 * implements add, sub, mul, div, fma, rem, sqrt for binary32/binary64/binary128
 * \{
 */

/**
 * calculate \p left + \p right and round the result after, return the result
 * \param left left operand
 * \param right right operand
 * \param mode rounding mode
 * \return result of arithmetic operation
 */
RZ_API RZ_OWN RzFloat *rz_float_add_ieee_bin(RZ_NONNULL RzFloat *left, RZ_NONNULL RzFloat *right, RzFloatRMode mode) {
	rz_return_val_if_fail(left && right && left->r == right->r, NULL);

	RzFloatFormat format = left->r;
	if (!set_float_rounding_mode(mode)) {
		return NULL;
	}

	switch (format) {
	case RZ_FLOAT_IEEE754_BIN_16:
		return of_float16(f16_add(to_float16(left), to_float16(right)));
	case RZ_FLOAT_IEEE754_BIN_32:
		return of_float32(f32_add(to_float32(left), to_float32(right)));
	case RZ_FLOAT_IEEE754_BIN_64:
		return of_float64(f64_add(to_float64(left), to_float64(right)));
	case RZ_FLOAT_IEEE754_BIN_80:
		return of_float80(extF80_add(to_float80(left), to_float80(right)));
	case RZ_FLOAT_IEEE754_BIN_128:
		return of_float128(f128_add(to_float128(left), to_float128(right)));
	default:
		RZ_LOG_ERROR("float: ADD operation unimplemented for format %d\n", format);
		return NULL;
	}
}

/**
 * calculate \p left - \p right and round the result after, return the result
 * \param left left operand
 * \param right right operand
 * \param mode rounding mode
 * \return result of arithmetic operation
 */
RZ_API RZ_OWN RzFloat *rz_float_sub_ieee_bin(RZ_NONNULL RzFloat *left, RZ_NONNULL RzFloat *right, RzFloatRMode mode) {
	rz_return_val_if_fail(left && right && left->r == right->r, NULL);

	RzFloatFormat format = left->r;
	if (!set_float_rounding_mode(mode)) {
		return NULL;
	}

	switch (format) {
	case RZ_FLOAT_IEEE754_BIN_16:
		return of_float16(f16_sub(to_float16(left), to_float16(right)));
	case RZ_FLOAT_IEEE754_BIN_32:
		return of_float32(f32_sub(to_float32(left), to_float32(right)));
	case RZ_FLOAT_IEEE754_BIN_64:
		return of_float64(f64_sub(to_float64(left), to_float64(right)));
	case RZ_FLOAT_IEEE754_BIN_80:
		return of_float80(extF80_sub(to_float80(left), to_float80(right)));
	case RZ_FLOAT_IEEE754_BIN_128:
		return of_float128(f128_sub(to_float128(left), to_float128(right)));
	default:
		RZ_LOG_ERROR("float: SUB operation unimplemented for format %d\n", format);
		return NULL;
	}
}

/**
 * calculate \p left * \p right and round the result after, return the result
 * \param left left operand
 * \param right right operand
 * \param mode rounding mode
 * \return result of arithmetic operation
 */
RZ_API RZ_OWN RzFloat *rz_float_mul_ieee_bin(RZ_NONNULL RzFloat *left, RZ_NONNULL RzFloat *right, RzFloatRMode mode) {
	rz_return_val_if_fail(left && right && left->r == right->r, NULL);

	RzFloatFormat format = left->r;
	if (!set_float_rounding_mode(mode)) {
		return NULL;
	}

	switch (format) {
	case RZ_FLOAT_IEEE754_BIN_16:
		return of_float16(f16_mul(to_float16(left), to_float16(right)));
	case RZ_FLOAT_IEEE754_BIN_32:
		return of_float32(f32_mul(to_float32(left), to_float32(right)));
	case RZ_FLOAT_IEEE754_BIN_64:
		return of_float64(f64_mul(to_float64(left), to_float64(right)));
	case RZ_FLOAT_IEEE754_BIN_80:
		return of_float80(extF80_mul(to_float80(left), to_float80(right)));
	case RZ_FLOAT_IEEE754_BIN_128:
		return of_float128(f128_mul(to_float128(left), to_float128(right)));
	default:
		RZ_LOG_ERROR("float: MUL operation unimplemented for format %d\n", format);
		return NULL;
	}
}

/**
 * \brief calculate \p left / \p right and round the result after, return the result
 * \details
 * Inf / not Inf -> Inf
 * non-0 / 0 -> Inf
 * Inf / Inf -> invalid
 * 0 / 0 -> invalid
 * 0 / not 0 -> 0
 * \param left left operand
 * \param right right operand
 * \param mode rounding mode
 * \return result of arithmetic operation
 */
RZ_API RZ_OWN RzFloat *rz_float_div_ieee_bin(RZ_NONNULL RzFloat *left, RZ_NONNULL RzFloat *right, RzFloatRMode mode) {
	rz_return_val_if_fail(left && right && left->r == right->r, NULL);

	RzFloatFormat format = left->r;
	if (!set_float_rounding_mode(mode)) {
		return NULL;
	}

	switch (format) {
	case RZ_FLOAT_IEEE754_BIN_16:
		return of_float16(f16_div(to_float16(left), to_float16(right)));
	case RZ_FLOAT_IEEE754_BIN_32:
		return of_float32(f32_div(to_float32(left), to_float32(right)));
	case RZ_FLOAT_IEEE754_BIN_64:
		return of_float64(f64_div(to_float64(left), to_float64(right)));
	case RZ_FLOAT_IEEE754_BIN_80:
		return of_float80(extF80_div(to_float80(left), to_float80(right)));
	case RZ_FLOAT_IEEE754_BIN_128:
		return of_float128(f128_div(to_float128(left), to_float128(right)));
	default:
		RZ_LOG_ERROR("float: DIV operation unimplemented for format %d\n", format);
		return NULL;
	}
}

/**
 * \brief Returns the value of \p left % \p right, with quotient rounded to an integer with rounding mode RNE
 * \details
 * Any % 0 => NaN
 * Inf % Any => NaN, invalid
 * Any % Inf -> Any
 * 0 % Any -> 0
 * \param left left operand
 * \param right right operand
 * \param mode rounding mode used for calculating the quotient
 * \return result of arithmetic operation
 *
 * Can be positive or negative. Range: [ -abs(right)/2, abs(right)/2 ]
 */
RZ_API RZ_OWN RzFloat *rz_float_rem_ieee_bin(RZ_NONNULL RzFloat *left, RZ_NONNULL RzFloat *right, RzFloatRMode mode) {
	rz_return_val_if_fail(left && right && left->r == right->r, NULL);

	RzFloatFormat format = left->r;
	if (!set_float_rounding_mode(mode)) {
		return NULL;
	}

	switch (format) {
	case RZ_FLOAT_IEEE754_BIN_16:
		return of_float16(f16_rem(to_float16(left), to_float16(right)));
	case RZ_FLOAT_IEEE754_BIN_32:
		return of_float32(f32_rem(to_float32(left), to_float32(right)));
	case RZ_FLOAT_IEEE754_BIN_64:
		return of_float64(f64_rem(to_float64(left), to_float64(right)));
	case RZ_FLOAT_IEEE754_BIN_80:
		return of_float80(extF80_rem(to_float80(left), to_float80(right)));
	case RZ_FLOAT_IEEE754_BIN_128:
		return of_float128(f128_rem(to_float128(left), to_float128(right)));
	default:
		RZ_LOG_ERROR("float: REM operation unimplemented for format %d\n", format);
		return NULL;
	}
}

/**
 * \brief Returns the value of \p left % \p right, with quotient rounded to an integer with rounding mode RTZ
 * \details
 * Any % 0 => NaN
 * Inf % Any => NaN, invalid
 * Any % Inf -> Any
 * 0 % Any -> 0
 * \param left left operand
 * \param right right operand
 * \param mode rounding mode used for calculating the quotient
 * \return result of arithmetic operation
 *
 * Mod is guaranteed to be of the same sign as \p left.
 * Range:
 * 		- [ 0, abs(right) )		if left >= 0
 * 		- ( -abs(right), 0 ]	if left <= 0
 */
RZ_API RZ_OWN RzFloat *rz_float_mod_ieee_bin(RZ_NONNULL RzFloat *left, RZ_NONNULL RzFloat *right, RzFloatRMode mode) {
	rz_return_val_if_fail(left && right && left->r == right->r, NULL);

	RzFloat *ret = rz_float_rem_ieee_bin(left, right, mode);
	if (!ret) {
		return NULL;
	}
	if (rz_float_get_sign(ret) != rz_float_get_sign(left)) {
		if (rz_float_is_zero(ret)) {
			/* If a zero is returned, it should still have the same sign as the dividend. */
			rz_float_set_sign(ret, rz_float_get_sign(left));
		} else {
			RzFloat *same_sign = NULL;
			RzFloat *right_abs = rz_float_abs(right);

			if (rz_float_is_negative(ret)) {
				same_sign = rz_float_add(ret, right_abs, mode);
			} else {
				same_sign = rz_float_sub(ret, right_abs, mode);
			}

			rz_float_free(right_abs);
			rz_float_free(ret);
			ret = same_sign;
		}
	}

	return ret;
}

/**
 * calculate \p a * \p b + \p c, and round the result after, return the result
 * \param a first factor
 * \param b second factor
 * \param c addend
 * \param mode rounding mode
 * \return result of arithmetic operation
 */
RZ_API RZ_OWN RzFloat *rz_float_fma_ieee_bin(RZ_NONNULL RzFloat *a, RZ_NONNULL RzFloat *b, RZ_NONNULL RzFloat *c, RzFloatRMode mode) {
	rz_return_val_if_fail(a && b && c && a->r == b->r && b->r == c->r, NULL);

	RzFloatFormat format = a->r;
	if (!set_float_rounding_mode(mode)) {
		return NULL;
	}

	switch (format) {
	case RZ_FLOAT_IEEE754_BIN_16:
		return of_float16(f16_mulAdd(to_float16(a), to_float16(b), to_float16(c)));
	case RZ_FLOAT_IEEE754_BIN_32:
		return of_float32(f32_mulAdd(to_float32(a), to_float32(b), to_float32(c)));
	case RZ_FLOAT_IEEE754_BIN_64:
		return of_float64(f64_mulAdd(to_float64(a), to_float64(b), to_float64(c)));
	case RZ_FLOAT_IEEE754_BIN_80: {
		/* We don't have a 80-bit FMA available in SoftFloat, so we cast the
		 * float to 128-bit, perform FMA and cast it back. The exact product of
		 * two 64-bit significands needs up to 128 significant bits while f128
		 * carries only 113, so a plain f128_mulAdd + f128_to_extF80 rounds
		 * twice and can be off by 1 ulp. Use a round-to-odd intermediate
		 * instead: 113 bits keep enough information (more than 64 + 2) for
		 * the final extF80 rounding to produce the correctly rounded result. */
		float128_t a_resized = extF80_to_f128(to_float80(a));
		float128_t b_resized = extF80_to_f128(to_float80(b));
		float128_t c_resized = extF80_to_f128(to_float80(c));

		uint_fast8_t requested_mode = softfloat_roundingMode;
		uint_fast8_t accumulated_flags = softfloat_exceptionFlags;
		softfloat_exceptionFlags = 0;
		softfloat_roundingMode = softfloat_round_minMag;

		float128_t fma_resized = f128_mulAdd(a_resized, b_resized, c_resized);
		uint_fast8_t fma_flags = softfloat_exceptionFlags;
		if (!(fma_flags & softfloat_flag_inexact) && f128_is_zero(fma_resized)) {
			/* Exact cancellation gets its zero sign from the rounding mode. */
			softfloat_exceptionFlags = 0;
			softfloat_roundingMode = requested_mode;
			fma_resized = f128_mulAdd(a_resized, b_resized, c_resized);
			fma_flags |= softfloat_exceptionFlags;
			softfloat_roundingMode = softfloat_round_minMag;
		}
		if ((fma_flags & softfloat_flag_inexact) && !f128_is_special(fma_resized)) {
			fma_resized.v[0] |= 1;
		}

		if (extF80_roundingPrecision != RZ_FLOAT_RPREC_32 && extF80_roundingPrecision != RZ_FLOAT_RPREC_64) {
			/* Full binary80 precision: the round-to-odd intermediate rounds
			 * exactly once to the 64-bit significand with the requested mode. */
			softfloat_exceptionFlags = 0;
			softfloat_roundingMode = requested_mode;
			extFloat80_t rounded = f128_to_extF80(fma_resized);
			uint_fast8_t convert_flags = softfloat_exceptionFlags;

			/* Intermediate underflow is decided by this final conversion,
			 * while all other accumulated flags are preserved. */
			fma_flags &= ~softfloat_flag_underflow;
			softfloat_exceptionFlags |= accumulated_flags | fma_flags | convert_flags;
			return of_float80(rounded);
		}

		/* SoftFloat's f128-to-extF80 conversion always rounds to full binary80
		 * precision. Chain another round-to-odd intermediate so that the final
		 * extF80 operation can round once to the requested reduced precision
		 * without a double-rounding error. */
		softfloat_exceptionFlags = 0;
		extFloat80_t fma_f80 = f128_to_extF80(fma_resized);
		uint_fast8_t convert_flags = softfloat_exceptionFlags;
		if ((convert_flags & softfloat_flag_inexact) && !ext_f80_is_special(fma_f80)) {
			fma_f80.signif |= 1;
		}

		softfloat_exceptionFlags = 0;
		softfloat_roundingMode = requested_mode;
		extFloat80_t rounded = fma_f80;
		if (!ext_f80_is_special(fma_f80) && ((fma_f80.signExp & 0x7fff) || fma_f80.signif)) {
			extFloat80_t zero = {
				.signif = 0,
				.signExp = fma_f80.signExp & 0x8000,
			};
			rounded = extF80_add(fma_f80, zero);
		}

		/* Intermediate underflow is precision-dependent. Let the final extF80
		 * rounding decide it, while preserving all other accumulated flags. */
		fma_flags &= ~softfloat_flag_underflow;
		convert_flags &= ~softfloat_flag_underflow;
		softfloat_exceptionFlags |= accumulated_flags | fma_flags | convert_flags;
		return of_float80(rounded);
	}
	case RZ_FLOAT_IEEE754_BIN_128:
		return of_float128(f128_mulAdd(to_float128(a), to_float128(b), to_float128(c)));
	default:
		RZ_LOG_ERROR("float: FMA operation unimplemented for format %d\n", format);
		return NULL;
	}
}

/**
 * calculate the root of \p n, and round the result after, return the result
 * \param n the operand to take the root of
 * \param mode rounding mode
 * \return result of arithmetic operation
 */
RZ_API RZ_OWN RzFloat *rz_float_sqrt_ieee_bin(RZ_NONNULL RzFloat *n, RzFloatRMode mode) {
	rz_return_val_if_fail(n, NULL);

	RzFloatFormat format = n->r;
	if (!set_float_rounding_mode(mode)) {
		return NULL;
	}

	switch (format) {
	case RZ_FLOAT_IEEE754_BIN_16:
		return of_float16(f16_sqrt(to_float16(n)));
	case RZ_FLOAT_IEEE754_BIN_32:
		return of_float32(f32_sqrt(to_float32(n)));
	case RZ_FLOAT_IEEE754_BIN_64:
		return of_float64(f64_sqrt(to_float64(n)));
	case RZ_FLOAT_IEEE754_BIN_80:
		return of_float80(extF80_sqrt(to_float80(n)));
	case RZ_FLOAT_IEEE754_BIN_128:
		return of_float128(f128_sqrt(to_float128(n)));
	default:
		RZ_LOG_ERROR("float: SQRT operation unimplemented for format %d\n", format);
		return NULL;
	}
}

/** \} */ // end rz_float_arithmetic_group

/**
 * get the absolute value of given float
 * \param f float
 */
RZ_API RZ_OWN RzFloat *rz_float_abs(RZ_NONNULL RzFloat *f) {
	rz_return_val_if_fail(f, NULL);
	RzFloat *abs = rz_float_dup(f);
	if (rz_float_is_negative(f)) {
		// change sign if negative
		rz_make_fabs(abs);
	}
	return abs;
}

/**
 * Truncate the float and convert to an integer (discard decimal bits)
 * \param f float
 * \return an integer with float type
 */
RZ_API RZ_OWN RzFloat *rz_float_trunc(RZ_NONNULL RzFloat *f) {
	// Round to zero
	rz_return_val_if_fail(f, NULL);
	ut32 exp_val = float_exponent(f);
	ut32 man_len = rz_float_get_format_info(f->r, RZ_FLOAT_INFO_MAN_LEN);
	ut32 max_pt_pos = man_len;
	ut32 bias = rz_float_get_format_info(f->r, RZ_FLOAT_INFO_BIAS);

	if (exp_val < bias) {
		// magnitude < 1.0
		return rz_float_new_zero(f->r, false);
	}

	ut32 pt_pos;
	ut32 shift_dist = exp_val - bias;
	pt_pos = max_pt_pos <= shift_dist ? max_pt_pos : shift_dist;

	// set mantissa bits after pt_pos as zero
	RzFloat *ret = rz_float_dup(f);
	for (ut32 i = 0; i < max_pt_pos - pt_pos; ++i) {
		rz_bv_set(ret->s, i, false);
	}

	return ret;
}

/**
 * \brief round float to an integral valued float with the same format
 * \details [fround m x] is the floating-point number closest to [x]
 * rounded to an integral, using the rounding mode [m].
 * \param f float
 * \param mode round mode
 * \return round float
 */
RZ_API RZ_OWN RzFloat *rz_float_round_to_integral(RZ_NONNULL RzFloat *f, RzFloatRMode mode) {
	rz_return_val_if_fail(f, NULL);

	RzFloatFormat format = f->r;
	if (!set_float_rounding_mode(mode)) {
		return NULL;
	}

	switch (format) {
	case RZ_FLOAT_IEEE754_BIN_16:
		return of_float16(f16_roundToInt(to_float16(f), softfloat_roundingMode, false));
	case RZ_FLOAT_IEEE754_BIN_32:
		return of_float32(f32_roundToInt(to_float32(f), softfloat_roundingMode, false));
	case RZ_FLOAT_IEEE754_BIN_64:
		return of_float64(f64_roundToInt(to_float64(f), softfloat_roundingMode, false));
	case RZ_FLOAT_IEEE754_BIN_80:
		return of_float80(extF80_roundToInt(to_float80(f), softfloat_roundingMode, false));
	case RZ_FLOAT_IEEE754_BIN_128:
		return of_float128(f128_roundToInt(to_float128(f), softfloat_roundingMode, false));
	default:
		RZ_LOG_ERROR("float: ROUND operation unimplemented for format %d\n", format);
		return NULL;
	}
}

/**
 * cast_float s m x is the closest to x floating number of sort s.
 * The bitvector x is interpreted as an unsigned integer in the two-complement form.
 * \param bv integer represented in bitvector
 * \param format float format
 * \param mode rounding mode
 * \return closest float of given integer
 */
static RzFloat *float_cast_from_abs(RzBitVector *bv, RzFloatFormat format, RzFloatRMode mode, bool sign) {
	ut32 bias = rz_float_get_format_info(format, RZ_FLOAT_INFO_BIAS);
	ut32 exp_max_no_bias = bias;

	ut32 width = rz_bv_len(bv) - rz_bv_clz(bv);
	// Zero has no highest set bit; handle it before width - 1 underflows.
	if (width == 0) {
		return rz_float_new_zero(format, sign);
	}
	ut32 order = width - 1;
	if (order > exp_max_no_bias) {
		return float_overflow_result(format, sign, mode);
	}

	return rz_float_round_bv_and_pack(sign, order + bias, bv, format, mode);
}

RZ_API RZ_OWN RzFloat *rz_float_cast_float(RZ_NONNULL RzBitVector *bv, RzFloatFormat format, RzFloatRMode mode) {
	rz_return_val_if_fail(bv, NULL);
	return float_cast_from_abs(bv, format, mode, false);
}

/**
 * cast_sfloat s rm x is the closest to x floating-point number of sort x.
 * The bitvector x is interpreted as a signed integer in the two-complement form.
 * \param bv integer represented in bitvector, signed one in 2's complement
 * \param format format of float
 * \param mode rounding mode
 * \return float closest to given integer
 */
RZ_API RZ_OWN RzFloat *rz_float_cast_sfloat(RZ_NONNULL RzBitVector *bv, RzFloatFormat format, RzFloatRMode mode) {
	rz_return_val_if_fail(bv, NULL);

	RzBitVector *bv_abs;

	// make absolute value if neg
	bool sign = rz_bv_msb(bv);
	bv_abs = sign ? rz_bv_complement_2(bv) : rz_bv_dup(bv);

	RzFloat *cast_float = float_cast_from_abs(bv_abs, format, mode, sign);
	rz_bv_free(bv_abs);
	return cast_float;
}

/**
 * cast_int s rm x returns an integer closest to x.
 * The resulting bitvector should be interpreted as an unsigned two-complement integer.
 * \param f float
 * \param length length of returned bitvector
 * \param mode rounding mode
 * \return unsigned bitvector converted from f
 */
RZ_API RZ_OWN RzBitVector *rz_float_cast_int(RZ_NONNULL RzFloat *f, ut32 length, RzFloatRMode mode) {
	rz_return_val_if_fail(f, NULL);
	return rz_float_cast_sint(f, length, mode);
}

/**
 * cast_sint s rm x returns an integer closest to x.
 * The resulting bitvector should be interpreted as a signed two-complement integer.
 * \param f float
 * \param length length of returned bitvector
 * \param mode rounding mode
 * \return signed bitvector in 2's complement
 */
RZ_API RZ_OWN RzBitVector *rz_float_cast_sint(RZ_NONNULL RzFloat *f, ut32 length, RzFloatRMode mode) {
	rz_return_val_if_fail(f, NULL);

	RzBitVector *ret = rz_bv_new(length);
	RzBitVector *tmp, *rounded;
	ut32 exp = float_exponent(f);
	RzFloatFormat format = f->r;
	bool sign = get_sign(f->s, format);
	ut32 bias = rz_float_get_format_info(format, RZ_FLOAT_INFO_BIAS);
	bool is_subnormal = exp == 0;
	st32 exp_no_bias = is_subnormal ? (1 - bias) : (exp - bias);
	ut32 total_len = rz_float_get_format_info(format, RZ_FLOAT_INFO_TOTAL_LEN);
	ut32 man_len = rz_float_get_format_info(format, RZ_FLOAT_INFO_MAN_LEN);

	// rounding float to get an integer means
	// we should try to reserve `exponent` bits of mantissa
	// drop extra bits or append zeros
	// 1.MM..M * 2^exp = 1MM..M * 2^0 (integer)
	bool should_inc = false;
	bool inexact = false;
	RzBitVector *sig = rz_float_get_mantissa(f);

	// binary80 stores the integer bit explicitly in the mantissa; all other
	// normal formats use a hidden bit that must be injected here
	if (!is_subnormal && format != RZ_FLOAT_IEEE754_BIN_80) {
		rz_bv_set(sig, man_len, true);
	}

	if (exp_no_bias >= 0) {
		// has `exp_no_bias` + 3 + 1 length
		tmp = round_significant(sign, sig, exp_no_bias, mode, &should_inc, &inexact);
	} else {
		// float 1.M..M * 2^exp, when exp < 0
		// flatten it and we have 0.0..1M..M (|exp|-1 zeros before 1MMM...)
		// set a fake 1 before its integer part 0, and we can use round_significant
		// to round with a precision of 1, ties seeing the even 0
		// the leading 1 is the hidden bit at man_len, or binary80's explicit one below it
		st32 int_bit = format == RZ_FLOAT_IEEE754_BIN_80 ? man_len - 1 : man_len;
		st32 more_zeros = -exp_no_bias - ((st32)total_len - 2 - int_bit);
		RzBitVector *fake_f;
		if (more_zeros > 0) {
			fake_f = rz_bv_prepend_zero(sig, more_zeros);
		} else {
			fake_f = rz_bv_dup(sig);
			rz_bv_lshift(fake_f, (ut32)-more_zeros);
		}
		rz_bv_set(fake_f, rz_bv_len(fake_f) - 1, true);
		tmp = round_significant(sign, fake_f, 1, mode, &should_inc, &inexact);

		// unset the fake 1 in tmp
		// tmp has 3 + 1 + precision = 5
		rz_bv_set(tmp, 1, false);
		rz_bv_free(fake_f);
	}
	rz_bv_free(sig);
	sig = NULL;

	// rounded result
	if (should_inc) {
		// WARN: possible overflow => no enough length
		RzBitVector *bv_one;
		bv_one = rz_bv_new_one(rz_bv_len(tmp));
		rounded = rz_bv_add(tmp, bv_one, NULL);
		rz_bv_free(bv_one);
	} else {
		rounded = rz_bv_dup(tmp);
	}
	rz_bv_free(tmp);
	tmp = NULL;

	// assume we r handling absolute value
	// now for negative, convert it to 2's complement, unless it rounded to zero
	if (sign && !rz_bv_is_zero_vector(rounded)) {
		// to keep it an negative, make ret all set to bit 1
		rz_bv_toggle_all(ret);
		tmp = rz_bv_complement_2(rounded);
		rz_bv_free(rounded);
		rounded = tmp;
		tmp = NULL;
	}

	rz_bv_copy_nbits(ret, 0, rounded, 0, RZ_MIN(rz_bv_len(rounded), length));
	rz_bv_free(rounded);
	return ret;
}

/* SoftFloat conversion thunks for rz_float_convert. One row per source format
 * keeps the dispatch in a single place: adding a conversion path means adding
 * one thunk and one table cell instead of touching symmetric switch cases. */
typedef RzFloat *(*RzFloatConvertThunk)(RzFloat *f);

#define RZ_FLOAT_CONVERT_THUNK(name, FROM, TO, FN) \
	static RzFloat *name(RzFloat *f) { \
		return of_float##TO(FN(to_float##FROM(f))); \
	}

RZ_FLOAT_CONVERT_THUNK(convert_f16_to_f32, 16, 32, f16_to_f32)
RZ_FLOAT_CONVERT_THUNK(convert_f16_to_f64, 16, 64, f16_to_f64)
RZ_FLOAT_CONVERT_THUNK(convert_f16_to_f80, 16, 80, f16_to_extF80)
RZ_FLOAT_CONVERT_THUNK(convert_f16_to_f128, 16, 128, f16_to_f128)
RZ_FLOAT_CONVERT_THUNK(convert_f32_to_f16, 32, 16, f32_to_f16)
RZ_FLOAT_CONVERT_THUNK(convert_f32_to_f64, 32, 64, f32_to_f64)
RZ_FLOAT_CONVERT_THUNK(convert_f32_to_f80, 32, 80, f32_to_extF80)
RZ_FLOAT_CONVERT_THUNK(convert_f32_to_f128, 32, 128, f32_to_f128)
RZ_FLOAT_CONVERT_THUNK(convert_f64_to_f16, 64, 16, f64_to_f16)
RZ_FLOAT_CONVERT_THUNK(convert_f64_to_f32, 64, 32, f64_to_f32)
RZ_FLOAT_CONVERT_THUNK(convert_f64_to_f80, 64, 80, f64_to_extF80)
RZ_FLOAT_CONVERT_THUNK(convert_f64_to_f128, 64, 128, f64_to_f128)
RZ_FLOAT_CONVERT_THUNK(convert_f80_to_f16, 80, 16, extF80_to_f16)
RZ_FLOAT_CONVERT_THUNK(convert_f80_to_f32, 80, 32, extF80_to_f32)
RZ_FLOAT_CONVERT_THUNK(convert_f80_to_f64, 80, 64, extF80_to_f64)
RZ_FLOAT_CONVERT_THUNK(convert_f80_to_f128, 80, 128, extF80_to_f128)
RZ_FLOAT_CONVERT_THUNK(convert_f128_to_f16, 128, 16, f128_to_f16)
RZ_FLOAT_CONVERT_THUNK(convert_f128_to_f32, 128, 32, f128_to_f32)
RZ_FLOAT_CONVERT_THUNK(convert_f128_to_f64, 128, 64, f128_to_f64)
RZ_FLOAT_CONVERT_THUNK(convert_f128_to_f80, 128, 80, f128_to_extF80)

/* The five IEEE-754 binary formats are the leading, densely numbered members
 * of RzFloatFormat. */
#define RZ_FLOAT_BINARY_FORMAT_COUNT (RZ_FLOAT_IEEE754_BIN_16 + 1)

static RzFloatConvertThunk const softfloat_convert_table[RZ_FLOAT_BINARY_FORMAT_COUNT][RZ_FLOAT_BINARY_FORMAT_COUNT] = {
	[RZ_FLOAT_IEEE754_BIN_16] = {
		[RZ_FLOAT_IEEE754_BIN_32] = convert_f16_to_f32,
		[RZ_FLOAT_IEEE754_BIN_64] = convert_f16_to_f64,
		[RZ_FLOAT_IEEE754_BIN_80] = convert_f16_to_f80,
		[RZ_FLOAT_IEEE754_BIN_128] = convert_f16_to_f128,
	},
	[RZ_FLOAT_IEEE754_BIN_32] = {
		[RZ_FLOAT_IEEE754_BIN_16] = convert_f32_to_f16,
		[RZ_FLOAT_IEEE754_BIN_64] = convert_f32_to_f64,
		[RZ_FLOAT_IEEE754_BIN_80] = convert_f32_to_f80,
		[RZ_FLOAT_IEEE754_BIN_128] = convert_f32_to_f128,
	},
	[RZ_FLOAT_IEEE754_BIN_64] = {
		[RZ_FLOAT_IEEE754_BIN_16] = convert_f64_to_f16,
		[RZ_FLOAT_IEEE754_BIN_32] = convert_f64_to_f32,
		[RZ_FLOAT_IEEE754_BIN_80] = convert_f64_to_f80,
		[RZ_FLOAT_IEEE754_BIN_128] = convert_f64_to_f128,
	},
	[RZ_FLOAT_IEEE754_BIN_80] = {
		[RZ_FLOAT_IEEE754_BIN_16] = convert_f80_to_f16,
		[RZ_FLOAT_IEEE754_BIN_32] = convert_f80_to_f32,
		[RZ_FLOAT_IEEE754_BIN_64] = convert_f80_to_f64,
		[RZ_FLOAT_IEEE754_BIN_128] = convert_f80_to_f128,
	},
	[RZ_FLOAT_IEEE754_BIN_128] = {
		[RZ_FLOAT_IEEE754_BIN_16] = convert_f128_to_f16,
		[RZ_FLOAT_IEEE754_BIN_32] = convert_f128_to_f32,
		[RZ_FLOAT_IEEE754_BIN_64] = convert_f128_to_f64,
		[RZ_FLOAT_IEEE754_BIN_80] = convert_f128_to_f80,
	},
};

/**
 * \brief Returns the bit index of the quiet bit
 * of a NaN in the given format.
 */
static ut32 nan_quiet_bit(RzFloatFormat format) {
	ut32 man_len = rz_float_get_format_info(format, RZ_FLOAT_INFO_MAN_LEN);
	return format == RZ_FLOAT_IEEE754_BIN_80 ? man_len - 2 : man_len - 1;
}

/**
 * \brief Detects unsupported binary80 NaN and
 * infinity encodings with a clear integer bit.
 */
static bool is_f80_noncanonical_nan(RZ_NONNULL RzFloat *f) {
	if (f->r != RZ_FLOAT_IEEE754_BIN_80) {
		return false;
	}
	ut32 man_len = rz_float_get_format_info(f->r, RZ_FLOAT_INFO_MAN_LEN);
	return !rz_bv_get(f->s, man_len - 1);
}

/**
 * \brief Creates the default quiet NaN with zero payload.
 */
static RZ_OWN RzFloat *new_default_nan(RzFloatFormat format) {
	RzFloat *ret = rz_float_new_qnan(format);
	if (!ret) {
		return NULL;
	}
	rz_bv_set(ret->s, 0, false);
	rz_float_set_sign(ret, true);
	return ret;
}

/**
 * \brief Converts a NaN while preserving its sign,
 * payload and exception flags where possible.
 */
static RZ_OWN RzFloat *convert_nan(RZ_NONNULL RzFloat *f, RzFloatFormat format, RzFloatSpec spec) {
	RzFloat *ret = NULL;

	if (is_f80_noncanonical_nan(f)) {
		ret = new_default_nan(format);
		if (!ret) {
			return NULL;
		}
		ret->exception |= f->exception | RZ_FLOAT_E_INVALID_OP;
		return ret;
	}

	if (f->r == format) {
		ret = rz_float_dup(f);
		if (!ret || !ret->s) {
			rz_float_free(ret);
			return NULL;
		}
		rz_bv_set(ret->s, nan_quiet_bit(format), true);
		if (spec == RZ_FLOAT_SPEC_SNAN) {
			ret->exception |= RZ_FLOAT_E_INVALID_OP;
		}
		return ret;
	}

	RzFloatConvertThunk thunk = NULL;
	if (f->r < RZ_FLOAT_BINARY_FORMAT_COUNT && format < RZ_FLOAT_BINARY_FORMAT_COUNT) {
		thunk = softfloat_convert_table[f->r][format];
	}

	if (!thunk) {
		ret = rz_float_new_qnan(format);
		if (!ret) {
			return NULL;
		}
		rz_float_set_sign(ret, rz_float_get_sign(f));
		ret->exception |= f->exception;
		if (spec == RZ_FLOAT_SPEC_SNAN) {
			ret->exception |= RZ_FLOAT_E_INVALID_OP;
		}
		return ret;
	}

	softfloat_exceptionFlags = 0;
	ret = thunk(f);
	softfloat_exceptionFlags = 0;
	if (!ret) {
		return NULL;
	}
	ret->exception |= f->exception;
	return ret;
}

/**
 * \brief Converts the float \p f to \p format.
 * \param f Float to convert
 * \param format Destination format
 * \param mode Rounding mode
 * \return Converted float, or NULL on failure
 *
 * NaN conversions preserve the sign and payload where possible.
 * Signaling NaNs are quieted and raise RZ_FLOAT_E_INVALID_OP.
 * Binary80 pseudo-NaNs and pseudo-infinities become the default
 * NaN and raise RZ_FLOAT_E_INVALID_OP.
 */
RZ_API RZ_OWN RzFloat *rz_float_convert(RZ_NONNULL RzFloat *f, RzFloatFormat format, RzFloatRMode mode) {
	rz_return_val_if_fail(f, NULL);

	RzFloatSpec spec = rz_float_detect_spec(f);
	if (spec == RZ_FLOAT_SPEC_QNAN || spec == RZ_FLOAT_SPEC_SNAN) {
		return convert_nan(f, format, spec);
	}

	if (spec == RZ_FLOAT_SPEC_PINF || spec == RZ_FLOAT_SPEC_NINF) {
		RzFloat *ret = rz_float_new_inf(format, rz_float_get_sign(f));
		if (ret) {
			ret->exception |= f->exception;
		}
		return ret;
	}

	if (spec == RZ_FLOAT_SPEC_ZERO) {
		RzFloat *ret_zero = rz_float_new_zero(format, rz_float_get_sign(f));
		if (ret_zero) {
			ret_zero->exception |= f->exception;
		}
		return ret_zero;
	}

	if (f->r == format) {
		return rz_float_dup(f);
	}

	if (!set_float_rounding_mode(mode)) {
		return NULL;
	}
	softfloat_exceptionFlags = 0;
	RzFloat *ret = NULL;
	if (f->r < RZ_FLOAT_BINARY_FORMAT_COUNT && format < RZ_FLOAT_BINARY_FORMAT_COUNT) {
		RzFloatConvertThunk thunk = softfloat_convert_table[f->r][format];
		if (thunk) {
			ret = thunk(f);
		}
	}
	if (ret) {
		ret->exception |= f->exception;
	} else {
		softfloat_exceptionFlags = 0;
	}
	return ret;
}

/**
 * calculate \p left + \p right and round the result after, return the result
 * \param x left operand
 * \param y right operand
 * \param mode rounding mode
 * \return result of arithmetic operation
 */
RZ_API RZ_OWN RzFloat *rz_float_add(RZ_NONNULL RzFloat *x, RZ_NONNULL RzFloat *y, RzFloatRMode mode) {
	return rz_float_add_ieee_bin(x, y, mode);
}

/**
 * calculate \p left - \p right and round the result after, return the result
 * \param x left operand
 * \param y right operand
 * \param mode rounding mode
 * \return result of arithmetic operation
 */
RZ_API RZ_OWN RzFloat *rz_float_sub(RZ_NONNULL RzFloat *x, RZ_NONNULL RzFloat *y, RzFloatRMode mode) {
	return rz_float_sub_ieee_bin(x, y, mode);
}

/**
 * calculate \p left * \p right and round the result after, return the result
 * \param x left operand
 * \param y right operand
 * \param mode rounding mode
 * \return result of arithmetic operation
 */
RZ_API RZ_OWN RzFloat *rz_float_mul(RZ_NONNULL RzFloat *x, RZ_NONNULL RzFloat *y, RzFloatRMode mode) {
	return rz_float_mul_ieee_bin(x, y, mode);
}

/**
 * \brief calculate \p left / \p right and round the result after, return the result
 * \details
 * Inf / not Inf -> Inf
 * non-0 / 0 -> Inf
 * Inf / Inf -> invalid
 * 0 / 0 -> invalid
 * 0 / not 0 -> 0
 * \param x left operand
 * \param y right operand
 * \param mode rounding mode
 * \return result of arithmetic operation
 */
RZ_API RZ_OWN RzFloat *rz_float_div(RZ_NONNULL RzFloat *x, RZ_NONNULL RzFloat *y, RzFloatRMode mode) {
	return rz_float_div_ieee_bin(x, y, mode);
}

/**
 * \brief calculate \p left % \p right and round the result after, return the result
 * \details
 * Any % 0 => NaN
 * Inf % Any => NaN, invalid
 * Any % Inf -> Any
 * 0 % Any -> 0
 * \param x left operand
 * \param y right operand
 * \param mode rounding mode
 * \return result of arithmetic operation
 */
RZ_API RZ_OWN RzFloat *rz_float_rem(RZ_NONNULL RzFloat *x, RZ_NONNULL RzFloat *y, RzFloatRMode mode) {
	return rz_float_rem_ieee_bin(x, y, mode);
}

/**
 * \brief calculate \p left % \p right and round the result after, return the result
 * \details
 * Any % 0 => NaN
 * Inf % Any => NaN, invalid
 * Any % Inf -> Any
 * 0 % Any -> 0
 * \param x left operand
 * \param y right operand
 * \param mode rounding mode
 * \return result of arithmetic operation
 */
RZ_API RZ_OWN RzFloat *rz_float_mod(RZ_NONNULL RzFloat *x, RZ_NONNULL RzFloat *y, RzFloatRMode mode) {
	return rz_float_mod_ieee_bin(x, y, mode);
}

/**
 * calculate \p a * \p b + \p c, and round the result after, return the result
 * \param a first factor
 * \param b second factor
 * \param c addend
 * \param mode rounding mode
 * \return result of arithmetic operation
 */
RZ_API RZ_OWN RzFloat *rz_float_fma(RZ_NONNULL RzFloat *a, RZ_NONNULL RzFloat *b, RZ_NONNULL RzFloat *c, RzFloatRMode mode) {
	return rz_float_fma_ieee_bin(a, b, c, mode);
}

/**
 * calculate the root of \p n, and round the result after, return the result
 * \param n the operand to take the root of
 * \param mode rounding mode
 * \return result of arithmetic operation
 */
RZ_API RZ_OWN RzFloat *rz_float_sqrt(RZ_NONNULL RzFloat *n, RzFloatRMode mode) {
	return rz_float_sqrt_ieee_bin(n, mode);
}

/**
 * get the negative one of given float
 * BAP ref: val fneg : 'f float -> 'f float
 * \param f float number
 * \return negative float `f`
 */
RZ_API RZ_OWN RzFloat *rz_float_neg(RZ_NONNULL RzFloat *f) {
	rz_return_val_if_fail(f, NULL);

	RzFloat *ret = rz_float_dup(f);
	rz_bv_toggle(ret->s, rz_bv_len(ret->s) - 1);

	return ret;
}

static void normalize_f80_infinity(RzFloat *f, RzBitVector *bv) {
	if (!is_f80_infinity(f)) {
		return;
	}
	ut32 significand_len = rz_float_get_format_info(f->r, RZ_FLOAT_INFO_MAN_LEN);
	rz_bv_set(bv, significand_len - 1, true);
}

/**
 * get least floating-point number representable in (sort x) that is greater than given float
 * BAP ref: val fsucc : 'f float -> 'f float
 * \param f float number
 * \return next float number (least number that is greater than current)
 */
RZ_API RZ_OWN RzFloat *rz_float_succ(RZ_NONNULL RzFloat *f) {
	rz_return_val_if_fail(f, NULL);

	ut32 len = rz_bv_len(f->s);
	RzBitVector *bv = rz_bv_dup(f->s);
	RzBitVector *one = rz_bv_new_one(len);
	RzBitVector *bv_next;
	RzFloat *ret = NULL;
	if (rz_float_is_negative(f)) {
		// neg succ is x - unit(1)
		bv_next = rz_bv_sub(bv, one, NULL);
	} else {
		// pos succ is x + unit(1)
		bv_next = rz_bv_add(bv, one, NULL);
	}

	ret = rz_float_new_from_bv(bv_next);

	rz_bv_free(one);
	rz_bv_free(bv);
	rz_bv_free(bv_next);

	return ret;
}

/**
 * get greatest floating-point number representable in (sort x) that is less than given float
 * BAP ref: fpred : 'f float -> 'f float
 * \param f float number
 * \return previous float number (greatest number that is less than current)
 */
RZ_API RZ_OWN RzFloat *rz_float_pred(RZ_NONNULL RzFloat *f) {
	rz_return_val_if_fail(f, NULL);

	ut32 len = rz_bv_len(f->s);
	RzBitVector *bv = rz_bv_dup(f->s);
	RzBitVector *one = rz_bv_new_one(len);
	RzBitVector *bv_next;
	RzFloat *ret = NULL;
	if (rz_float_is_negative(f)) {
		// neg pred is x + unit(1)
		bv_next = rz_bv_add(bv, one, NULL);
	} else {
		// pos pred is x - unit(1)
		bv_next = rz_bv_sub(bv, one, NULL);
	}

	ret = rz_float_new_from_bv(bv_next);

	rz_bv_free(one);
	rz_bv_free(bv);
	rz_bv_free(bv_next);

	return ret;
}

/**
 * compare two float number, if
 * used for forder val forder : 'f float -> 'f float -> bool
 * \param x float number
 * \param y float number
 * \return 1 if x > y, 0 if x == y, -1 if x < y
 */
RZ_API RZ_OWN st32 rz_float_cmp(RZ_NONNULL RzFloat *x, RZ_NONNULL RzFloat *y) {
	rz_return_val_if_fail(x && y, -2);

	if (rz_float_is_zero(x) && rz_float_is_zero(y)) {
		return 0;
	}

	RZ_BORROW RzBitVector *x_bv = rz_bv_dup(x->s);
	RZ_BORROW RzBitVector *y_bv = rz_bv_dup(y->s);
	normalize_f80_infinity(x, x_bv);
	normalize_f80_infinity(y, y_bv);

	bool x_sign = rz_bv_msb(x_bv);
	bool y_sign = rz_bv_msb(y_bv);
	st32 cmp;

	if (rz_bv_eq(x_bv, y_bv)) {
		rz_bv_free(x_bv);
		rz_bv_free(y_bv);
		return 0;
	}

	if (x_sign == y_sign) {
		cmp = rz_bv_ule(x_bv, y_bv) ? -1 : 1;
		if (x_sign) {
			// negative
			cmp = -cmp;
		}
	} else {
		if (rz_float_is_zero(x) && rz_float_is_zero(y)) {
			cmp = 0;
		} else {
			cmp = rz_bv_ule(x_bv, y_bv) ? 1 : -1;
		}
	}

	rz_bv_free(x_bv);
	rz_bv_free(y_bv);
	return cmp;
}

/**
 * \brief packer of round_significant
 * \details detect if should drop extra tailing bits in rounding
 * GRS konwn as G(guard bit), R(round bit), and S(sticky bit)
 * they are 3 bits after the LSB bit of rounded result, which is drop in rounding
 * \param sign sign of given significant bitvector, 1 is negative
 * \param sig bitvector, required to have 0..01M..M form, exponent is managed by caller
 * assumption1: radix point is right after 1, that means the real value of such a bitvector is 1.MMM..M
 * assumption2: `sig` is an unsigned bitvector
 * \param precision number of how many `M` bits to be reserved in rounding
 * \param mode rounding mode
 * \param should_inc pointer to a bool:
 * 0 if drop GRS,
 * 1 means caller should round by adding ULP to `return bitv`
 * \return new bitvector would be 0001MM...M, which length is `precision + 1 + 3`
 */
RZ_API RZ_OWN RzBitVector *rz_float_round_significant(bool sign, RzBitVector *sig, ut32 precision, RzFloatRMode mode, bool *should_inc) {
	bool inexact = false;
	return round_significant(sign, sig, precision, mode, should_inc, &inexact);
}

/**
 * \brief packer of round_float_bv_new
 * \details new version of rounding
 * this function is a wrapper of round_significant, it manage the rounded result and exponent change
 * |f| = sig * 2^exp_no_bias
 * TODO : report exception
 * TODO : test and then replace the old version
 * \param sign sign of bitvector
 * \param exp exponent value, biased one
 * \param sig significant, expect unsigned bitvector, treated as integer
 * \param format format of float type
 * \param mode rounding mode
 * \return a float of type `format`, converted from `sig`
 */
RZ_API RZ_OWN RzFloat *rz_float_round_bv_and_pack(bool sign, st32 exp, RzBitVector *sig, RzFloatFormat format, RzFloatRMode mode) {
	return round_float_bv_new(sign, exp, sig, format, format, mode);
}

/**
 * \brief Render a float format's width as a Unicode subscript string.
 *
 * Mirrors the bit-vector width subscript (rz_bv_width_subscript): the
 * total bit width of \p format is rendered as Unicode subscript
 * digits, with a leading "d" subscript marker for the decimal
 * formats. For example IEEE-754 binary32 yields the subscript "32"
 * and decimal64 yields "d64". This is the single source of truth for
 * the float-format subscript shared by value formatting and the RzIL
 * Unicode exporter.
 *
 * \param format The float format to annotate.
 * \return A freshly-allocated, caller-owned string, or NULL on
 *         allocation failure or an unknown format.
 */
RZ_API RZ_OWN char *rz_float_format_subscript(RzFloatFormat format) {
	// The decimal formats are not fully implemented in RzFloat
	// (rz_float_get_format_info returns 0 for them), so their widths
	// are spelled out here; they render with a leading "d" marker.
	ut32 total;
	bool is_decimal = false;
	switch (format) {
	case RZ_FLOAT_IEEE754_DEC_64:
		total = 64;
		is_decimal = true;
		break;
	case RZ_FLOAT_IEEE754_DEC_128:
		total = 128;
		is_decimal = true;
		break;
	default:
		total = rz_float_get_format_info(format, RZ_FLOAT_INFO_TOTAL_LEN);
		break;
	}
	if (!total) {
		return NULL;
	}
	RzStrBuf sb;
	rz_strbuf_init(&sb);
	// Decimal formats carry a "d" marker (U+1D48 modifier letter
	// small d) before the width to distinguish them from the binary
	// formats, matching the RzIL Unicode exporter's notation.
	if (is_decimal && !rz_strbuf_append(&sb, "\u1d48")) {
		rz_strbuf_fini(&sb);
		return NULL;
	}
	if (!rz_str_append_num_subscript(&sb, total)) {
		rz_strbuf_fini(&sb);
		return NULL;
	}
	return rz_strbuf_drain_nofree(&sb);
}
