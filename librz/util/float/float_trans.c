// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file float_trans.c
 * Correctly rounded driver, special values and the exponential and
 * logarithmic families of the IEEE 754-2019 9.2 recommended operations.
 * See float_trans.h.
 */

#include "float_trans.h"
#include <rz_util/rz_assert.h>
#include <math.h>

/* binary80 layout: 63 fraction bits, the explicit integer bit, 15 exponent bits */
#define F80_INT_BIT  63
#define F80_EXP_BITS 15
#define F80_EXP_MAX  0x7fff

/** Bits of the first working precision of Ziv's loop beyond the precision of the format. */
#define ZIV_FIRST_GUARD_BITS 32
/** Bits beyond the working precision that the approximation is rounded to. */
#define ZIV_RESULT_GUARD_BITS 8
/** Bits beyond the working precision of the bounds: they hold approximation -+ error exactly. */
#define ZIV_BOUND_GUARD_BITS 24
/** A nudged proxy lies |v| 2^-(p + PROXY_NUDGE_BITS) from the representable v. */
#define PROXY_NUDGE_BITS 3

/** Guard bits that a core adds to the precision it is asked for. */
#define CORE_GUARD_BITS 24
/**
 * Extra bits of ln 2 and of its multiples k ln 2 with |k| < 2^40, so that
 * x - k ln 2, whose leading bits cancel, and k ln 2 + ln m keep the precision.
 */
#define LN2_GUARD_BITS 64
/** Precision of the quotient x / ln 2 that exp_quotient() rounds to an integer. */
#define QUOTIENT_PREC 96
/** A series ends at the term that is this many bits below the last bit of its sum. */
#define SERIES_STOP_BITS 2

/**
 * \name Special values
 * \{
 */

/* Bit of the significand that marks a quiet NaN. */
static ut32 float_quiet_bit(RzFloatFormat format) {
	ut32 man = rz_float_get_format_info(format, RZ_FLOAT_INFO_MAN_LEN);
	return format == RZ_FLOAT_IEEE754_BIN_80 ? man - 2 : man - 1;
}

/* binary80 fields: biased exponent and the fraction bits below the
 * explicit integer bit. Specials are classified from the fraction alone, so
 * pseudo-infinities are infinities and pseudo-NaNs are NaNs, and a
 * pseudo-zero (nonzero exponent, zero significand) is a zero: an operand is
 * read by its value, as SoftFloat's normalising operations (sqrt, mul, div)
 * read it. rz_float_is_nan(), rz_float_is_inf() and rz_float_is_zero() look
 * at the integer bit too and classify these three encodings differently. */
static ut32 f80_exp(const RzFloat *f) {
	ut32 e = 0;
	for (ut32 i = 0; i < F80_EXP_BITS; i++) {
		e |= (ut32)rz_bv_get(f->s, F80_INT_BIT + 1 + i) << i;
	}
	return e;
}

static bool f80_fraction_zero(const RzFloat *f) {
	for (ut32 i = 0; i < F80_INT_BIT; i++) {
		if (rz_bv_get(f->s, i)) {
			return false;
		}
	}
	return true;
}

/** Whether f is a NaN, for binary80 by the rule above. */
RZ_IPI bool rz_float_trans_is_nan(const RzFloat *f) {
	if (f->r != RZ_FLOAT_IEEE754_BIN_80) {
		return rz_float_is_nan((RzFloat *)f);
	}
	return f80_exp(f) == F80_EXP_MAX && !f80_fraction_zero(f);
}

/** Whether f is an infinity, for binary80 by the rule above. */
RZ_IPI bool rz_float_trans_is_inf(const RzFloat *f) {
	if (f->r != RZ_FLOAT_IEEE754_BIN_80) {
		return rz_float_is_inf((RzFloat *)f);
	}
	return f80_exp(f) == F80_EXP_MAX && f80_fraction_zero(f);
}

/** Whether f is a zero, for binary80 by the rule above. */
RZ_IPI bool rz_float_trans_is_zero(const RzFloat *f) {
	if (f->r != RZ_FLOAT_IEEE754_BIN_80) {
		return rz_float_is_zero((RzFloat *)f);
	}
	if (f80_exp(f) == F80_EXP_MAX || !f80_fraction_zero(f)) {
		return false;
	}
	/* an all-zero significand is zero whatever the exponent */
	return !rz_bv_get(f->s, F80_INT_BIT);
}

/** Whether f is a signaling NaN: a NaN with a clear quiet bit. */
RZ_IPI bool rz_float_trans_is_snan(const RzFloat *f) {
	return rz_float_trans_is_nan(f) && !rz_bv_get(f->s, float_quiet_bit(f->r));
}

/** -1 if |x| < 1, 0 if |x| = 1, 1 if |x| > 1, for an x that is not a NaN. */
RZ_IPI int rz_float_trans_cmp_abs_one(const RzFloat *x) {
	if (rz_float_trans_is_inf(x)) {
		return 1;
	}
	if (rz_float_trans_is_zero(x)) {
		return -1;
	}
	MpFloat v, one;
	rz_mp_init(&v, TRANS_OPERAND_PREC);
	rz_mp_set_float(&v, x);
	rz_mp_init_set_si(&one, 1);
	return rz_mp_cmp_abs(&v, &one);
}

/** Exact small integer v in \p format. */
RZ_IPI RZ_OWN RzFloat *rz_float_trans_si(RzFloatFormat format, st64 v) {
	MpFloat t;
	rz_mp_init_set_si(&t, v);
	return rz_mp_get_float(&t, format, RZ_FLOAT_RMODE_RNE);
}

/**
 * The default NaN of an invalid operation, matching the SoftFloat
 * specialization used by the other RzFloat operations (sign set, quiet).
 */
RZ_IPI RZ_OWN RzFloat *rz_float_trans_invalid(RzFloatFormat format) {
	RzFloat *ret = rz_float_new_inf(format, true);
	if (ret) {
		rz_bv_set(ret->s, float_quiet_bit(format), true);
		ret->exception = RZ_FLOAT_E_INVALID_OP;
	}
	return ret;
}

/** The infinity of the given sign with the divide-by-zero exception: the result at a pole. */
RZ_IPI RZ_OWN RzFloat *rz_float_trans_div_zero(RzFloatFormat format, bool sign) {
	RzFloat *ret = rz_float_new_inf(format, sign);
	if (ret) {
		ret->exception = RZ_FLOAT_E_DIV_ZERO;
	}
	return ret;
}

/**
 * NaN result for NaN operands: the first NaN operand, quieted. A signaling
 * NaN operand raises invalid. \p b may be NULL.
 */
RZ_IPI RZ_OWN RzFloat *rz_float_trans_nan(const RzFloat *a, const RzFloat *b) {
	const RzFloat *src = rz_float_trans_is_nan(a) ? a : b;
	RzFloat *ret = rz_float_dup((RzFloat *)src);
	if (!ret || !ret->s) {
		rz_float_free(ret);
		return NULL;
	}
	ret->exception = 0;
	if (rz_float_trans_is_snan(a) || (b && rz_float_trans_is_snan(b))) {
		ret->exception = RZ_FLOAT_E_INVALID_OP;
	}
	rz_bv_set(ret->s, float_quiet_bit(ret->r), true);
	if (ret->r == RZ_FLOAT_IEEE754_BIN_80) {
		/* canonical: set the explicit integer bit of a pseudo-NaN */
		rz_bv_set(ret->s, F80_INT_BIT, true);
	}
	return ret;
}

/** \} */

/**
 * \name Correct rounding
 * \{
 */

/** Clears ctx and sets the precision and the exponent range of \p format. */
RZ_IPI void rz_float_trans_ctx_init(TransCtx *ctx, RzFloatFormat format) {
	memset(ctx, 0, sizeof(*ctx));
	ctx->format = format;
	ctx->p = rz_mp_format_prec(format);
	st64 bias = rz_float_get_format_info(format, RZ_FLOAT_INFO_BIAS);
	ctx->emin = 1 - bias;
	ctx->emax = bias;
	rz_mp_init(&ctx->x, TRANS_OPERAND_PREC);
	rz_mp_init(&ctx->y, TRANS_OPERAND_PREC);
}

static bool float_same(const RzFloat *a, const RzFloat *b) {
	return a->exception == b->exception && rz_bv_eq(a->s, b->s);
}

/**
 * Ziv's strategy: evaluate with increasing precision until the error
 * interval of the approximation rounds to a single value with the same
 * exception flags in the requested mode. The working precision doubles and
 * ends with a pass at TRANS_MAX_WORK_PREC.
 *
 * \return NULL if the evaluation failed, or if the result is still undecided
 * at TRANS_MAX_WORK_PREC: it is not guessed. Only an integer operand of more
 * than a thousand bits is known to put a result that close to a rounding
 * boundary (see rz_float_compound).
 */
RZ_IPI RZ_OWN RzFloat *rz_float_trans_round(TransCtx *ctx, TransEval eval, RzFloatRMode mode) {
	for (ut32 w = ctx->p + ZIV_FIRST_GUARD_BITS;; w = RZ_MIN(2 * w, TRANS_MAX_WORK_PREC)) {
		MpFloat r;
		bool exact = false;
		rz_mp_init(&r, w + ZIV_RESULT_GUARD_BITS);
		eval(&r, ctx, w, &exact);
		if (ctx->failed) {
			return NULL;
		}
		if (exact) {
			return rz_mp_get_float(&r, ctx->format, mode);
		}
		/* the bounds r -+ 2^(r.exp - w), rounded outwards */
		MpFloat delta, lo, hi;
		rz_mp_init_set_si(&delta, 1);
		rz_mp_mul_2si(&delta, r.exp - (st64)w);
		rz_mp_init(&lo, w + ZIV_BOUND_GUARD_BITS);
		rz_mp_init(&hi, w + ZIV_BOUND_GUARD_BITS);
		rz_mp_sub(&lo, &r, &delta, RZ_FLOAT_RMODE_RTN);
		rz_mp_add(&hi, &r, &delta, RZ_FLOAT_RMODE_RTP);
		RzFloat *a = rz_mp_get_float(&lo, ctx->format, mode);
		RzFloat *b = rz_mp_get_float(&hi, ctx->format, mode);
		if (!a || !b) {
			rz_float_free(a);
			rz_float_free(b);
			return NULL;
		}
		if (float_same(a, b)) {
			rz_float_free(b);
			return a;
		}
		rz_float_free(a);
		rz_float_free(b);
		if (w == TRANS_MAX_WORK_PREC) {
			break;
		}
	}
	return NULL;
}

/**
 * Proxies: values that round like the exact result in every mode. The
 * caller must know that the exact result lies strictly inside the same
 * rounding cell, on the same side of its midpoint.
 */

/* result >= 2^(emax + 1): overflows in every mode */
RZ_IPI void rz_float_trans_proxy_overflow(MpFloat *r, TransCtx *ctx) {
	rz_mp_set_2exp(r, 1, ctx->emax + 2, RZ_FLOAT_RMODE_RNE);
}

/* 0 < result < 2^(emin - p): below half of the smallest subnormal */
RZ_IPI void rz_float_trans_proxy_underflow(MpFloat *r, TransCtx *ctx) {
	rz_mp_set_2exp(r, 1, ctx->emin - (st64)ctx->p - 2, RZ_FLOAT_RMODE_RNE);
}

/* result = v + tiny with v representable and |tiny| < ulp(v) / 8: v moved
 * towards +inf (up) or -inf by |v| 2^-(p + 3). Also valid for |result| close
 * to 1 from either side (v = +-1). */
RZ_IPI void rz_float_trans_proxy_nudge(MpFloat *r, TransCtx *ctx, const MpFloat *v, bool up) {
	MpFloat d;
	rz_mp_init(&d, ctx->p + SMALL_GUARD_BITS);
	rz_mp_init(r, ctx->p + SMALL_GUARD_BITS);
	rz_mp_set(&d, v, RZ_FLOAT_RMODE_RNE);
	rz_mp_abs(&d);
	rz_mp_mul_2si(&d, -(st64)ctx->p - PROXY_NUDGE_BITS);
	if (!up) {
		rz_mp_neg(&d);
	}
	rz_mp_add(r, v, &d, RZ_FLOAT_RMODE_RNE);
}

/** \} */

/**
 * \name Cores
 * \{
 */

/** floor(sqrt(v)) */
RZ_IPI ut32 rz_float_trans_isqrt(ut32 v) {
	ut32 r = 0;
	while ((r + 1) * (r + 1) <= v) {
		r++;
	}
	return r;
}

/**
 * True when a series is summed to \p wp bits: \p term is SERIES_STOP_BITS
 * below the last bit of \p sum. The series of the cores have terms that
 * decrease at least geometrically, so their loops end here. The arguments of
 * the series are not zero (see rz_float_trans_exp() for the reduced ones),
 * so a zero term is not expected; it ends the loop as well.
 */
RZ_IPI bool rz_float_trans_term_negligible(const MpFloat *term, const MpFloat *sum, ut32 wp) {
	if (term->zero) {
		rz_warn_if_reached();
		return true;
	}
	return term->exp < sum->exp - (st64)wp - SERIES_STOP_BITS;
}

/** r = expm1(t) for |t| < 1, relative error below 2^-w. */
static void expm1_small(MpFloat *r, const MpFloat *t, ut32 w) {
	st64 target = -(st64)(rz_float_trans_isqrt(w) / 2 + 1);
	ut32 s = t->exp > target ? (ut32)(t->exp - target) : 0;
	ut32 wp = w + s + CORE_GUARD_BITS;
	MpFloat u, sum, term, tmp;
	rz_mp_init(&u, wp);
	rz_mp_init(&sum, wp);
	rz_mp_init(&term, wp);
	rz_mp_init(&tmp, wp);
	rz_mp_set(&u, t, RZ_FLOAT_RMODE_RNE);
	rz_mp_mul_2si(&u, -(st64)s);
	rz_mp_set(&sum, &u, RZ_FLOAT_RMODE_RNE);
	rz_mp_set(&term, &u, RZ_FLOAT_RMODE_RNE);
	for (st64 n = 2;; n++) {
		rz_mp_mul(&term, &term, &u, RZ_FLOAT_RMODE_RNE);
		rz_mp_div_si(&term, &term, n, RZ_FLOAT_RMODE_RNE);
		if (rz_float_trans_term_negligible(&term, &sum, wp)) {
			break;
		}
		rz_mp_add(&sum, &sum, &term, RZ_FLOAT_RMODE_RNE);
	}
	/* expm1(2a) = expm1(a) * (expm1(a) + 2) */
	for (ut32 i = 0; i < s; i++) {
		rz_mp_add_si(&tmp, &sum, 2, RZ_FLOAT_RMODE_RNE);
		rz_mp_mul(&sum, &sum, &tmp, RZ_FLOAT_RMODE_RNE);
	}
	rz_mp_set(r, &sum, RZ_FLOAT_RMODE_RNE);
}

/** k = round(x / ln 2) for |x| below 2^40. */
static st64 exp_quotient(const MpFloat *x) {
	MpFloat ln2, q, k;
	rz_mp_init(&ln2, QUOTIENT_PREC);
	rz_mp_init(&q, QUOTIENT_PREC);
	rz_mp_init(&k, QUOTIENT_PREC);
	rz_mp_const_ln2(&ln2);
	rz_mp_div(&q, x, &ln2, RZ_FLOAT_RMODE_RNE);
	rz_mp_round_int(&k, &q, RZ_FLOAT_RMODE_RNE);
	return rz_mp_get_si(&k);
}

/**
 * r = e^x with relative error below 2^-w; |x| < 2^20. The reduced argument
 * x - k ln 2 is not zero: the callers pass an x != 0 with at least 44
 * significant bits less than the rounded k ln 2, and at the precisions in
 * use no k ln 2 with |k| < 2^17 comes closer to such an x than 2^-25 units
 * of its last place.
 */
RZ_IPI void rz_float_trans_exp(MpFloat *r, const MpFloat *x, ut32 w) {
	ut32 wp = w + CORE_GUARD_BITS;
	st64 k = exp_quotient(x);
	MpFloat ln2, t, em1;
	rz_mp_init(&ln2, wp + LN2_GUARD_BITS);
	rz_mp_init(&t, wp + LN2_GUARD_BITS);
	rz_mp_init(&em1, wp);
	rz_mp_const_ln2(&ln2);
	rz_mp_mul_si(&t, &ln2, k, RZ_FLOAT_RMODE_RNE);
	rz_mp_sub(&t, x, &t, RZ_FLOAT_RMODE_RNE);
	expm1_small(&em1, &t, wp);
	rz_mp_add_si(r, &em1, 1, RZ_FLOAT_RMODE_RNE);
	rz_mp_mul_2si(r, k);
}

/** r = e^x - 1 with relative error below 2^-w; |x| < 2^20. */
RZ_IPI void rz_float_trans_expm1(MpFloat *r, const MpFloat *x, ut32 w) {
	if (x->exp <= -1) {
		/* |x| < 1/2 */
		expm1_small(r, x, w);
		return;
	}
	MpFloat e;
	rz_mp_init(&e, w + SMALL_GUARD_BITS);
	rz_float_trans_exp(&e, x, w + SMALL_GUARD_BITS);
	rz_mp_add_si(r, &e, -1, RZ_FLOAT_RMODE_RNE);
}

/* 2 atanh(u) = 2 (u + u^3/3 + u^5/5 + ...) for |u| <= 1/5, relative 2^-wp. */
static void atanh2_series(MpFloat *r, const MpFloat *u, ut32 wp) {
	MpFloat u2, p, sum, term;
	rz_mp_init(&u2, wp);
	rz_mp_init(&p, wp);
	rz_mp_init(&sum, wp);
	rz_mp_init(&term, wp);
	rz_mp_mul(&u2, u, u, RZ_FLOAT_RMODE_RNE);
	rz_mp_set(&p, u, RZ_FLOAT_RMODE_RNE);
	rz_mp_set(&sum, u, RZ_FLOAT_RMODE_RNE);
	for (st64 n = 3;; n += 2) {
		rz_mp_mul(&p, &p, &u2, RZ_FLOAT_RMODE_RNE);
		rz_mp_div_si(&term, &p, n, RZ_FLOAT_RMODE_RNE);
		if (rz_float_trans_term_negligible(&term, &sum, wp)) {
			break;
		}
		rz_mp_add(&sum, &sum, &term, RZ_FLOAT_RMODE_RNE);
	}
	rz_mp_set(r, &sum, RZ_FLOAT_RMODE_RNE);
	rz_mp_mul_2si(r, 1);
}

/**
 * r = ln(1 + x) with relative error below 2^-w, for sqrt(1/2) - 1 <= x <
 * sqrt(2) - 1: |u| = |x / (2 + x)| < 0.1716 is in the range of atanh2_series.
 */
static void log1p_small(MpFloat *r, const MpFloat *x, ut32 w) {
	ut32 wp = w + CORE_GUARD_BITS;
	MpFloat d, u;
	rz_mp_init(&d, wp);
	rz_mp_init(&u, wp);
	/* u = x / (2 + x) */
	rz_mp_add_si(&d, x, 2, RZ_FLOAT_RMODE_RNE);
	rz_mp_div(&u, x, &d, RZ_FLOAT_RMODE_RNE);
	atanh2_series(r, &u, wp);
}

/** r = ln(x) for x > 0 with relative error below 2^-w. */
RZ_IPI void rz_float_trans_log(MpFloat *r, const MpFloat *x, ut32 w) {
	rz_return_if_fail(!x->zero && !x->sign);
	ut32 wp = w + CORE_GUARD_BITS;
	MpFloat m, sqrt_half, lnm, ln2, t;
	/* x = 2^e m, m in [sqrt(1/2), sqrt(2)) */
	st64 e = x->exp;
	rz_mp_init(&m, RZ_MAX(x->prec, TRANS_OPERAND_PREC));
	rz_mp_set(&m, x, RZ_FLOAT_RMODE_RNE);
	rz_mp_mul_2si(&m, -e);
	rz_mp_init_set_si(&sqrt_half, 1);
	rz_mp_mul_2si(&sqrt_half, -1);
	rz_mp_sqrt(&sqrt_half, &sqrt_half, RZ_FLOAT_RMODE_RNE);
	if (rz_mp_cmp(&m, &sqrt_half) < 0) {
		rz_mp_mul_2si(&m, 1);
		e--;
	}
	/* ln m = log1p(m - 1), m - 1 is exact */
	/* |m - 1| < m and m - 1 is a multiple of m's last bit: exact at m.prec */
	MpFloat d;
	rz_mp_init(&d, m.prec);
	rz_mp_add_si(&d, &m, -1, RZ_FLOAT_RMODE_RNE);
	rz_mp_init(&lnm, wp);
	if (d.zero) {
		rz_mp_set_zero(&lnm, false);
	} else {
		log1p_small(&lnm, &d, wp);
	}
	if (!e) {
		rz_mp_set(r, &lnm, RZ_FLOAT_RMODE_RNE);
		return;
	}
	rz_mp_init(&ln2, wp + LN2_GUARD_BITS);
	rz_mp_init(&t, wp + LN2_GUARD_BITS);
	rz_mp_const_ln2(&ln2);
	rz_mp_mul_si(&t, &ln2, e, RZ_FLOAT_RMODE_RNE);
	rz_mp_add(r, &t, &lnm, RZ_FLOAT_RMODE_RNE);
}

/** r = ln(1 + x) for x > -1 with relative error below 2^-w. */
RZ_IPI void rz_float_trans_log1p(MpFloat *r, const MpFloat *x, ut32 w) {
	if (x->exp <= -2) {
		/* |x| < 1/4 */
		log1p_small(r, x, w);
		return;
	}
	/* |ln(1 + x)| >= ln(4/3) / 2: a relative error in 1 + x stays relative */
	MpFloat s;
	rz_mp_init(&s, w + 32);
	rz_mp_add_si(&s, x, 1, RZ_FLOAT_RMODE_RNE);
	rz_float_trans_log(r, &s, w + SMALL_GUARD_BITS);
}

/** \} */

/**
 * \name Operand helpers
 * \{
 */

/** Base of an exponential or a logarithm: TransCtx.fn of eval_exp and eval_log. */
typedef enum {
	BASE_E,
	BASE_2,
	BASE_10,
} TransBase;

/* c = ln(base) for base 2 or 10, to the precision of c */
static void mp_const_ln_base(MpFloat *c, TransBase base) {
	if (base == BASE_2) {
		rz_mp_const_ln2(c);
	} else {
		rz_mp_const_ln10(c);
	}
}

/* Integer bounds for overflow and underflow of base^x: x > hi overflows,
 * x < lo underflows below half of the smallest subnormal. */
static void exp_bounds(TransCtx *ctx, double ln_base, st64 *lo, st64 *hi) {
	*hi = (st64)ceil((double)(ctx->emax + 1) * TRANS_LN2 / ln_base) + 1;
	*lo = (st64)floor((double)(ctx->emin - (st64)ctx->p) * TRANS_LN2 / ln_base) - 1;
}

/** \} */

/**
 * \name Exponential functions
 * \{
 */

static double exp_base_ln(TransBase base) {
	switch (base) {
	case BASE_2:
		return TRANS_LN2;
	case BASE_10:
		return TRANS_LN10;
	default:
		return 1.0;
	}
}

/* r = x * ln(base) with relative error below 2^-wp (exact for base e) */
static void exp_scale_arg(MpFloat *r, const MpFloat *x, TransBase base, ut32 wp) {
	if (base == BASE_E) {
		rz_mp_copy(r, x, wp);
		return;
	}
	MpFloat c;
	rz_mp_init(&c, wp + SMALL_GUARD_BITS);
	mp_const_ln_base(&c, base);
	rz_mp_mul(r, x, &c, RZ_FLOAT_RMODE_RNE);
}

/* r = 5^n exactly for n >= 0, false when it has more than MP_MAX_PREC bits */
static bool mp_pow5(MpFloat *r, st64 n) {
	MpFloat five;
	rz_mp_init_set_si(&five, 5);
	return rz_mp_pow_exact(r, &five, (ut64)n);
}

/**
 * base^x, or base^x - 1 for the variant, with the TransBase base = ctx->fn.
 * Exact results: base 2 at an integer x, base 10 at a nonnegative integer x.
 * Close to 0 (and close to 1 for base^x) a proxy fixes the rounding direction.
 */
static void eval_exp(MpFloat *r, TransCtx *ctx, ut32 w, bool *exact) {
	const MpFloat *x = &ctx->x;
	TransBase base = ctx->fn;
	bool minus_one = ctx->variant;
	st64 lo, hi;
	exp_bounds(ctx, exp_base_ln(base), &lo, &hi);
	if (rz_mp_cmp_si(x, hi) > 0) {
		rz_float_trans_proxy_overflow(r, ctx);
		*exact = true;
		return;
	}
	/* base^x < 2^-(p + 4): base^x - 1 is -1 + tiny */
	st64 m1_bound = (st64)floor(-(double)(ctx->p + 4) * TRANS_LN2 / exp_base_ln(base)) - 1;
	if (minus_one && rz_mp_cmp_si(x, m1_bound) < 0) {
		MpFloat m1;
		rz_mp_init_set_si(&m1, -1);
		rz_float_trans_proxy_nudge(r, ctx, &m1, true);
		*exact = true;
		return;
	}
	if (rz_mp_cmp_si(x, lo) < 0) {
		rz_float_trans_proxy_underflow(r, ctx);
		*exact = true;
		return;
	}
	/* |x| (and |x ln(base)|) below 2^-(p + 4) */
	if (x->exp < -(st64)ctx->p - 6) {
		if (!minus_one) {
			/* base^x = 1 + x ln(base) + ... */
			MpFloat one;
			rz_mp_init_set_si(&one, 1);
			rz_float_trans_proxy_nudge(r, ctx, &one, !x->sign);
			*exact = true;
			return;
		}
		if (base == BASE_E) {
			/* e^x - 1 = x + x^2/2 + ... is above x */
			rz_float_trans_proxy_nudge(r, ctx, x, true);
			*exact = true;
			return;
		}
		/* x ln(base) is not near a representable value: approximate */
	}
	if (rz_mp_is_integer(x) && base != BASE_E) {
		st64 n = rz_mp_get_si(x);
		MpFloat v;
		bool have = false;
		if (base == BASE_2) {
			rz_mp_init_set_si(&v, 1);
			rz_mp_mul_2si(&v, n);
			have = true;
		} else if (n >= 0 && mp_pow5(&v, n)) {
			rz_mp_mul_2si(&v, n);
			have = true;
		}
		if (have && !minus_one) {
			rz_mp_copy(r, &v, r->prec);
			*exact = true;
			return;
		}
		if (have && v.exp <= MP_MAX_PREC - 8) {
			/* base^n - 1 exactly; n is above the bound of -1 + tiny, so
			 * the bits of base^n down to its last one fit as well */
			rz_mp_init(r, MP_MAX_PREC);
			rz_mp_add_si(r, &v, -1, RZ_FLOAT_RMODE_RNE);
			*exact = true;
			return;
		}
		if (have && base == BASE_2) {
			/* 2^n - 1 for an n too large for that: 1 is far below ulp(2^n) / 8 */
			rz_float_trans_proxy_nudge(r, ctx, &v, false);
			*exact = true;
			return;
		}
		/* 10^n - 1 for a large n rounds like 10^n, which is not on a
		 * rounding boundary: approximate */
	}
	ut32 wp = w + EVAL_GUARD_BITS;
	MpFloat t;
	rz_mp_init(&t, wp + LN2_GUARD_BITS);
	if (minus_one) {
		/* For |x ln(base)| < 1/2 stay relative to the small result. */
		exp_scale_arg(&t, x, base, wp + LN2_GUARD_BITS);
		if (t.exp <= -1) {
			expm1_small(r, &t, wp);
			return;
		}
	}
	/* base^x = 2^k e^t with t = x ln(base) - k ln 2 != 0: x is no integer
	 * for base 2, and k ln 2 and k log10(2) stay away from operands as
	 * described at rz_float_trans_exp() */
	MpFloat full, ln2, kl;
	rz_mp_init(&full, wp + LN2_GUARD_BITS + EVAL_GUARD_BITS);
	exp_scale_arg(&full, x, base, wp + LN2_GUARD_BITS + EVAL_GUARD_BITS);
	st64 k = exp_quotient(&full);
	rz_mp_init(&ln2, wp + LN2_GUARD_BITS + EVAL_GUARD_BITS);
	rz_mp_init(&kl, wp + LN2_GUARD_BITS + EVAL_GUARD_BITS);
	rz_mp_const_ln2(&ln2);
	rz_mp_mul_si(&kl, &ln2, k, RZ_FLOAT_RMODE_RNE);
	rz_mp_sub(&t, &full, &kl, RZ_FLOAT_RMODE_RNE);
	MpFloat em1, e;
	rz_mp_init(&em1, wp);
	rz_mp_init(&e, wp + SMALL_GUARD_BITS);
	expm1_small(&em1, &t, wp);
	rz_mp_add_si(&e, &em1, 1, RZ_FLOAT_RMODE_RNE);
	rz_mp_mul_2si(&e, k);
	if (minus_one) {
		rz_mp_add_si(r, &e, -1, RZ_FLOAT_RMODE_RNE);
	} else {
		rz_mp_set(r, &e, RZ_FLOAT_RMODE_RNE);
	}
}

/** \} */

/**
 * \name Logarithms
 * \{
 */

/* Is the nonzero |v| = 10^k for an integer k >= 1? Sets k. */
static bool mp_is_pow10(const MpFloat *v, st64 *k) {
	/* v = 2^a * b, b odd: need a >= 1 and b = 5^a */
	st64 a = rz_mp_low_exp(v);
	MpFloat p;
	if (a < 1 || !mp_pow5(&p, a)) {
		return false;
	}
	rz_mp_mul_2si(&p, a);
	*k = a;
	return !rz_mp_cmp_abs(&p, v);
}

/* r = ln(v) / ln(base), of 1 + v when \p plus_one, with relative error below 2^-w */
static void log_any(MpFloat *r, const MpFloat *v, TransBase base, bool plus_one, ut32 w) {
	ut32 wp = w + EVAL_GUARD_BITS;
	MpFloat l, c;
	rz_mp_init(&l, wp);
	if (plus_one) {
		rz_float_trans_log1p(&l, v, wp);
	} else {
		rz_float_trans_log(&l, v, wp);
	}
	if (base == BASE_E) {
		rz_mp_set(r, &l, RZ_FLOAT_RMODE_RNE);
		return;
	}
	rz_mp_init(&c, wp + SMALL_GUARD_BITS);
	mp_const_ln_base(&c, base);
	rz_mp_div(r, &l, &c, RZ_FLOAT_RMODE_RNE);
}

/**
 * log_base(x), or log_base(1 + x) for the variant, with the TransBase
 * base = ctx->fn, for x in the domain, not 0 and not 1 (of 1 + x). Exact
 * results: integer powers of the base.
 */
static void eval_log(MpFloat *r, TransCtx *ctx, ut32 w, bool *exact) {
	const MpFloat *x = &ctx->x;
	TransBase base = ctx->fn;
	bool plus_one = ctx->variant;
	if (plus_one && x->exp < -(st64)ctx->p - 6) {
		/* ln(1 + x) = x - x^2/2 + ... is below x */
		if (base == BASE_E) {
			rz_float_trans_proxy_nudge(r, ctx, x, false);
			*exact = true;
			return;
		}
		/* x / ln(base) is not close to a representable value */
		log_any(r, x, base, true, w);
		return;
	}
	if (plus_one && base == BASE_2 && !x->sign && x->exp - 1 > (st64)ctx->p + 8 && rz_mp_odd_bits(x) == 1) {
		/* x = 2^k: log2(1 + 2^k) = k + log2(1 + 2^-k) lies just above the
		 * integer k, closer than ulp(k) / 8 */
		MpFloat k;
		rz_mp_init_set_si(&k, x->exp - 1);
		rz_float_trans_proxy_nudge(r, ctx, &k, true);
		*exact = true;
		return;
	}
	if (base != BASE_E && !(plus_one && x->exp >= TRANS_OPERAND_PREC)) {
		/* s = x or 1 + x exactly: |x| >= 2^-(p + 7) here and an operand of
		 * 2^TRANS_OPERAND_PREC or more is not a power of the base minus one,
		 * which would have more significant bits than a float holds */
		MpFloat s;
		rz_mp_init(&s, 2 * TRANS_OPERAND_PREC + 64);
		rz_mp_add_si(&s, x, plus_one ? 1 : 0, RZ_FLOAT_RMODE_RNE);
		st64 k;
		if (base == BASE_2 && rz_mp_odd_bits(&s) == 1) {
			rz_mp_set_si(r, s.exp - 1, RZ_FLOAT_RMODE_RNE);
			*exact = true;
			return;
		}
		if (base == BASE_10 && mp_is_pow10(&s, &k)) {
			rz_mp_set_si(r, k, RZ_FLOAT_RMODE_RNE);
			*exact = true;
			return;
		}
	}
	log_any(r, x, base, plus_one, w);
}

/** \} */

/**
 * \name Public operations
 * \{
 */

/**
 * The correctly rounded result of \p eval for the finite operand \p x. \p fn
 * and \p variant select the function when a family shares \p eval (TransCtx).
 */
RZ_IPI RZ_OWN RzFloat *rz_float_trans_unary(RzFloat *x, RzFloatRMode mode, TransEval eval, int fn, bool variant) {
	TransCtx ctx;
	rz_float_trans_ctx_init(&ctx, x->r);
	rz_mp_set_float(&ctx.x, x);
	ctx.fn = fn;
	ctx.variant = variant;
	return rz_float_trans_round(&ctx, eval, mode);
}

/* exp family: f(+-0) = 1 (or +-0 for the minus-one variants),
 * f(+inf) = +inf, f(-inf) = +0 (or -1) */
static RzFloat *exp_family(RzFloat *x, RzFloatRMode mode, TransBase base, bool minus_one) {
	rz_return_val_if_fail(x, NULL);
	if (!rz_float_trans_valid_args(x->r, mode)) {
		return NULL;
	}
	if (rz_float_trans_is_nan(x)) {
		return rz_float_trans_nan(x, NULL);
	}
	bool neg = rz_float_is_negative(x);
	if (rz_float_trans_is_inf(x)) {
		if (!neg) {
			return rz_float_new_inf(x->r, false);
		}
		return minus_one ? rz_float_trans_si(x->r, -1) : rz_float_new_zero(x->r, false);
	}
	if (rz_float_trans_is_zero(x)) {
		return minus_one ? rz_float_new_zero(x->r, neg) : rz_float_trans_si(x->r, 1);
	}
	return rz_float_trans_unary(x, mode, eval_exp, base, minus_one);
}

/**
 * \brief e^x correctly rounded (IEEE 754-2019 9.2 exp).
 * \param x operand
 * \param mode rounding mode
 * \return the result in the format of \p x with its exception flags
 */
RZ_API RZ_OWN RzFloat *rz_float_exp(RZ_NONNULL RzFloat *x, RzFloatRMode mode) {
	return exp_family(x, mode, BASE_E, false);
}

/** \brief e^x - 1 correctly rounded (IEEE 754-2019 9.2 expm1). */
RZ_API RZ_OWN RzFloat *rz_float_expm1(RZ_NONNULL RzFloat *x, RzFloatRMode mode) {
	return exp_family(x, mode, BASE_E, true);
}

/** \brief 2^x correctly rounded (IEEE 754-2019 9.2 exp2). */
RZ_API RZ_OWN RzFloat *rz_float_exp2(RZ_NONNULL RzFloat *x, RzFloatRMode mode) {
	return exp_family(x, mode, BASE_2, false);
}

/** \brief 2^x - 1 correctly rounded (IEEE 754-2019 9.2 exp2m1). */
RZ_API RZ_OWN RzFloat *rz_float_exp2m1(RZ_NONNULL RzFloat *x, RzFloatRMode mode) {
	return exp_family(x, mode, BASE_2, true);
}

/** \brief 10^x correctly rounded (IEEE 754-2019 9.2 exp10). */
RZ_API RZ_OWN RzFloat *rz_float_exp10(RZ_NONNULL RzFloat *x, RzFloatRMode mode) {
	return exp_family(x, mode, BASE_10, false);
}

/** \brief 10^x - 1 correctly rounded (IEEE 754-2019 9.2 exp10m1). */
RZ_API RZ_OWN RzFloat *rz_float_exp10m1(RZ_NONNULL RzFloat *x, RzFloatRMode mode) {
	return exp_family(x, mode, BASE_10, true);
}

/* log family: log(+-0) = -inf (divide by zero), log(1) = +0, log(x < 0) is
 * invalid, log(+inf) = +inf. The p1 variants shift the domain by one and
 * return +-0 for +-0. */
static RzFloat *log_family(RzFloat *x, RzFloatRMode mode, TransBase base, bool plus_one) {
	rz_return_val_if_fail(x, NULL);
	if (!rz_float_trans_valid_args(x->r, mode)) {
		return NULL;
	}
	if (rz_float_trans_is_nan(x)) {
		return rz_float_trans_nan(x, NULL);
	}
	bool neg = rz_float_is_negative(x);
	if (rz_float_trans_is_inf(x)) {
		return neg ? rz_float_trans_invalid(x->r) : rz_float_new_inf(x->r, false);
	}
	if (rz_float_trans_is_zero(x)) {
		return plus_one ? rz_float_new_zero(x->r, neg) : rz_float_trans_div_zero(x->r, true);
	}
	TransCtx ctx;
	rz_float_trans_ctx_init(&ctx, x->r);
	rz_mp_set_float(&ctx.x, x);
	if (plus_one) {
		int c = rz_mp_cmp_si(&ctx.x, -1);
		if (!c) {
			return rz_float_trans_div_zero(x->r, true);
		}
		if (c < 0) {
			return rz_float_trans_invalid(x->r);
		}
	} else {
		if (neg) {
			return rz_float_trans_invalid(x->r);
		}
		if (!rz_mp_cmp_si(&ctx.x, 1)) {
			return rz_float_new_zero(x->r, false);
		}
	}
	ctx.fn = base;
	ctx.variant = plus_one;
	return rz_float_trans_round(&ctx, eval_log, mode);
}

/** \brief ln(x) correctly rounded (IEEE 754-2019 9.2 log). */
RZ_API RZ_OWN RzFloat *rz_float_log(RZ_NONNULL RzFloat *x, RzFloatRMode mode) {
	return log_family(x, mode, BASE_E, false);
}

/** \brief log2(x) correctly rounded (IEEE 754-2019 9.2 log2). */
RZ_API RZ_OWN RzFloat *rz_float_log2(RZ_NONNULL RzFloat *x, RzFloatRMode mode) {
	return log_family(x, mode, BASE_2, false);
}

/** \brief log10(x) correctly rounded (IEEE 754-2019 9.2 log10). */
RZ_API RZ_OWN RzFloat *rz_float_log10(RZ_NONNULL RzFloat *x, RzFloatRMode mode) {
	return log_family(x, mode, BASE_10, false);
}

/** \brief ln(1 + x) correctly rounded (IEEE 754-2019 9.2 logp1). */
RZ_API RZ_OWN RzFloat *rz_float_logp1(RZ_NONNULL RzFloat *x, RzFloatRMode mode) {
	return log_family(x, mode, BASE_E, true);
}

/** \brief log2(1 + x) correctly rounded (IEEE 754-2019 9.2 log2p1). */
RZ_API RZ_OWN RzFloat *rz_float_log2p1(RZ_NONNULL RzFloat *x, RzFloatRMode mode) {
	return log_family(x, mode, BASE_2, true);
}

/** \brief log10(1 + x) correctly rounded (IEEE 754-2019 9.2 log10p1). */
RZ_API RZ_OWN RzFloat *rz_float_log10p1(RZ_NONNULL RzFloat *x, RzFloatRMode mode) {
	return log_family(x, mode, BASE_10, true);
}

/** \} */
