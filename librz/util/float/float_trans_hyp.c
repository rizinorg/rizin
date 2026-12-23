// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file float_trans_hyp.c
 * Hyperbolic functions and their inverses of the IEEE 754-2019 9.2
 * recommended operations, correctly rounded. See float_trans.h.
 *
 * For a nonzero rational x (every finite operand is rational) e^x is
 * transcendental (Lindemann-Weierstrass). sinh, cosh and tanh of x are then
 * transcendental too, since a rational value of any of them would make e^x
 * a root of a rational quadratic. asinh, acosh and atanh map a rational
 * x != 0 (x != 1 for acosh) to an irrational value, as sinh, cosh and tanh
 * would map that value back to the rational x. So the only exact results
 * are at 0 and acosh(1), and the evaluations below only need proxies where
 * the result lies very close to a representable value: f(x) ~ x and
 * cosh(x) ~ 1 for a tiny x, tanh(x) ~ 1 for a large x and the overflow of
 * sinh and cosh.
 */

/* MSVC only declares M_LN2 in math.h with this macro */
#define _USE_MATH_DEFINES

#include "float_trans.h"
#include <rz_util/rz_assert.h>
#include <math.h>

/** The operation: TransCtx.fn of eval_hyp. */
typedef enum {
	HYP_SINH,
	HYP_COSH,
	HYP_TANH,
	HYP_ASINH,
	HYP_ACOSH,
	HYP_ATANH,
} HypFn;

/**
 * \name Evaluations
 * The functions of a = |x| > 0 at the precision wp = w + EVAL_GUARD_BITS:
 * counting each core result as 2 ulps, they stay within a relative error of
 * 16 2^-wp = 2^-(w + 12), plus the final rounding to the w + 8 bits of r,
 * well inside the 2^-(w + 1) that Ziv's loop needs.
 * \{
 */

/* sinh(a) = E (E + 2) / (2 (E + 1)) with E = expm1(a) > 0: no cancellation,
 * the relative error stays below 8 2^-wp */
static void hyp_sinh(MpFloat *r, const MpFloat *a, ut32 wp) {
	MpFloat e, n, d;
	rz_mp_init(&e, wp);
	rz_mp_init(&n, wp);
	rz_mp_init(&d, wp);
	rz_float_trans_expm1(&e, a, wp);
	rz_mp_add_si(&n, &e, 2, RZ_FLOAT_RMODE_RNE);
	rz_mp_add_si(&d, &e, 1, RZ_FLOAT_RMODE_RNE);
	rz_mp_mul(&n, &e, &n, RZ_FLOAT_RMODE_RNE);
	rz_mp_div(r, &n, &d, RZ_FLOAT_RMODE_RNE);
	rz_mp_mul_2si(r, -1);
}

/* cosh(a) = (e^a + e^-a) / 2, a sum of positive terms */
static void hyp_cosh(MpFloat *r, const MpFloat *a, ut32 wp) {
	MpFloat e, inv;
	rz_mp_init(&e, wp);
	rz_mp_init(&inv, wp);
	rz_float_trans_exp(&e, a, wp);
	rz_mp_set_si(&inv, 1, RZ_FLOAT_RMODE_RNE);
	rz_mp_div(&inv, &inv, &e, RZ_FLOAT_RMODE_RNE);
	rz_mp_add(r, &e, &inv, RZ_FLOAT_RMODE_RNE);
	rz_mp_mul_2si(r, -1);
}

/* tanh(a) = E / (E + 2) with E = expm1(2a) > 0 */
static void hyp_tanh(MpFloat *r, const MpFloat *a, ut32 wp) {
	MpFloat a2, e, d;
	rz_mp_copy(&a2, a, wp);
	rz_mp_init(&e, wp);
	rz_mp_init(&d, wp);
	rz_mp_mul_2si(&a2, 1);
	rz_float_trans_expm1(&e, &a2, wp);
	rz_mp_add_si(&d, &e, 2, RZ_FLOAT_RMODE_RNE);
	rz_mp_div(r, &e, &d, RZ_FLOAT_RMODE_RNE);
}

/* asinh(a) = log1p(a + a^2 / (1 + sqrt(1 + a^2))): the argument is a sum of
 * positive terms and log1p has a relative condition number below 1 for a
 * positive argument. The exponent of a^2 stays far inside the MpFloat range. */
static void hyp_asinh(MpFloat *r, const MpFloat *a, ut32 wp) {
	MpFloat a2, t, u;
	rz_mp_init(&a2, wp);
	rz_mp_init(&t, wp);
	rz_mp_init(&u, wp);
	rz_mp_mul(&a2, a, a, RZ_FLOAT_RMODE_RNE);
	rz_mp_add_si(&t, &a2, 1, RZ_FLOAT_RMODE_RNE);
	rz_mp_sqrt(&t, &t, RZ_FLOAT_RMODE_RNE);
	rz_mp_add_si(&t, &t, 1, RZ_FLOAT_RMODE_RNE);
	rz_mp_div(&t, &a2, &t, RZ_FLOAT_RMODE_RNE);
	rz_mp_add(&u, a, &t, RZ_FLOAT_RMODE_RNE);
	rz_float_trans_log1p(r, &u, wp);
}

/* acosh(a) = log1p((a - 1) + sqrt((a - 1)(a + 1))) for a > 1, all terms
 * positive; a - 1 is exact unless a is huge.
 * acosh(a) >= acosh(1 + 2^(1 - p)) ~ 2^(1 - p/2) is not tiny, and
 * acosh(1 + d) = sqrt(2d) (1 - d/12 + ...) stays a relative distance of
 * about d/12 >= 2^-(p + 3) away from sqrt(2d), which may be representable:
 * Ziv's loop resolves that at its first precision. */
static void hyp_acosh(MpFloat *r, const MpFloat *a, ut32 wp) {
	MpFloat dm, dp, u;
	rz_mp_init(&dm, wp);
	rz_mp_init(&dp, wp);
	rz_mp_init(&u, wp);
	rz_mp_add_si(&dm, a, -1, RZ_FLOAT_RMODE_RNE);
	rz_mp_add_si(&dp, a, 1, RZ_FLOAT_RMODE_RNE);
	rz_mp_mul(&dp, &dm, &dp, RZ_FLOAT_RMODE_RNE);
	rz_mp_sqrt(&dp, &dp, RZ_FLOAT_RMODE_RNE);
	rz_mp_add(&u, &dm, &dp, RZ_FLOAT_RMODE_RNE);
	rz_float_trans_log1p(r, &u, wp);
}

/* atanh(a) = log1p(2a / (1 - a)) / 2 for a < 1 with a positive argument;
 * 1 - a is exact for a >= 1/2 and well conditioned below */
static void hyp_atanh(MpFloat *r, const MpFloat *a, ut32 wp) {
	MpFloat d, u;
	rz_mp_init(&d, wp);
	rz_mp_init(&u, wp);
	rz_mp_set_si(&d, 1, RZ_FLOAT_RMODE_RNE);
	rz_mp_sub(&d, &d, a, RZ_FLOAT_RMODE_RNE);
	rz_mp_div(&u, a, &d, RZ_FLOAT_RMODE_RNE);
	rz_mp_mul_2si(&u, 1);
	rz_float_trans_log1p(r, &u, wp);
	rz_mp_mul_2si(r, -1);
}

/**
 * Proxy for f(a), a = |x|, where it lies next to a representable number or
 * overflows. Returns false when f(a) has to be approximated.
 */
static bool hyp_proxy(MpFloat *r, TransCtx *ctx, const MpFloat *a) {
	HypFn fn = ctx->fn;
	MpFloat one;
	rz_mp_init_set_si(&one, 1);
	/* x^2 < 2^-(p + 5): the series give |f(x)/x - 1| < x^2/2 for sinh, tanh,
	 * asinh and atanh and 0 < cosh(x) - 1 < x^2 for cosh, all below
	 * 2^-(p + 5) and far inside the half ulp a proxy may move (relative
	 * 2^-(p + 1) for the ulp below a power of two) */
	if (fn != HYP_ACOSH && 2 * a->exp < -(st64)ctx->p - 4) {
		if (fn == HYP_COSH) {
			/* cosh(x) - 1 = x^2/2 + ... is positive */
			rz_float_trans_proxy_nudge(r, ctx, &one, true);
		} else {
			/* sinh(a) - a = a^3/6 + ... and atanh(a) - a = a^3/3 + ...
			 * are positive, tanh(a) - a = -a^3/3 + ... and
			 * asinh(a) - a = -a^3/6 + ... are negative */
			rz_float_trans_proxy_nudge(r, ctx, a, fn == HYP_SINH || fn == HYP_ATANH);
		}
		return true;
	}
	if (fn == HYP_SINH || fn == HYP_COSH) {
		/* sinh and cosh overflow above this integer bound: for a > hi,
		 * cosh(a) >= sinh(a) > (e^a - 1)/2 > e 2^(emax + 1) - 1/2 */
		st64 hi = (st64)ceil((double)(ctx->emax + 2) * M_LN2) + 1;
		if (rz_mp_cmp_si(a, hi) > 0) {
			rz_float_trans_proxy_overflow(r, ctx);
			return true;
		}
	}
	if (fn == HYP_TANH) {
		/* 1 - tanh(a) = 2 / (e^2a + 1) < 2 e^-2a < 2^-(p + 5) above
		 * (p + 6) ln(2) / 2: within a quarter of an ulp below 1 */
		st64 sat = (st64)ceil((double)(ctx->p + 6) * M_LN2 / 2) + 1;
		if (rz_mp_cmp_si(a, sat) > 0) {
			rz_float_trans_proxy_nudge(r, ctx, &one, false);
			return true;
		}
	}
	return false;
}

/**
 * The HypFn ctx->fn of the finite x = ctx->x != 0 (x > 1 for acosh, |x| < 1
 * for atanh): f(|x|), negated for a negative x unless f is cosh, the even one.
 */
static void eval_hyp(MpFloat *r, TransCtx *ctx, ut32 w, bool *exact) {
	ut32 wp = w + EVAL_GUARD_BITS;
	MpFloat a;
	rz_mp_copy(&a, &ctx->x, wp);
	rz_mp_abs(&a);
	*exact = hyp_proxy(r, ctx, &a);
	if (!*exact) {
		switch ((HypFn)ctx->fn) {
		case HYP_SINH:
			hyp_sinh(r, &a, wp);
			break;
		case HYP_COSH:
			hyp_cosh(r, &a, wp);
			break;
		case HYP_TANH:
			hyp_tanh(r, &a, wp);
			break;
		case HYP_ASINH:
			hyp_asinh(r, &a, wp);
			break;
		case HYP_ACOSH:
			hyp_acosh(r, &a, wp);
			break;
		default:
			hyp_atanh(r, &a, wp);
			break;
		}
	}
	if (ctx->x.sign && ctx->fn != HYP_COSH) {
		rz_mp_neg(r);
	}
}

/** \} */

/**
 * \name Public operations
 * \{
 */

/**
 * Special operands (IEEE 754-2019 9.2.1): acosh(x) is invalid for x < 1
 * (including -inf and +-0) and acosh(1) = +0; atanh(x) is invalid for
 * |x| > 1 and atanh(+-1) = +-inf with divide by zero. Otherwise
 * f(+-inf) = +-inf, but cosh(+-inf) = +inf and tanh(+-inf) = +-1, and
 * f(+-0) = +-0, but cosh(+-0) = 1.
 */
static RzFloat *hyp_family(RzFloat *x, RzFloatRMode mode, HypFn fn) {
	rz_return_val_if_fail(x, NULL);
	if (rz_float_trans_is_nan(x)) {
		return rz_float_trans_nan(x, NULL);
	}
	RzFloatFormat format = x->r;
	bool neg = rz_float_is_negative(x);
	int c = rz_float_trans_cmp_abs_one(x);
	if (fn == HYP_ACOSH && (neg || c < 0)) {
		return rz_float_trans_invalid(format);
	}
	if (fn == HYP_ACOSH && !c) {
		return rz_float_new_zero(format, false);
	}
	if (fn == HYP_ATANH && c > 0) {
		return rz_float_trans_invalid(format);
	}
	if (fn == HYP_ATANH && !c) {
		return rz_float_trans_div_zero(format, neg);
	}
	if (rz_float_trans_is_inf(x)) {
		if (fn == HYP_TANH) {
			return rz_float_trans_si(format, neg ? -1 : 1);
		}
		return rz_float_new_inf(format, neg && fn != HYP_COSH);
	}
	if (rz_float_trans_is_zero(x)) {
		if (fn == HYP_COSH) {
			return rz_float_trans_si(format, 1);
		}
		return rz_float_new_zero(format, neg);
	}
	return rz_float_trans_unary(x, mode, eval_hyp, fn, false);
}

/**
 * \brief sinh(x) correctly rounded (IEEE 754-2019 9.2 sinh).
 * \param x operand
 * \param mode rounding mode
 * \return the result in the format of \p x with its exception flags
 */
RZ_API RZ_OWN RzFloat *rz_float_sinh(RZ_NONNULL RzFloat *x, RzFloatRMode mode) {
	return hyp_family(x, mode, HYP_SINH);
}

/** \brief cosh(x) correctly rounded (IEEE 754-2019 9.2 cosh). */
RZ_API RZ_OWN RzFloat *rz_float_cosh(RZ_NONNULL RzFloat *x, RzFloatRMode mode) {
	return hyp_family(x, mode, HYP_COSH);
}

/** \brief tanh(x) correctly rounded (IEEE 754-2019 9.2 tanh). */
RZ_API RZ_OWN RzFloat *rz_float_tanh(RZ_NONNULL RzFloat *x, RzFloatRMode mode) {
	return hyp_family(x, mode, HYP_TANH);
}

/** \brief asinh(x) correctly rounded (IEEE 754-2019 9.2 asinh). */
RZ_API RZ_OWN RzFloat *rz_float_asinh(RZ_NONNULL RzFloat *x, RzFloatRMode mode) {
	return hyp_family(x, mode, HYP_ASINH);
}

/**
 * \brief acosh(x) correctly rounded (IEEE 754-2019 9.2 acosh).
 * acosh(1) = +0, x < 1 (including -inf and +-0) is invalid.
 */
RZ_API RZ_OWN RzFloat *rz_float_acosh(RZ_NONNULL RzFloat *x, RzFloatRMode mode) {
	return hyp_family(x, mode, HYP_ACOSH);
}

/**
 * \brief atanh(x) correctly rounded (IEEE 754-2019 9.2 atanh).
 * atanh(+-1) = +-inf with divide by zero, |x| > 1 is invalid.
 */
RZ_API RZ_OWN RzFloat *rz_float_atanh(RZ_NONNULL RzFloat *x, RzFloatRMode mode) {
	return hyp_family(x, mode, HYP_ATANH);
}

/** \} */
