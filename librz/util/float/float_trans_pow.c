// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file float_trans_pow.c
 * Power functions of the IEEE 754-2019 9.2 recommended operations: rsqrt,
 * hypot, pow, powr, pown, rootn and compound. See float_trans.h.
 *
 * pow, powr, pown, rootn and compound evaluate b^y = e^t with t = y ln(b)
 * (ln(b) / y for rootn, y ln(1 + x) for compound). An estimate of t selects
 * the overflow, underflow and close to one proxies, results that are dyadic
 * rationals (the only ones that can be representable or midpoints) are
 * computed exactly, and everything else is approximated in Ziv's loop.
 */

#include "float_trans.h"
#include <rz_util/rz_assert.h>

/**
 * \name Helpers
 * \{
 */

/* |f| or f itself as an exact result (no exception flags), re-encoded so
 * that a non-canonical binary80 operand comes out canonical */
static RzFloat *float_exact_copy(const RzFloat *f, bool abs) {
	MpFloat t;
	rz_mp_init(&t, TRANS_OPERAND_PREC);
	rz_mp_set_float(&t, f);
	if (abs) {
		rz_mp_abs(&t);
	}
	return rz_mp_get_float(&t, f->r, RZ_FLOAT_RMODE_RNE);
}

/**
 * Integer operand n as a signed two's complement integer of the bitvector
 * width, exact when |n| has at most MP_MAX_PREC significant bits. Wider
 * magnitudes are rounded to MP_MAX_PREC bits (relative error below 2^-2047),
 * keeping the sign; the callers take the parity from the bitvector. Such an
 * |n| >= 2^2048 fixes pown and rootn by its sign and parity alone (overflow,
 * underflow or 1 + tiny), and compound too unless |x| < 2^-2000, where only
 * a result within a relative 2^-2030 of a rounding boundary could differ:
 * one that close is undecided at TRANS_MAX_WORK_PREC, so the operation fails.
 */
static bool mp_set_bv(MpFloat *r, RzBitVector *bv) {
	ut32 len = rz_bv_len(bv);
	bool neg = rz_bv_msb(bv);
	RzBitVector *mag = neg ? rz_bv_complement_2(bv) : rz_bv_dup(bv);
	if (!mag) {
		return false;
	}
	MpFloat chunk;
	rz_mp_init(r, RZ_MAX(MP_SI_PREC, RZ_MIN(len, MP_MAX_PREC)));
	rz_mp_init(&chunk, MP_SI_PREC);
	/* the magnitude, 32 bits at a time from the most significant end */
	for (ut32 hi = len; hi > 0;) {
		ut32 lo = hi > MP_LIMB_BITS ? hi - MP_LIMB_BITS : 0;
		ut64 v = 0;
		for (ut32 i = hi; i-- > lo;) {
			v = (v << 1) | (rz_bv_get(mag, i) ? 1 : 0);
		}
		rz_mp_mul_2si(r, hi - lo);
		rz_mp_set_ui(&chunk, v, RZ_FLOAT_RMODE_RNE);
		rz_mp_add(r, r, &chunk, RZ_FLOAT_RMODE_RNE);
		hi = lo;
	}
	rz_bv_free(mag);
	if (neg) {
		rz_mp_neg(r);
	}
	return true;
}

/** \} */

/**
 * \name Powers
 * \{
 */

/**
 * The power that eval_pow evaluates, TransCtx.fn. In the context x is the
 * base b = |x| (x itself for compound), y the exact exponent y or n, and
 * the variant stands for the result -|b^y|.
 */
typedef enum {
	POW_POW, ///< b^y
	POW_ROOT, ///< b^(1/y)
	POW_COMPOUND, ///< (1 + x)^y
} PowKind;

/** Precision of the estimate of log2|b^y| that selects the proxies. */
#define POW_BOUND_PREC 64
/** Guard bits of ln|b^y| above the working precision of Ziv's loop. */
#define POW_LOG_GUARD_BITS 40
/** Guard bits of the exponential of ln|b^y| above that working precision. */
#define POW_EXP_GUARD_BITS 4
/** Precision of the approximation of an integer root that gives the candidate of root_exact. */
#define ROOT_CANDIDATE_PREC 128
/** A root of index |n| >= 2^ROOT_MAX_INDEX_BITS is never exact: the index exceeds every exponent. */
#define ROOT_MAX_INDEX_BITS 20
/** Precision at which compound_exact forms 1 + x, exactly or not at all. */
#define COMPOUND_BASE_PREC (MP_MAX_PREC - 64)

/* t = ln|b^y| with relative error below 2^-prec */
static void pow_log_arg(MpFloat *t, const TransCtx *ctx, ut32 prec) {
	MpFloat l;
	rz_mp_init(&l, prec + SMALL_GUARD_BITS);
	if (ctx->fn == POW_COMPOUND) {
		rz_float_trans_log1p(&l, &ctx->x, prec + 2);
	} else {
		rz_float_trans_log(&l, &ctx->x, prec + 2);
	}
	rz_mp_init(t, prec + SMALL_GUARD_BITS);
	if (ctx->fn == POW_ROOT) {
		rz_mp_div(t, &l, &ctx->y, RZ_FLOAT_RMODE_RNE);
	} else {
		rz_mp_mul(t, &l, &ctx->y, RZ_FLOAT_RMODE_RNE);
	}
}

/**
 * Proxies from E = log2|b^y| estimated with relative error below 2^-60:
 * E > emax + 2 means the true E is above emax + 1 (overflow), E below
 * emin - p - 3 means |b^y| < 2^(emin - p - 2) (underflow below half of the
 * smallest subnormal), and |E| < 2^-(p + 7) means |t| < 2^-(p + 7), so
 * b^y = e^t = 1 + d with 0 < |d| < 2^-(p + 6) of the sign of t.
 * Otherwise |t| < 2^14. b != 1 and y != 0, so t != 0.
 */
static bool pow_bounds(MpFloat *r, TransCtx *ctx) {
	MpFloat t, ln2, e;
	pow_log_arg(&t, ctx, POW_BOUND_PREC);
	rz_mp_init(&ln2, POW_BOUND_PREC + 2 * SMALL_GUARD_BITS);
	rz_mp_const_ln2(&ln2);
	rz_mp_init(&e, POW_BOUND_PREC + SMALL_GUARD_BITS);
	rz_mp_div(&e, &t, &ln2, RZ_FLOAT_RMODE_RNE);
	if (rz_mp_cmp_si(&e, ctx->emax + 2) > 0) {
		rz_float_trans_proxy_overflow(r, ctx);
		return true;
	}
	if (rz_mp_cmp_si(&e, ctx->emin - (st64)ctx->p - 3) < 0) {
		rz_float_trans_proxy_underflow(r, ctx);
		return true;
	}
	if (e.exp <= -(st64)ctx->p - 7) {
		MpFloat one;
		rz_mp_init_set_si(&one, 1);
		rz_float_trans_proxy_nudge(r, ctx, &one, !e.sign);
		return true;
	}
	return false;
}

/* r = 2^e */
static void mp_pow2(MpFloat *r, st64 e) {
	rz_mp_init_set_si(r, 1);
	rz_mp_mul_2si(r, e);
}

/**
 * b^y exactly when it is a dyadic rational of at most MP_MAX_PREC bits, for
 * b > 0, b != 1, y != 0 and |y log2(b)| < 2^15. Otherwise b^y is irrational,
 * a non-dyadic rational or a dyadic of more than MP_MAX_PREC > p + 1
 * significant bits: never representable nor a midpoint.
 */
static bool pow_exact(MpFloat *r, const MpFloat *b, const MpFloat *y) {
	st64 lb = rz_mp_low_exp(b);
	st64 ly = rz_mp_low_exp(y);
	st64 bits = rz_mp_odd_bits(b);
	if (bits == 1) {
		/* b = 2^lb: 2^(lb y) is irrational unless lb y is an integer
		 * (2^q = u / v for a rational q = s / k gives 2^s = (u / v)^k,
		 * forcing u / v to be a power of two and k | s). The product
		 * lb y = log2(b^y) is exact and below 2^15. */
		MpFloat e;
		rz_mp_init(&e, TRANS_OPERAND_PREC + MP_SI_PREC);
		rz_mp_mul_si(&e, y, lb, RZ_FLOAT_RMODE_RNE);
		if (!rz_mp_is_integer(&e)) {
			return false;
		}
		mp_pow2(r, rz_mp_get_si(&e));
		return true;
	}
	MpFloat c, j;
	st64 k = ly < 0 ? -ly : 0;
	rz_mp_copy(&c, b, b->prec);
	/* y = j / 2^k with odd j: b^y rational makes b^(1/2^k) rational
	 * (Bezout on j and 2^k), so b = c^(2^k) for a dyadic c. The odd part
	 * of b is then at least 3^(2^k) and has more than 2^k bits, so for a
	 * large k one of the first square roots is not exact. */
	for (st64 i = 0; i < k; i++) {
		if (rz_mp_sqrt(&c, &c, RZ_FLOAT_RMODE_RNE)) {
			return false;
		}
	}
	/* b^y = c^j: 1 / c^j is not dyadic as the odd part of c is >= 3, and
	 * c^j has more than j bits */
	rz_mp_copy(&j, y, y->prec);
	rz_mp_mul_2si(&j, k);
	if (y->sign || rz_mp_cmp_si(&j, MP_MAX_PREC) > 0) {
		return false;
	}
	return rz_mp_pow_exact(r, &c, (ut64)rz_mp_get_si(&j));
}

/**
 * b^(1/n) exactly when it is dyadic, for b > 0, b != 1 and an integer n != 0.
 * With b = m 2^e (m odd) a rational b^(1/n) must be c 2^(e/n) with c^n = m
 * (an integer n-th root of an integer is an integer or irrational) and n | e
 * (2^(e/n) is irrational otherwise); for n < 0, 1 / c is dyadic only for
 * c = 1.
 */
static bool root_exact(MpFloat *r, const MpFloat *b, const MpFloat *n) {
	st64 e = rz_mp_low_exp(b);
	st64 bits = rz_mp_odd_bits(b);
	/* |n| >= 2^20 > |e| needs e = 0 and then m = c^n >= 3^|n| */
	if (n->exp > ROOT_MAX_INDEX_BITS) {
		return false;
	}
	st64 k = rz_mp_get_si(n);
	if (e % k) {
		return false;
	}
	if (bits == 1) {
		mp_pow2(r, e / k);
		return true;
	}
	/* m = c^k >= 3^k */
	if (k < 0 || k >= bits) {
		return false;
	}
	/* the candidate c = round(m^(1/k)) < 2^57, from an approximation */
	MpFloat m, l, a, c, ck;
	rz_mp_copy(&m, b, b->prec);
	rz_mp_mul_2si(&m, -e);
	rz_mp_init(&l, ROOT_CANDIDATE_PREC + SMALL_GUARD_BITS);
	rz_float_trans_log(&l, &m, ROOT_CANDIDATE_PREC);
	rz_mp_div_si(&l, &l, k, RZ_FLOAT_RMODE_RNE);
	rz_mp_init(&a, ROOT_CANDIDATE_PREC + SMALL_GUARD_BITS);
	rz_float_trans_exp(&a, &l, ROOT_CANDIDATE_PREC);
	rz_mp_init(&c, ROOT_CANDIDATE_PREC + SMALL_GUARD_BITS);
	rz_mp_round_int(&c, &a, RZ_FLOAT_RMODE_RNE);
	/* m^(1/k) >= 2, so c^k < m (3/2)^k has less than 2 bits bits: no
	 * power on the way is too long */
	if (!rz_mp_pow_exact(&ck, &c, k)) {
		rz_warn_if_reached();
		return false;
	}
	if (rz_mp_cmp(&ck, &m)) {
		return false;
	}
	*r = c;
	rz_mp_mul_2si(r, e / k);
	return true;
}

/**
 * (1 + x)^n exactly, or a proxy, when it is dyadic. For a large x the
 * result is X (1 + d) with X = x^n and 0 < |d| <= 1.01 |n| / x, d of the
 * sign of n. If X is dyadic with B significant bits and |d| < 2^-max(B, p + 4),
 * the result rounds like X nudged towards it: a rounding boundary (a dyadic
 * of at most p + 1 bits) other than X is at a relative distance above
 * 2^-(p + 2) from X when B <= p + 1, and above 2^-B from a non-boundary X.
 * Otherwise 1 + x is computed exactly and raised to n; if it needs more than
 * COMPOUND_BASE_PREC = 1984 bits, |x| < 2^-1800 (the odd part of 1 + x is too
 * long for a representable power) or x >= 2^1984 with n < 0 and X not dyadic.
 */
static bool compound_exact(MpFloat *r, TransCtx *ctx) {
	const MpFloat *x = &ctx->x;
	const MpFloat *n = &ctx->y;
	st64 p = ctx->p;
	MpFloat v, b;
	if (!x->sign && x->exp >= p + 6 && pow_exact(&v, x, n)) {
		st64 bits = rz_mp_odd_bits(&v);
		if (x->exp >= RZ_MAX(bits, p + 4) + n->exp + 2) {
			if (bits <= p + 1) {
				rz_float_trans_proxy_nudge(r, ctx, &v, !n->sign);
			} else {
				*r = v;
			}
			return true;
		}
	}
	rz_mp_init(&b, COMPOUND_BASE_PREC);
	if (rz_mp_add_si(&b, x, 1, RZ_FLOAT_RMODE_RNE)) {
		return false;
	}
	return pow_exact(r, &b, n);
}

/* The dyadic rational results, exactly or as a proxy. Returns false if there is none. */
static bool pow_exact_kind(MpFloat *r, TransCtx *ctx) {
	switch ((PowKind)ctx->fn) {
	case POW_ROOT:
		return root_exact(r, &ctx->x, &ctx->y);
	case POW_COMPOUND:
		return compound_exact(r, ctx);
	default:
		return pow_exact(r, &ctx->x, &ctx->y);
	}
}

/* +-b^y for the PowKind ctx->fn: a proxy or the exact value where there is one, else e^t */
static void eval_pow(MpFloat *r, TransCtx *ctx, ut32 w, bool *exact) {
	*exact = pow_bounds(r, ctx) || pow_exact_kind(r, ctx);
	if (!*exact) {
		/* |t| < 2^14 with relative error below 2^-(w + 40) adds a
		 * relative error below 2^-(w + 25) to e^t, the exp core and the
		 * rounding to w + 8 bits stay below 2^-(w + 4) */
		MpFloat t;
		pow_log_arg(&t, ctx, w + POW_LOG_GUARD_BITS);
		rz_float_trans_exp(r, &t, w + POW_EXP_GUARD_BITS);
	}
	if (ctx->variant) {
		rz_mp_neg(r);
	}
}

/* base |x| (x itself for compound) of the finite x != 0 and an empty exponent */
static void pow_ctx_init(TransCtx *ctx, RzFloat *x, PowKind kind, bool neg) {
	rz_float_trans_ctx_init(ctx, x->r);
	rz_mp_set_float(&ctx->x, x);
	if (kind != POW_COMPOUND) {
		rz_mp_abs(&ctx->x);
	}
	ctx->fn = kind;
	ctx->variant = neg;
}

/* the rounded power of a context from pow_ctx_init whose exponent ctx->y != 0 is set */
static RzFloat *pow_round(TransCtx *ctx, RzFloatRMode mode) {
	if (ctx->fn != POW_COMPOUND && !rz_mp_cmp_si(&ctx->x, 1)) {
		/* 1^y = 1 */
		return rz_float_trans_si(ctx->format, ctx->variant ? -1 : 1);
	}
	return rz_float_trans_round(ctx, eval_pow, mode);
}

/**
 * b^e for a base that is zero (\p zero) or else infinite and an exponent
 * e != 0 of the sign \p eneg: a zero or an infinity of the sign \p sign,
 * with divide by zero for a negative power of zero.
 */
static RzFloat *pow_zero_inf(RzFloatFormat format, bool zero, bool eneg, bool sign) {
	if (zero != eneg) {
		return rz_float_new_zero(format, sign);
	}
	return zero ? rz_float_trans_div_zero(format, sign) : rz_float_new_inf(format, sign);
}

/**
 * x^y for operands that are not NaN: what pow and powr share. \p xneg tells
 * whether x counts as negative, which -0 does not for powr.
 */
static RzFloat *pow_float(RzFloat *x, RzFloat *y, bool xneg, RzFloatRMode mode) {
	RzFloatFormat format = x->r;
	bool yneg = rz_float_is_negative(y);
	int c = rz_float_trans_cmp_abs_one(x);
	if (rz_float_trans_is_zero(y) || (!c && (!xneg || rz_float_trans_is_inf(y)))) {
		/* x^0, 1^y and (-1)^(+-inf) */
		return rz_float_trans_si(format, 1);
	}
	if (rz_float_trans_is_inf(y)) {
		return (c < 0) == yneg ? rz_float_new_inf(format, false) : rz_float_new_zero(format, false);
	}
	MpFloat my;
	rz_mp_init(&my, TRANS_OPERAND_PREC);
	rz_mp_set_float(&my, y);
	/* y = m 2^low with an odd m: an integer for low >= 0, an odd one for low = 0 */
	st64 low = rz_mp_low_exp(&my);
	bool sign = xneg && !low;
	bool zero = rz_float_trans_is_zero(x);
	if (zero || rz_float_trans_is_inf(x)) {
		return pow_zero_inf(format, zero, yneg, sign);
	}
	if (xneg && low < 0) {
		return rz_float_trans_invalid(format);
	}
	TransCtx ctx;
	pow_ctx_init(&ctx, x, POW_POW, sign);
	ctx.y = my;
	return pow_round(&ctx, mode);
}

/**
 * x^n, x^(1/n) or (1 + x)^n (\p kind) with the sign \p sign for an integer
 * n != 0 and an x of the domain that is not a NaN: what pown, rootn and
 * compound share.
 */
static RzFloat *pow_int(RzFloat *x, RzBitVector *n, PowKind kind, bool sign, RzFloatRMode mode) {
	bool zero = rz_float_trans_is_zero(x);
	if (kind == POW_COMPOUND) {
		/* the base 1 + x is zero for x = -1 */
		zero = rz_float_is_negative(x) && !rz_float_trans_cmp_abs_one(x);
	}
	if (zero || rz_float_trans_is_inf(x)) {
		return pow_zero_inf(x->r, zero, rz_bv_msb(n), sign);
	}
	TransCtx ctx;
	pow_ctx_init(&ctx, x, kind, sign);
	if (!mp_set_bv(&ctx.y, n)) {
		return NULL;
	}
	if (kind == POW_ROOT && !rz_mp_cmp_si(&ctx.y, 1)) {
		return float_exact_copy(x, false);
	}
	return pow_round(&ctx, mode);
}

/**
 * \brief x^y correctly rounded (IEEE 754-2019 9.2 pow).
 *
 * Special cases follow IEEE 754-2019 9.2.1 (ISO C F.10.4.5): pow(x, +-0) and
 * pow(+1, y) are 1 even for a quiet NaN, a negative finite x with a finite
 * non-integer y is invalid, and integer y give x^y the sign of x for odd y.
 * \param x base
 * \param y exponent, in the format of \p x
 * \param mode rounding mode
 * \return the result in the format of \p x with its exception flags
 */
RZ_API RZ_OWN RzFloat *rz_float_pow(RZ_NONNULL RzFloat *x, RZ_NONNULL RzFloat *y, RzFloatRMode mode) {
	rz_return_val_if_fail(x && y && x->r == y->r, NULL);
	if (!rz_float_trans_valid_args(x->r, mode)) {
		return NULL;
	}
	bool snan = rz_float_trans_is_snan(x) || rz_float_trans_is_snan(y);
	bool one = !rz_float_trans_is_nan(x) && !rz_float_is_negative(x) && !rz_float_trans_cmp_abs_one(x);
	if (!snan && (rz_float_trans_is_zero(y) || one)) {
		return rz_float_trans_si(x->r, 1);
	}
	if (rz_float_trans_is_nan(x) || rz_float_trans_is_nan(y)) {
		return rz_float_trans_nan(x, y);
	}
	return pow_float(x, y, rz_float_is_negative(x), mode);
}

/**
 * \brief x^y = e^(y ln x) correctly rounded (IEEE 754-2019 9.2 powr).
 *
 * Special cases follow IEEE 754-2019 9.2.1 (ISO C F.10.4.7): x < 0,
 * powr(+-0, +-0), powr(+inf, +-0) and powr(1, +-inf) are invalid.
 */
RZ_API RZ_OWN RzFloat *rz_float_powr(RZ_NONNULL RzFloat *x, RZ_NONNULL RzFloat *y, RzFloatRMode mode) {
	rz_return_val_if_fail(x && y && x->r == y->r, NULL);
	if (!rz_float_trans_valid_args(x->r, mode)) {
		return NULL;
	}
	/* NaNs propagate except for x < 0, which is invalid for every y:
	 * 9.2.1 lists powr(x, qNaN) = qNaN only for x >= 0 */
	if (rz_float_trans_is_nan(x)) {
		return rz_float_trans_nan(x, y);
	}
	if (rz_float_is_negative(x) && !rz_float_trans_is_zero(x)) {
		return rz_float_trans_invalid(x->r);
	}
	if (rz_float_trans_is_nan(y)) {
		return rz_float_trans_nan(x, y);
	}
	bool invalid = rz_float_trans_is_inf(y) && !rz_float_trans_cmp_abs_one(x);
	if (rz_float_trans_is_zero(y)) {
		invalid = rz_float_trans_is_zero(x) || rz_float_trans_is_inf(x);
	}
	if (invalid) {
		return rz_float_trans_invalid(x->r);
	}
	return pow_float(x, y, false, mode);
}

/**
 * \brief x^n for an integer n correctly rounded (IEEE 754-2019 9.2 pown).
 *
 * Special cases follow IEEE 754-2019 9.2.1 (ISO C F.10.4.6): pown(x, 0) is 1
 * for every x but a signaling NaN.
 * \param x base
 * \param n exponent, a signed two's complement integer of any width (see
 *        mp_set_bv for widths above 2048 bits)
 * \param mode rounding mode
 */
RZ_API RZ_OWN RzFloat *rz_float_pown(RZ_NONNULL RzFloat *x, RZ_NONNULL RzBitVector *n, RzFloatRMode mode) {
	rz_return_val_if_fail(x && n, NULL);
	if (!rz_float_trans_valid_args(x->r, mode)) {
		return NULL;
	}
	if (rz_bv_is_zero_vector(n) && !rz_float_trans_is_snan(x)) {
		return rz_float_trans_si(x->r, 1);
	}
	if (rz_float_trans_is_nan(x)) {
		return rz_float_trans_nan(x, NULL);
	}
	return pow_int(x, n, POW_POW, rz_float_is_negative(x) && rz_bv_lsb(n), mode);
}

/**
 * \brief x^(1/n) for an integer n correctly rounded (IEEE 754-2019 9.2 rootn).
 *
 * Special cases follow IEEE 754-2019 9.2.1 (ISO C F.10.4.8): rootn(x, 0) is
 * invalid for every x, a negative x with an even n is invalid.
 */
RZ_API RZ_OWN RzFloat *rz_float_rootn(RZ_NONNULL RzFloat *x, RZ_NONNULL RzBitVector *n, RzFloatRMode mode) {
	rz_return_val_if_fail(x && n, NULL);
	if (!rz_float_trans_valid_args(x->r, mode)) {
		return NULL;
	}
	if (rz_bv_is_zero_vector(n)) {
		return rz_float_trans_invalid(x->r);
	}
	if (rz_float_trans_is_nan(x)) {
		return rz_float_trans_nan(x, NULL);
	}
	/* the root of -0 is a zero for every n, negative only for an odd n */
	bool xneg = rz_float_is_negative(x);
	bool odd = rz_bv_lsb(n);
	if (xneg && !odd && !rz_float_trans_is_zero(x)) {
		return rz_float_trans_invalid(x->r);
	}
	return pow_int(x, n, POW_ROOT, xneg && odd, mode);
}

/**
 * \brief (1 + x)^n for an integer n correctly rounded (IEEE 754-2019 9.2
 * compound).
 *
 * Special cases follow IEEE 754-2019 9.2.1 (ISO C F.10.4.2): compound(x, 0)
 * is 1 for x >= -1 and quiet NaNs, x < -1 is invalid, compound(-1, n) is +inf
 * (divide by zero) for n < 0 and +0 for n > 0.
 *
 * \return NULL if the result lies closer to a rounding boundary than the
 * working precision resolves (a relative 2^-1790): the width of n bounds how
 * close it gets, so this needs an |x| below 2^-1700 and an n of about as many
 * bits as its exponent.
 */
RZ_API RZ_OWN RzFloat *rz_float_compound(RZ_NONNULL RzFloat *x, RZ_NONNULL RzBitVector *n, RzFloatRMode mode) {
	rz_return_val_if_fail(x && n, NULL);
	if (!rz_float_trans_valid_args(x->r, mode)) {
		return NULL;
	}
	bool nzero = rz_bv_is_zero_vector(n);
	if (rz_float_trans_is_nan(x)) {
		return nzero && !rz_float_trans_is_snan(x) ? rz_float_trans_si(x->r, 1) : rz_float_trans_nan(x, NULL);
	}
	if (rz_float_is_negative(x) && rz_float_trans_cmp_abs_one(x) > 0) {
		return rz_float_trans_invalid(x->r);
	}
	if (nzero || rz_float_trans_is_zero(x)) {
		return rz_float_trans_si(x->r, 1);
	}
	return pow_int(x, n, POW_COMPOUND, false, mode);
}

/** \} */

/**
 * \name Square roots
 * \{
 */

/* 1/sqrt(x) for x > 0 is dyadic only for x = 4^k: a rational sqrt(x) is a
 * dyadic c 2^f, whose reciprocal is dyadic only for c = 1. */
static void eval_rsqrt(MpFloat *r, TransCtx *ctx, ut32 w, bool *exact) {
	const MpFloat *x = &ctx->x;
	st64 e = rz_mp_low_exp(x);
	if (rz_mp_odd_bits(x) == 1 && !(e & 1)) {
		rz_mp_set_2exp(r, 1, -e / 2, RZ_FLOAT_RMODE_RNE);
		*exact = true;
		return;
	}
	MpFloat s, one;
	rz_mp_init(&s, w + EVAL_GUARD_BITS);
	rz_mp_sqrt(&s, x, RZ_FLOAT_RMODE_RNE);
	rz_mp_init_set_si(&one, 1);
	rz_mp_div(r, &one, &s, RZ_FLOAT_RMODE_RNE);
}

/**
 * \brief 1/sqrt(x) correctly rounded (IEEE 754-2019 9.2 rSqrt).
 *
 * rsqrt(+-0) is +-inf (divide by zero), x < 0 is invalid, rsqrt(+inf) = +0.
 */
RZ_API RZ_OWN RzFloat *rz_float_rsqrt(RZ_NONNULL RzFloat *x, RzFloatRMode mode) {
	rz_return_val_if_fail(x, NULL);
	if (!rz_float_trans_valid_args(x->r, mode)) {
		return NULL;
	}
	if (rz_float_trans_is_nan(x)) {
		return rz_float_trans_nan(x, NULL);
	}
	bool neg = rz_float_is_negative(x);
	if (rz_float_trans_is_zero(x)) {
		return rz_float_trans_div_zero(x->r, neg);
	}
	if (neg) {
		return rz_float_trans_invalid(x->r);
	}
	if (rz_float_trans_is_inf(x)) {
		return rz_float_new_zero(x->r, false);
	}
	return rz_float_trans_unary(x, mode, eval_rsqrt, 0, false);
}

/** Precision that holds a^2 + b^2 of eval_hypot exactly: it spans less than 3p + 8 bits. */
#define HYPOT_SUM_PREC 512

/**
 * sqrt(a^2 + b^2) for a >= b > 0 (ctx x and y). If b is below a 2^-(p/2 + 2)
 * the result is a + d with 0 < d <= a (b/a)^2 / 2 < a 2^-(p + 3). Otherwise
 * s = a^2 + b^2 spans less than 3p + 8 bits and is exact: sqrt(s) is either
 * a dyadic, computed exactly when it has at most p + 2 bits, or irrational
 * or too long to be representable or a midpoint, and then correctly rounded
 * to the working precision.
 */
static void eval_hypot(MpFloat *r, TransCtx *ctx, ut32 w, bool *exact) {
	(void)w;
	const MpFloat *a = &ctx->x;
	const MpFloat *b = &ctx->y;
	if (b->exp <= a->exp - (st64)(ctx->p / 2 + 3)) {
		rz_float_trans_proxy_nudge(r, ctx, a, true);
		*exact = true;
		return;
	}
	MpFloat s, t, q;
	rz_mp_init(&s, HYPOT_SUM_PREC);
	rz_mp_init(&t, HYPOT_SUM_PREC);
	rz_mp_mul(&s, a, a, RZ_FLOAT_RMODE_RNE);
	rz_mp_mul(&t, b, b, RZ_FLOAT_RMODE_RNE);
	rz_mp_add(&s, &s, &t, RZ_FLOAT_RMODE_RNE);
	rz_mp_init(&q, ctx->p + 2);
	if (!rz_mp_sqrt(&q, &s, RZ_FLOAT_RMODE_RNE)) {
		*r = q;
		*exact = true;
		return;
	}
	rz_mp_sqrt(r, &s, RZ_FLOAT_RMODE_RNE);
}

/**
 * \brief sqrt(x^2 + y^2) correctly rounded (IEEE 754-2019 9.2 hypot).
 *
 * hypot(+-inf, y) is +inf even for a quiet NaN y, hypot(x, +-0) = |x|.
 */
RZ_API RZ_OWN RzFloat *rz_float_hypot(RZ_NONNULL RzFloat *x, RZ_NONNULL RzFloat *y, RzFloatRMode mode) {
	rz_return_val_if_fail(x && y && x->r == y->r, NULL);
	if (!rz_float_trans_valid_args(x->r, mode)) {
		return NULL;
	}
	if ((rz_float_trans_is_inf(x) && !rz_float_trans_is_snan(y)) || (rz_float_trans_is_inf(y) && !rz_float_trans_is_snan(x))) {
		return rz_float_new_inf(x->r, false);
	}
	if (rz_float_trans_is_nan(x) || rz_float_trans_is_nan(y)) {
		return rz_float_trans_nan(x, y);
	}
	if (rz_float_trans_is_zero(y)) {
		return float_exact_copy(x, true);
	}
	if (rz_float_trans_is_zero(x)) {
		return float_exact_copy(y, true);
	}
	TransCtx ctx;
	rz_float_trans_ctx_init(&ctx, x->r);
	rz_mp_set_float(&ctx.x, x);
	rz_mp_set_float(&ctx.y, y);
	rz_mp_abs(&ctx.x);
	rz_mp_abs(&ctx.y);
	if (rz_mp_cmp(&ctx.x, &ctx.y) < 0) {
		MpFloat t = ctx.x;
		ctx.x = ctx.y;
		ctx.y = t;
	}
	return rz_float_trans_round(&ctx, eval_hypot, mode);
}

/** \} */
