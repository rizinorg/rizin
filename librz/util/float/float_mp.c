// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file float_mp.c
 * Multiple-precision binary floating-point arithmetic, see float_mp.h.
 * Every operation computes its exact result (or the exact result truncated
 * with a sticky bit) and rounds it once to the destination precision.
 */

#include "float_mp.h"
#include <rz_util/rz_assert.h>
#include <rz_util/rz_bits.h>
#include <rz_endian.h>
#include <softfloat.h>

#include "float_mp_tables.inc"

/* Scratch buffers hold up to three operand widths plus guard limbs. */
#define MP_BUF_LIMBS (3 * MP_MAX_LIMBS + 8)
/* The largest limb and the limb with only its most significant bit set. */
#define MP_LIMB_MAX     0xffffffffull
#define MP_LIMB_TOP_BIT ((MpLimb)1 << (MP_LIMB_BITS - 1))
/* Limbs that hold the significand of every RzFloat format (113 bits in binary128). */
#define FLOAT_SIG_LIMBS 4
/* rz_mp_get_si() takes magnitudes of at most this many bits. */
#define MP_GET_SI_BITS 62

/**
 * \name Natural number primitives on little-endian limb arrays
 * \{
 */

static void mpn_zero(MpLimb *d, ut32 n) {
	memset(d, 0, n * sizeof(MpLimb));
}

static bool mpn_is_zero(const MpLimb *d, ut32 n) {
	for (ut32 i = 0; i < n; i++) {
		if (d[i]) {
			return false;
		}
	}
	return true;
}

static int mpn_cmp(const MpLimb *a, const MpLimb *b, ut32 n) {
	for (ut32 i = n; i-- > 0;) {
		if (a[i] != b[i]) {
			return a[i] < b[i] ? -1 : 1;
		}
	}
	return 0;
}

static MpLimb mpn_add_n(MpLimb *r, const MpLimb *a, const MpLimb *b, ut32 n) {
	ut64 carry = 0;
	for (ut32 i = 0; i < n; i++) {
		carry += (ut64)a[i] + b[i];
		r[i] = (MpLimb)carry;
		carry >>= MP_LIMB_BITS;
	}
	return (MpLimb)carry;
}

static MpLimb mpn_sub_n(MpLimb *r, const MpLimb *a, const MpLimb *b, ut32 n) {
	ut64 borrow = 0;
	for (ut32 i = 0; i < n; i++) {
		ut64 t = (ut64)a[i] - b[i] - borrow;
		r[i] = (MpLimb)t;
		borrow = (t >> MP_LIMB_BITS) & 1;
	}
	return (MpLimb)borrow;
}

static MpLimb mpn_add_1(MpLimb *r, ut32 n, MpLimb v) {
	ut64 carry = v;
	for (ut32 i = 0; i < n && carry; i++) {
		carry += r[i];
		r[i] = (MpLimb)carry;
		carry >>= MP_LIMB_BITS;
	}
	return (MpLimb)carry;
}

static MpLimb mpn_sub_1(MpLimb *r, ut32 n, MpLimb v) {
	ut64 borrow = v;
	for (ut32 i = 0; i < n && borrow; i++) {
		ut64 t = (ut64)r[i] - borrow;
		r[i] = (MpLimb)t;
		borrow = (t >> MP_LIMB_BITS) & 1;
	}
	return (MpLimb)borrow;
}

/* Number of leading zero bits of a nonzero limb. */
static ut32 limb_clz(MpLimb v) {
	return (ut32)rz_bits_leading_zeros(v) - (64 - MP_LIMB_BITS);
}

/* a <<= sh for 0 < sh < MP_LIMB_BITS and n >= 1 limbs (the bits shifted out of the top are lost). */
static void mpn_lshift_bits(MpLimb *a, ut32 n, ut32 sh) {
	for (ut32 i = n; i-- > 1;) {
		a[i] = (a[i] << sh) | (a[i - 1] >> (MP_LIMB_BITS - sh));
	}
	a[0] <<= sh;
}

/* a >>= bits for n limbs (the bits shifted out of the bottom are lost). */
static void mpn_rshift_bits(MpLimb *a, ut32 n, ut64 bits) {
	ut64 limbs = bits / MP_LIMB_BITS;
	ut32 sh = bits % MP_LIMB_BITS;
	for (ut32 i = 0; i < n; i++) {
		MpLimb v = 0;
		ut64 src = i + limbs;
		if (src < n) {
			v = a[src] >> sh;
			if (sh && src + 1 < n) {
				v |= a[src + 1] << (MP_LIMB_BITS - sh);
			}
		}
		a[i] = v;
	}
}

/* r[0 .. an + bn) = a * b. r must not alias a or b. */
static void mpn_mul(MpLimb *r, const MpLimb *a, ut32 an, const MpLimb *b, ut32 bn) {
	mpn_zero(r, an + bn);
	for (ut32 i = 0; i < an; i++) {
		ut64 carry = 0;
		if (!a[i]) {
			continue;
		}
		for (ut32 j = 0; j < bn; j++) {
			carry += (ut64)a[i] * b[j] + r[i + j];
			r[i + j] = (MpLimb)carry;
			carry >>= MP_LIMB_BITS;
		}
		r[i + bn] = (MpLimb)carry;
	}
}

/* q = a / d for a single limb divisor; returns the remainder. */
static MpLimb mpn_divmod_1(MpLimb *q, const MpLimb *a, ut32 n, MpLimb d) {
	ut64 rem = 0;
	for (ut32 i = n; i-- > 0;) {
		ut64 cur = (rem << MP_LIMB_BITS) | a[i];
		q[i] = (MpLimb)(cur / d);
		rem = cur % d;
	}
	return (MpLimb)rem;
}

/**
 * Knuth's algorithm D: q[0 .. nn - dn] = floor(num / v). Returns true when
 * the remainder is nonzero. The divisor v must be normalized as the
 * significand of an MpFloat is (top bit of v[dn - 1] set) and nn >= dn.
 */
static bool mpn_divrem(MpLimb *q, const MpLimb *num, ut32 nn, const MpLimb *v, ut32 dn) {
	if (dn == 1) {
		return mpn_divmod_1(q, num, nn, v[0]) != 0;
	}
	MpLimb u[MP_BUF_LIMBS + 1];
	memcpy(u, num, nn * sizeof(MpLimb));
	u[nn] = 0;
	for (ut32 j = nn - dn + 1; j-- > 0;) {
		ut64 top = ((ut64)u[j + dn] << MP_LIMB_BITS) | u[j + dn - 1];
		ut64 qhat = top / v[dn - 1];
		ut64 rhat = top % v[dn - 1];
		while (qhat > MP_LIMB_MAX || qhat * v[dn - 2] > ((rhat << MP_LIMB_BITS) | u[j + dn - 2])) {
			qhat--;
			rhat += v[dn - 1];
			if (rhat > MP_LIMB_MAX) {
				break;
			}
		}
		/* u[j .. j + dn] -= qhat * v */
		st64 borrow = 0;
		ut64 carry = 0;
		for (ut32 i = 0; i < dn; i++) {
			ut64 p = qhat * v[i] + carry;
			carry = p >> MP_LIMB_BITS;
			st64 t = (st64)u[i + j] - borrow - (st64)(p & MP_LIMB_MAX);
			u[i + j] = (MpLimb)t;
			borrow = t < 0 ? 1 : 0;
		}
		st64 t = (st64)u[j + dn] - borrow - (st64)carry;
		u[j + dn] = (MpLimb)t;
		if (t < 0) {
			/* qhat was one too large: add v back */
			qhat--;
			ut64 c = 0;
			for (ut32 i = 0; i < dn; i++) {
				c += (ut64)u[i + j] + v[i];
				u[i + j] = (MpLimb)c;
				c >>= MP_LIMB_BITS;
			}
			u[j + dn] += (MpLimb)c;
		}
		q[j] = (MpLimb)qhat;
	}
	return !mpn_is_zero(u, dn);
}

/* s = floor(sqrt(a)) with a of n limbs (n even); returns true if inexact. */
static bool mpn_sqrtrem(MpLimb *s, const MpLimb *a, ut32 n) {
	MpLimb rem[MP_BUF_LIMBS];
	MpLimb t[MP_BUF_LIMBS];
	ut32 rn = n / 2 + 2;
	ut32 sn = n / 2;
	mpn_zero(rem, rn);
	mpn_zero(s, sn);
	for (ut32 pair = n * (MP_LIMB_BITS / 2); pair-- > 0;) {
		ut32 bit = pair * 2;
		MpLimb two = (a[bit / MP_LIMB_BITS] >> (bit % MP_LIMB_BITS)) & 3;
		/* rem = rem * 4 + two */
		mpn_lshift_bits(rem, rn, 2);
		rem[0] |= two;
		/* t = s * 4 + 1 */
		mpn_zero(t, rn);
		memcpy(t, s, sn * sizeof(MpLimb));
		mpn_lshift_bits(t, rn, 2);
		t[0] |= 1;
		mpn_lshift_bits(s, sn, 1);
		if (mpn_cmp(rem, t, rn) >= 0) {
			mpn_sub_n(rem, rem, t, rn);
			s[0] |= 1;
		}
	}
	return !mpn_is_zero(rem, rn);
}

/** \} */

/**
 * Whether rounding in mode \p rnd increments the magnitude of a number of
 * sign \p sign that was truncated after its bit \p lsb: \p round is the
 * first dropped bit and \p sticky is set when any bit below that one is.
 */
static bool mp_round_up(RzFloatRMode rnd, bool sign, bool lsb, bool round, bool sticky) {
	switch (rnd) {
	case RZ_FLOAT_RMODE_RNE:
		return round && (sticky || lsb);
	case RZ_FLOAT_RMODE_RNA:
		return round;
	case RZ_FLOAT_RMODE_RTP:
		return !sign && (round || sticky);
	case RZ_FLOAT_RMODE_RTN:
		return sign && (round || sticky);
	default:
		return false;
	}
}

/**
 * Round (-1)^sign * 0.buf * 2^exp, plus a positive amount below the last
 * limb when \p sticky is set, to the precision of \p r. A buffer of zeros
 * gives a zero of that sign.
 * \p buf is modified. Returns the ternary value.
 */
static int mp_round_buf(MpFloat *r, bool sign, st64 exp, MpLimb *buf, ut32 n, bool sticky, RzFloatRMode rnd) {
	/* drop zero limbs at the top, then normalize the leading bit */
	while (n > 0 && !buf[n - 1]) {
		n--;
		exp -= MP_LIMB_BITS;
	}
	if (!n) {
		rz_warn_if_fail(!sticky);
		rz_mp_set_zero(r, sign);
		return 0;
	}
	ut32 lz = limb_clz(buf[n - 1]);
	if (lz) {
		mpn_lshift_bits(buf, n, lz);
		exp -= lz;
	}
	ut32 p = r->prec;
	ut32 m = mp_nlimbs(p);
	ut64 bits = (ut64)n * MP_LIMB_BITS;
	bool round = false;
	if (bits > p) {
		/* the bit below the p kept ones is the round bit, the rest is sticky */
		ut64 pos = bits - p - 1;
		MpLimb limb = buf[pos / MP_LIMB_BITS];
		MpLimb mask = (MpLimb)1 << (pos % MP_LIMB_BITS);
		round = (limb & mask) != 0;
		sticky |= (limb & (mask - 1)) != 0 || !mpn_is_zero(buf, (ut32)(pos / MP_LIMB_BITS));
	}
	/* the top limbs of buf, left aligned, without the bits below the precision */
	mpn_zero(r->d, m);
	if (n >= m) {
		memcpy(r->d, buf + (n - m), m * sizeof(MpLimb));
	} else {
		memcpy(r->d + (m - n), buf, n * sizeof(MpLimb));
	}
	MpLimb ulp = (MpLimb)1 << (m * MP_LIMB_BITS - p);
	r->d[0] &= ~(ulp - 1);
	bool inc = mp_round_up(rnd, sign, (r->d[0] & ulp) != 0, round, sticky);
	if (inc && mpn_add_1(r->d, m, ulp)) {
		/* the significand of ones became 2^p, the limbs are zero now */
		r->d[m - 1] = MP_LIMB_TOP_BIT;
		exp++;
	}
	r->zero = false;
	r->sign = sign;
	r->exp = exp;
	if (!round && !sticky) {
		return 0;
	}
	return (inc != sign) ? 1 : -1;
}

/** Sets x to +0 with the precision \p prec, 1 .. MP_MAX_PREC bits. */
RZ_IPI void rz_mp_init(MpFloat *x, ut32 prec) {
	rz_return_if_fail(x && prec >= 1 && prec <= MP_MAX_PREC);
	memset(x, 0, sizeof(*x));
	x->prec = prec;
	x->zero = true;
}

/** x = +-0, keeping its precision. */
RZ_IPI void rz_mp_set_zero(MpFloat *x, bool sign) {
	x->zero = true;
	x->sign = sign;
	x->exp = 0;
	mpn_zero(x->d, mp_nlimbs(x->prec));
}

/** r = a exactly, at precision \p prec or that of \p a if it is larger. */
RZ_IPI void rz_mp_copy(MpFloat *r, const MpFloat *a, ut32 prec) {
	if (r == a) {
		MpFloat src = *a;
		rz_mp_init(r, RZ_MAX(prec, src.prec));
		rz_mp_set(r, &src, RZ_FLOAT_RMODE_RNE);
		return;
	}
	rz_mp_init(r, RZ_MAX(prec, a->prec));
	rz_mp_set(r, a, RZ_FLOAT_RMODE_RNE);
}

/** r = a rounded to the precision of r. */
RZ_IPI int rz_mp_set(MpFloat *r, const MpFloat *a, RzFloatRMode rnd) {
	MpLimb buf[MP_MAX_LIMBS];
	ut32 n = mp_nlimbs(a->prec);
	memcpy(buf, a->d, n * sizeof(MpLimb));
	return mp_round_buf(r, a->sign, a->exp, buf, n, false, rnd);
}

/**
 * r = (-1)^sign * 0.d * 2^exp for the \p n limbs \p d (least significant
 * first, any number of leading zeros), rounded to the precision of r.
 * \p d is modified.
 */
RZ_IPI int rz_mp_set_limbs(MpFloat *r, bool sign, st64 exp, MpLimb *d, ut32 n, RzFloatRMode rnd) {
	return mp_round_buf(r, sign, exp, d, n, false, rnd);
}

/** r = v rounded to the precision of r. */
RZ_IPI int rz_mp_set_ui(MpFloat *r, ut64 v, RzFloatRMode rnd) {
	MpLimb buf[2] = { (MpLimb)v, (MpLimb)(v >> MP_LIMB_BITS) };
	return mp_round_buf(r, false, 2 * MP_LIMB_BITS, buf, 2, false, rnd);
}

/** r = v rounded to the precision of r. */
RZ_IPI int rz_mp_set_si(MpFloat *r, st64 v, RzFloatRMode rnd) {
	ut64 mag = v < 0 ? (ut64)0 - (ut64)v : (ut64)v;
	MpLimb buf[2] = { (MpLimb)mag, (MpLimb)(mag >> MP_LIMB_BITS) };
	return mp_round_buf(r, v < 0, 2 * MP_LIMB_BITS, buf, 2, false, rnd);
}

/** Initializes r with the precision MP_SI_PREC and sets it to v exactly. */
RZ_IPI void rz_mp_init_set_si(MpFloat *r, st64 v) {
	rz_mp_init(r, MP_SI_PREC);
	rz_mp_set_si(r, v, RZ_FLOAT_RMODE_RNE);
}

/** r = v * 2^e */
RZ_IPI int rz_mp_set_2exp(MpFloat *r, st64 v, st64 e, RzFloatRMode rnd) {
	int t = rz_mp_set_si(r, v, rnd);
	rz_mp_mul_2si(r, e);
	return t;
}

/** x = x * 2^k, exact. */
RZ_IPI void rz_mp_mul_2si(MpFloat *x, st64 k) {
	if (!x->zero) {
		x->exp += k;
	}
}

/** x = -x */
RZ_IPI void rz_mp_neg(MpFloat *x) {
	x->sign = !x->sign;
}

/** x = |x| */
RZ_IPI void rz_mp_abs(MpFloat *x) {
	x->sign = false;
}

/** Compares |a| with |b|, both nonzero: negative if less, 0 if equal, positive if greater. */
RZ_IPI int rz_mp_cmp_abs(const MpFloat *a, const MpFloat *b) {
	rz_return_val_if_fail(!a->zero && !b->zero, 0);
	if (a->exp != b->exp) {
		return a->exp < b->exp ? -1 : 1;
	}
	ut32 na = mp_nlimbs(a->prec);
	ut32 nb = mp_nlimbs(b->prec);
	ut32 n = RZ_MAX(na, nb);
	for (ut32 i = 0; i < n; i++) {
		MpLimb la = i < na ? a->d[na - 1 - i] : 0;
		MpLimb lb = i < nb ? b->d[nb - 1 - i] : 0;
		if (la != lb) {
			return la < lb ? -1 : 1;
		}
	}
	return 0;
}

/** Compares a with b, both nonzero, like rz_mp_cmp_abs. */
RZ_IPI int rz_mp_cmp(const MpFloat *a, const MpFloat *b) {
	rz_return_val_if_fail(!a->zero && !b->zero, 0);
	if (a->sign != b->sign) {
		return b->sign ? 1 : -1;
	}
	int c = rz_mp_cmp_abs(a, b);
	return a->sign ? -c : c;
}

/** Compares a with v, both nonzero, like rz_mp_cmp. */
RZ_IPI int rz_mp_cmp_si(const MpFloat *a, st64 v) {
	MpFloat t;
	rz_mp_init_set_si(&t, v);
	return rz_mp_cmp(a, &t);
}

/* |r| = |a| + |b| or |a| - |b| with |a| >= |b|, sign of the result given. */
static int mp_add_abs(MpFloat *r, const MpFloat *a, const MpFloat *b, bool subtract, bool sign, RzFloatRMode rnd) {
	MpLimb bufa[MP_BUF_LIMBS];
	MpLimb bufb[MP_BUF_LIMBS];
	ut32 na = mp_nlimbs(a->prec);
	ut32 nb = mp_nlimbs(b->prec);
	ut64 diff = (ut64)(a->exp - b->exp);
	ut64 limit = (ut64)RZ_MAX(r->prec, a->prec) + 2 * MP_LIMB_BITS;
	if (diff > limit) {
		/* b only decides the direction: model it as a sticky amount
		 * below the precision of both a and r. */
		ut32 n = RZ_MAX(na, mp_nlimbs(r->prec)) + 2;
		mpn_zero(bufa, n);
		memcpy(bufa + (n - na), a->d, na * sizeof(MpLimb));
		if (subtract) {
			mpn_sub_1(bufa, n, 1);
		}
		return mp_round_buf(r, sign, a->exp, bufa, n, true, rnd);
	}
	/* Place both significands on a common grid: the result spans
	 * from a's top bit down to the lowest bit of either operand. */
	ut64 bits_a = (ut64)na * MP_LIMB_BITS;
	ut64 span = RZ_MAX(bits_a, diff + (ut64)nb * MP_LIMB_BITS);
	ut32 n = (ut32)((span + MP_LIMB_BITS - 1) / MP_LIMB_BITS) + 1;
	mpn_zero(bufa, n);
	mpn_zero(bufb, n);
	/* a occupies the top na limbs below one guard limb */
	memcpy(bufa + (n - 1 - na), a->d, na * sizeof(MpLimb));
	memcpy(bufb + (n - 1 - nb), b->d, nb * sizeof(MpLimb));
	if (diff) {
		mpn_rshift_bits(bufb, n, diff);
	}
	if (subtract) {
		mpn_sub_n(bufa, bufa, bufb, n);
	} else {
		mpn_add_n(bufa, bufa, bufb, n);
	}
	return mp_round_buf(r, sign, a->exp + MP_LIMB_BITS, bufa, n, false, rnd);
}

/**
 * r = a + b rounded. A zero operand leaves the other one, and the sum of two
 * zeros is a: the only such sums are (+0) + (+-0) in round to nearest.
 */
RZ_IPI int rz_mp_add(MpFloat *r, const MpFloat *a, const MpFloat *b, RzFloatRMode rnd) {
	if (b->zero) {
		return rz_mp_set(r, a, rnd);
	}
	if (a->zero) {
		return rz_mp_set(r, b, rnd);
	}
	int c = rz_mp_cmp_abs(a, b);
	if (a->sign == b->sign) {
		return c >= 0 ? mp_add_abs(r, a, b, false, a->sign, rnd) : mp_add_abs(r, b, a, false, a->sign, rnd);
	}
	if (!c) {
		rz_mp_set_zero(r, rnd == RZ_FLOAT_RMODE_RTN);
		return 0;
	}
	return c > 0 ? mp_add_abs(r, a, b, true, a->sign, rnd) : mp_add_abs(r, b, a, true, b->sign, rnd);
}

/** r = a - b rounded, as the sum a + (-b) of rz_mp_add. */
RZ_IPI int rz_mp_sub(MpFloat *r, const MpFloat *a, const MpFloat *b, RzFloatRMode rnd) {
	MpFloat nb = *b;
	nb.sign = !nb.sign;
	return rz_mp_add(r, a, &nb, rnd);
}

/** r = a * b rounded. */
RZ_IPI int rz_mp_mul(MpFloat *r, const MpFloat *a, const MpFloat *b, RzFloatRMode rnd) {
	MpLimb buf[2 * MP_MAX_LIMBS];
	ut32 na = mp_nlimbs(a->prec);
	ut32 nb = mp_nlimbs(b->prec);
	mpn_mul(buf, a->d, na, b->d, nb);
	return mp_round_buf(r, a->sign != b->sign, a->exp + b->exp, buf, na + nb, false, rnd);
}

/** r = a / b rounded, for b != 0. */
RZ_IPI int rz_mp_div(MpFloat *r, const MpFloat *a, const MpFloat *b, RzFloatRMode rnd) {
	rz_return_val_if_fail(!b->zero, 0);
	MpLimb num[MP_BUF_LIMBS];
	MpLimb q[MP_BUF_LIMBS];
	ut32 na = mp_nlimbs(a->prec);
	ut32 nb = mp_nlimbs(b->prec);
	ut32 k = nb + mp_nlimbs(r->prec) + 1;
	ut32 nn = na + k;
	mpn_zero(num, nn);
	memcpy(num + k, a->d, na * sizeof(MpLimb));
	ut32 dn = nb;
	while (dn > 1 && !b->d[nb - dn]) {
		/* drop low zero limbs of the divisor by shifting the dividend */
		dn--;
	}
	const MpLimb *den = b->d + (nb - dn);
	ut32 skip = nb - dn;
	/* num / (den * 2^(32 skip)) = (num >> 32 skip) / den, the shifted out
	 * limbs of num are zero for skip <= k */
	bool sticky = mpn_divrem(q, num + skip, nn - skip, den, dn);
	ut32 nq = nn - skip - dn + 1;
	/* value = q * 2^(32 (nb - na - k)) * 2^(a.exp - b.exp), with q of nq limbs */
	st64 exp = a->exp - b->exp + (st64)MP_LIMB_BITS * ((st64)nb - na - k + nq);
	return mp_round_buf(r, a->sign != b->sign, exp, q, nq, sticky, rnd);
}

/** r = sqrt(a) rounded, for a > 0. */
RZ_IPI int rz_mp_sqrt(MpFloat *r, const MpFloat *a, RzFloatRMode rnd) {
	rz_return_val_if_fail(!a->zero && !a->sign, 0);
	MpLimb n[MP_BUF_LIMBS];
	MpLimb s[MP_BUF_LIMBS];
	ut32 na = mp_nlimbs(a->prec);
	/* N = 0.d * 2^(32 nn) holds at least 2 (prec + 2) bits and the scale
	 * exponent a.exp - 32 nn must be even. */
	ut32 nn = 2 * (mp_nlimbs(r->prec) + 1);
	if (nn < na + 1) {
		nn = na + 1;
	}
	nn += nn & 1;
	mpn_zero(n, nn);
	memcpy(n + (nn - na), a->d, na * sizeof(MpLimb));
	st64 scale = a->exp - (st64)nn * MP_LIMB_BITS;
	if (scale & 1) {
		/* make it even: N >>= 1 keeps the bits as N is left aligned with
		 * free room below */
		mpn_rshift_bits(n, nn, 1);
		scale++;
	}
	bool sticky = mpn_sqrtrem(s, n, nn);
	ut32 ns = nn / 2;
	/* sqrt(a) = sqrt(N) * 2^(scale / 2) = 0.s * 2^(32 ns + scale / 2) */
	return mp_round_buf(r, a->sign, (st64)ns * MP_LIMB_BITS + scale / 2, s, ns, sticky, rnd);
}

/** r = a + v rounded, like rz_mp_add. */
RZ_IPI int rz_mp_add_si(MpFloat *r, const MpFloat *a, st64 v, RzFloatRMode rnd) {
	MpFloat t;
	rz_mp_init_set_si(&t, v);
	return rz_mp_add(r, a, &t, rnd);
}

/** r = a * v rounded. */
RZ_IPI int rz_mp_mul_si(MpFloat *r, const MpFloat *a, st64 v, RzFloatRMode rnd) {
	MpFloat t;
	rz_mp_init_set_si(&t, v);
	return rz_mp_mul(r, a, &t, rnd);
}

/** r = a / v rounded, for v != 0. */
RZ_IPI int rz_mp_div_si(MpFloat *r, const MpFloat *a, st64 v, RzFloatRMode rnd) {
	MpFloat t;
	rz_mp_init_set_si(&t, v);
	return rz_mp_div(r, a, &t, rnd);
}

/**
 * Bit length of the odd integer m of a nonzero a = m 2^k: the significand
 * without its trailing zeros. It is 1 iff |a| is a power of two.
 */
RZ_IPI st64 rz_mp_odd_bits(const MpFloat *a) {
	rz_return_val_if_fail(!a->zero, 0);
	ut32 n = mp_nlimbs(a->prec);
	ut32 i = 0;
	/* the top limb of a nonzero significand is not zero */
	while (i < n - 1 && !a->d[i]) {
		i++;
	}
	st64 trailing_zeros = (st64)i * MP_LIMB_BITS + (st64)rz_bits_trailing_zeros(a->d[i]);
	return (st64)n * MP_LIMB_BITS - trailing_zeros;
}

/** Exponent k of the lowest set bit of a nonzero a, so that a = m 2^k with an odd integer m. */
RZ_IPI st64 rz_mp_low_exp(const MpFloat *a) {
	return a->exp - rz_mp_odd_bits(a);
}

/** Whether a is an integer; zero is one. */
RZ_IPI bool rz_mp_is_integer(const MpFloat *a) {
	return a->zero || rz_mp_low_exp(a) >= 0;
}

/** r = a rounded to an integer in the given mode. r needs enough precision for the result. */
RZ_IPI int rz_mp_round_int(MpFloat *r, const MpFloat *a, RzFloatRMode rnd) {
	if (rz_mp_is_integer(a)) {
		return rz_mp_set(r, a, rnd);
	}
	if (a->exp <= 0) {
		/* |a| < 1 rounds to 0 or to +-1: the round bit is the digit 1/2 */
		bool sign = a->sign;
		bool round = !a->exp;
		bool sticky = !round || rz_mp_odd_bits(a) > 1;
		bool inc = mp_round_up(rnd, sign, false, round, sticky);
		rz_mp_set_si(r, inc ? 1 : 0, RZ_FLOAT_RMODE_RNE);
		r->sign = sign;
		return (inc != sign) ? 1 : -1;
	}
	/* the a->exp bits above the binary point are the integer part */
	MpFloat t;
	rz_mp_init(&t, (ut32)a->exp);
	int ternary = rz_mp_set(&t, a, rnd);
	rz_mp_set(r, &t, RZ_FLOAT_RMODE_RNE);
	return ternary;
}

/** r = c^j exactly, or false when a power on the way has more than MP_MAX_PREC bits. */
RZ_IPI bool rz_mp_pow_exact(MpFloat *r, const MpFloat *c, ut64 j) {
	MpFloat b, acc;
	rz_mp_init(&b, MP_MAX_PREC);
	rz_mp_init(&acc, MP_MAX_PREC);
	rz_mp_set(&b, c, RZ_FLOAT_RMODE_RNE);
	rz_mp_set_si(&acc, 1, RZ_FLOAT_RMODE_RNE);
	for (; j; j >>= 1) {
		if ((j & 1) && rz_mp_mul(&acc, &acc, &b, RZ_FLOAT_RMODE_RNE)) {
			return false;
		}
		if (j > 1 && rz_mp_mul(&b, &b, &b, RZ_FLOAT_RMODE_RNE)) {
			return false;
		}
	}
	*r = acc;
	return true;
}

/** Integer value of a (truncated), for |a| < 2^MP_GET_SI_BITS. */
RZ_IPI st64 rz_mp_get_si(const MpFloat *a) {
	rz_return_val_if_fail(a->exp <= MP_GET_SI_BITS, 0);
	if (a->exp <= 0) {
		/* zero or |a| < 1 */
		return 0;
	}
	/* the integer part is the top a->exp bits of the significand */
	MpFloat t;
	rz_mp_init(&t, MP_SI_PREC);
	rz_mp_set(&t, a, RZ_FLOAT_RMODE_RTZ);
	ut64 v = (((ut64)t.d[1] << MP_LIMB_BITS) | t.d[0]) >> (MP_SI_PREC - a->exp);
	return a->sign ? -(st64)v : (st64)v;
}

static void mp_const_from_table(MpFloat *r, const ut8 *table, st64 exp) {
	MpLimb buf[MP_MAX_LIMBS + 2];
	ut32 n = mp_nlimbs(r->prec) + 2;
	rz_return_if_fail((ut64)n * MP_LIMB_BITS <= MP_CONST_BITS);
	for (ut32 i = 0; i < n; i++) {
		buf[i] = rz_read_be32(table + sizeof(MpLimb) * (n - 1 - i));
	}
	/* the constants are irrational: the truncated tail is nonzero */
	mp_round_buf(r, false, exp, buf, n, true, RZ_FLOAT_RMODE_RNE);
}

/** r = pi rounded to nearest, for a precision of at most MP_MAX_PREC bits; never exact. */
RZ_IPI void rz_mp_const_pi(MpFloat *r) {
	mp_const_from_table(r, mp_const_pi_bits, MP_CONST_PI_EXP);
}

/** r = ln 2, like rz_mp_const_pi. */
RZ_IPI void rz_mp_const_ln2(MpFloat *r) {
	mp_const_from_table(r, mp_const_ln2_bits, MP_CONST_LN2_EXP);
}

/** r = ln 10, like rz_mp_const_pi. */
RZ_IPI void rz_mp_const_ln10(MpFloat *r) {
	mp_const_from_table(r, mp_const_ln10_bits, MP_CONST_LN10_EXP);
}

/**
 * Copy bits [first_bit, first_bit + 32 nlimbs) of floor(2/pi * 2^N), counted
 * from its most significant bit (bit 0 is the 2^-1 digit of 2/pi), into out,
 * most significant first in the usual little-endian limb order. Bits before
 * the binary point (negative positions) are zero.
 */
RZ_IPI bool rz_mp_two_over_pi_window(MpLimb *out, ut32 nlimbs, st64 first_bit) {
	ut64 total = (ut64)nlimbs * MP_LIMB_BITS;
	rz_return_val_if_fail(first_bit + (st64)total <= MP_TWO_OVER_PI_BITS, false);
	mpn_zero(out, nlimbs);
	for (ut64 i = 0; i < total; i++) {
		st64 pos = first_bit + (st64)i;
		if (pos < 0) {
			continue;
		}
		bool bit = (mp_two_over_pi_bits[pos / 8] >> (7 - pos % 8)) & 1;
		if (bit) {
			ut64 dst = total - 1 - i;
			out[dst / MP_LIMB_BITS] |= 1u << (dst % MP_LIMB_BITS);
		}
	}
	return true;
}

/**
 * \name Conversion from and to RzFloat
 * \{
 */

/** Significand precision of a binary format, counting the leading bit. */
RZ_IPI ut32 rz_mp_format_prec(RzFloatFormat format) {
	ut32 man = rz_float_get_format_info(format, RZ_FLOAT_INFO_MAN_LEN);
	return format == RZ_FLOAT_IEEE754_BIN_80 ? man : man + 1;
}

/** r = f exactly. f must be finite and r->prec at least the precision of its format. */
RZ_IPI void rz_mp_set_float(MpFloat *r, const RzFloat *f) {
	RzFloatFormat format = f->r;
	ut32 exp_len = rz_float_get_format_info(format, RZ_FLOAT_INFO_EXP_LEN);
	ut32 man_len = rz_float_get_format_info(format, RZ_FLOAT_INFO_MAN_LEN);
	st64 bias = rz_float_get_format_info(format, RZ_FLOAT_INFO_BIAS);
	ut32 p = rz_mp_format_prec(format);
	ut64 e = 0;
	for (ut32 i = 0; i < exp_len; i++) {
		e |= (ut64)rz_bv_get(f->s, man_len + i) << i;
	}
	rz_return_if_fail(r->prec >= p && e < (1ull << exp_len) - 1);
	/* integer significand: the stored bits and the hidden bit of a normal number */
	MpLimb sig[FLOAT_SIG_LIMBS] = { 0 };
	for (ut32 i = 0; i < man_len; i++) {
		if (rz_bv_get(f->s, i)) {
			sig[i / MP_LIMB_BITS] |= (MpLimb)1 << (i % MP_LIMB_BITS);
		}
	}
	if (e && p > man_len) {
		sig[man_len / MP_LIMB_BITS] |= (MpLimb)1 << (man_len % MP_LIMB_BITS);
	}
	/* f = sig * 2^(max(e, 1) - bias - (p - 1)) */
	st64 scale = (st64)RZ_MAX(e, 1) - bias - (st64)(p - 1);
	bool sign = rz_bv_get(f->s, man_len + exp_len);
	mp_round_buf(r, sign, scale + FLOAT_SIG_LIMBS * MP_LIMB_BITS, sig, FLOAT_SIG_LIMBS, false, RZ_FLOAT_RMODE_RNE);
}

/* The result of an overflow: an infinity, or the largest finite number when
 * the rounding mode points from the infinity towards zero. */
static RzFloat *float_overflow(RzFloatFormat format, bool sign, RzFloatRMode rnd) {
	RzFloat *ret = rz_float_new_inf(format, sign);
	if (!ret) {
		return NULL;
	}
	bool to_inf = rnd == RZ_FLOAT_RMODE_RNE || rnd == RZ_FLOAT_RMODE_RNA ||
		(!sign && rnd == RZ_FLOAT_RMODE_RTP) || (sign && rnd == RZ_FLOAT_RMODE_RTN);
	if (!to_inf) {
		/* every significand bit set and the exponent just below that of infinity */
		ut32 man_len = rz_float_get_format_info(format, RZ_FLOAT_INFO_MAN_LEN);
		rz_bv_set_range(ret->s, 0, man_len - 1, true);
		rz_bv_set(ret->s, man_len, false);
	}
	ret->exception = RZ_FLOAT_E_OVERFLOW | RZ_FLOAT_E_INEXACT;
	return ret;
}

/**
 * Round x to \p format in mode \p rnd, with the exponent range of the format
 * (gradual underflow, overflow to infinity or the largest finite value).
 * Sets the inexact, overflow and underflow exceptions; underflow means tiny
 * and inexact, with tininess detected after rounding. That is the mode of
 * the SoftFloat operations of RzFloat and nothing in Rizin changes it, so
 * the other mode is refused.
 */
RZ_IPI RZ_OWN RzFloat *rz_mp_get_float(const MpFloat *x, RzFloatFormat format, RzFloatRMode rnd) {
	rz_return_val_if_fail(softfloat_detectTininess == softfloat_tininess_afterRounding, NULL);
	if (x->zero) {
		return rz_float_new_zero(format, x->sign);
	}
	ut32 exp_len = rz_float_get_format_info(format, RZ_FLOAT_INFO_EXP_LEN);
	ut32 man_len = rz_float_get_format_info(format, RZ_FLOAT_INFO_MAN_LEN);
	st64 bias = rz_float_get_format_info(format, RZ_FLOAT_INFO_BIAS);
	st64 p = rz_mp_format_prec(format);
	/* the smallest normal number is 2^emin, the largest finite one is below 2^(bias + 1) */
	st64 emin = 1 - bias;
	/* Round to a multiple of the target ulp 2^q: x * 2^-q to an integer. */
	st64 q = RZ_MAX(x->exp, emin + 1) - p;
	MpFloat t;
	MpFloat s = *x;
	rz_mp_init(&t, FLOAT_SIG_LIMBS * MP_LIMB_BITS);
	rz_mp_mul_2si(&s, -q);
	int ternary = rz_mp_round_int(&t, &s, rnd);
	rz_mp_mul_2si(&t, q);
	if (t.exp - 1 > bias) {
		return float_overflow(format, x->sign, rnd);
	}
	RzFloat *ret = rz_float_new(format);
	if (!ret) {
		return NULL;
	}
	rz_bv_set(ret->s, man_len + exp_len, x->sign);
	if (!t.zero) {
		/* |t| = sig * 2^q with an integer sig of at most p bits (q again from t,
		 * which a carry may have moved up). A normal number stores its exponent
		 * and, except in binary80, drops bit p - 1 of sig, the hidden bit. */
		bool normal = t.exp > emin;
		st64 sig_bits = t.exp - (RZ_MAX(t.exp, emin + 1) - p);
		ut64 low = (ut64)mp_nlimbs(t.prec) * MP_LIMB_BITS - sig_bits;
		for (ut32 i = 0; i < man_len && i < sig_bits; i++) {
			ut64 pos = low + i;
			rz_bv_set(ret->s, i, (t.d[pos / MP_LIMB_BITS] >> (pos % MP_LIMB_BITS)) & 1);
		}
		ut64 biased = normal ? (ut64)(t.exp - 1 + bias) : 0;
		for (ut32 i = 0; i < exp_len; i++) {
			rz_bv_set(ret->s, man_len + i, (biased >> i) & 1);
		}
	}
	if (ternary) {
		/* tiny: below 2^emin when rounded to p bits with an unbounded exponent */
		MpFloat u;
		rz_mp_init(&u, (ut32)p);
		rz_mp_set(&u, x, rnd);
		ret->exception = RZ_FLOAT_E_INEXACT | (u.exp - 1 < emin ? RZ_FLOAT_E_UNDERFLOW : 0);
	}
	return ret;
}

/** \} */
