// SPDX-FileCopyrightText: 2027 Vaibhav Dawange <vaibhavdawange07@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include "cityhash.h"
#include <rz_endian.h>
#include <rz_util/rz_assert.h>

typedef struct {
	ut64 first;
	ut64 second;
} CityUint128;

static const ut64 k0 = 0xc3a5c85c97cb3127ULL;
static const ut64 k1 = 0xb492b66fbe98f273ULL;
static const ut64 k2 = 0x9ae16a3b2f90404fULL;

static inline ut64 fetch64(const ut8 *p) {
	return rz_read_le64(p);
}

static inline ut32 fetch32(const ut8 *p) {
	return rz_read_le32(p);
}

static inline ut64 rotate64(ut64 val, int shift) {
	return (shift == 0) ? val : (val >> shift) | (val << (64 - shift));
}

static inline ut64 shift_mix(ut64 val) {
	return val ^ (val >> 47);
}

static ut64 hash_len_16(ut64 u, ut64 v, ut64 mul) {
	ut64 a = (u ^ v) * mul;
	a ^= (a >> 47);

	ut64 b = (v ^ a) * mul;
	b ^= (b >> 47);
	b *= mul;

	return b;
}

static ut64 hash_len_0_to_16(const ut8 *s, size_t len) {
	if (len >= 8) {
		ut64 mul = k2 + len * 2;
		ut64 a = fetch64(s) + k2;
		ut64 b = fetch64(s + len - 8);
		ut64 c = rotate64(b, 37) * mul + a;
		ut64 d = (rotate64(a, 25) + b) * mul;

		return hash_len_16(c, d, mul);
	} else if (len >= 4) {
		ut64 mul = k2 + len * 2;
		ut64 a = fetch32(s);

		return hash_len_16(len + (a << 3), fetch32(s + len - 4), mul);
	} else if (len > 0) {
		ut8 a = s[0];
		ut8 b = s[len >> 1];
		ut8 c = s[len - 1];

		ut32 x = (ut32)a + ((ut32)b << 8);
		ut32 y = (ut32)len + ((ut32)c << 2);

		return shift_mix((x * k2) ^ (y * k0)) * k2;
	} else {
		return k2;
	}
}

static ut64 hash_len_17_to_32(const ut8 *s, size_t len) {
	ut64 mul = k2 + len * 2;
	ut64 a = fetch64(s) * k1;
	ut64 b = fetch64(s + 8);
	ut64 c = fetch64(s + len - 8) * mul;
	ut64 d = fetch64(s + len - 16) * k2;

	return hash_len_16(rotate64(a + b, 43) + rotate64(c, 30) + d,
		a + rotate64(b + k2, 18) + c,
		mul);
}

static ut64 hash_len_33_to_64(const ut8 *s, size_t len) {
	ut64 mul = k2 + len * 2;
	ut64 a = fetch64(s) * k2;
	ut64 b = fetch64(s + 8);
	ut64 c = fetch64(s + len - 24);
	ut64 d = fetch64(s + len - 32);
	ut64 e = fetch64(s + 16) * k2;
	ut64 f = fetch64(s + 24) * 9;
	ut64 g = fetch64(s + len - 8);
	ut64 h = fetch64(s + len - 16) * mul;
	ut64 u = rotate64(a + g, 43) + (rotate64(b, 30) + c) * 9;
	ut64 v = ((a + g) ^ d) + f + 1;
	ut64 w = rz_swap_ut64((u + v) * mul) + h;
	ut64 x = rotate64(e + f, 42) + c;
	ut64 y = (rz_swap_ut64((v + w) * mul) + g) * mul;
	ut64 z = e + f + c;
	a = rz_swap_ut64((x + z) * mul + y) + b;
	b = shift_mix((z + a) * mul + d + h) * mul;
	return b + x;
}

static CityUint128 weak_hash_len_32_with_seeds_words(
	ut64 w, ut64 x, ut64 y, ut64 z, ut64 a, ut64 b) {
	a += w;
	b = rotate64(b + a + z, 21);
	ut64 c = a;
	a += x;
	a += y;
	b += rotate64(a, 44);
	CityUint128 res = { a + z, b + c };
	return res;
}

static CityUint128 weak_hash_len_32_with_seeds(
	const ut8 *s, ut64 a, ut64 b) {
	return weak_hash_len_32_with_seeds_words(
		fetch64(s),
		fetch64(s + 8),
		fetch64(s + 16),
		fetch64(s + 24),
		a,
		b);
}

static ut64 hash_len_16_default(ut64 u, ut64 v) {
	return hash_len_16(u, v, 0x9ddfea08eb382d69ULL);
}

/**
 * \brief Compute the 64-bit CityHash digest of a byte buffer.
 * \param s Input byte buffer. Must not be NULL.
 * \param len Number of bytes in \p s.
 * \return 64-bit CityHash64 digest.
 */

RZ_IPI ut64 rz_cityhash64(RZ_NONNULL const ut8 *s, size_t len) {
	rz_return_val_if_fail(s, 0);

	if (len <= 32) {
		if (len <= 16) {
			return hash_len_0_to_16(s, len);
		}
		return hash_len_17_to_32(s, len);
	} else if (len <= 64) {
		return hash_len_33_to_64(s, len);
	}

	ut64 x = fetch64(s + len - 40);
	ut64 y = fetch64(s + len - 16) + fetch64(s + len - 56);
	ut64 z = hash_len_16_default(fetch64(s + len - 48) + len, fetch64(s + len - 24));

	CityUint128 v = weak_hash_len_32_with_seeds(s + len - 64, len, z);
	CityUint128 w = weak_hash_len_32_with_seeds(s + len - 32, y + k1, x);
	x = x * k1 + fetch64(s);

	len = (len - 1) & ~(size_t)63;
	do {
		x = rotate64(x + y + v.first + fetch64(s + 8), 37) * k1;
		y = rotate64(y + v.second + fetch64(s + 48), 42) * k1;
		x ^= w.second;
		y += v.first + fetch64(s + 40);
		z = rotate64(z + w.first, 33) * k1;
		v = weak_hash_len_32_with_seeds(s, v.second * k1, x + w.first);
		w = weak_hash_len_32_with_seeds(s + 32, z + w.second, y + fetch64(s + 16));
		ut64 tmp = z;
		z = x;
		x = tmp;
		s += 64;
		len -= 64;
	} while (len != 0);

	return hash_len_16_default(
		hash_len_16_default(v.first, w.first) + shift_mix(y) * k1 + z,
		hash_len_16_default(v.second, w.second) + x);
}