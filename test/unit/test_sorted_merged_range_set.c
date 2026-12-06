// SPDX-FileCopyrightText: 2026 مصطفي محمود كمال الدين <48567303+moste00@users.noreply.github.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include <rz_sorted_merged_range_set.h>
#include "minunit.h"

static bool set_init(RzSortedMergedRangeSet *set, const RzInterval *itvs, size_t n) {
	RzVector *v = rz_vector_new(sizeof(RzInterval), NULL, NULL);
	for (size_t i = 0; i < n; i++) {
		rz_vector_push(v, (void *)&itvs[i]);
	}
	return rz_sorted_merged_range_set_init(set, v);
}

#define SET_INIT(set, ...) \
	do { \
		RzInterval itvs__[] = { __VA_ARGS__ }; \
		mu_assert_true(set_init(set, itvs__, RZ_ARRAY_SIZE(itvs__)), "init"); \
	} while (0)

#define assert_empty(set) \
	do { \
		mu_assert_false(rz_sorted_merged_range_set_contains(set, 0, 1), "empty set does not contain 0"); \
		mu_assert_false(rz_sorted_merged_range_set_contains(set, UT64_MAX, 1), "empty set does not contain UT64_MAX"); \
		mu_assert_true(rz_sorted_merged_range_set_disjoint(set, 0, UT64_MAX), "empty set is disjoint from [0, UT64_MAX)"); \
		mu_assert_true(rz_sorted_merged_range_set_disjoint(set, UT64_MAX, 1), "empty set is disjoint from UT64_MAX"); \
	} while (0)

#define assert_full_space(set) \
	do { \
		mu_assert_true(rz_sorted_merged_range_set_contains(set, 0, 1), "full space contains 0"); \
		mu_assert_true(rz_sorted_merged_range_set_contains(set, UT64_MAX, 1), "full space contains UT64_MAX"); \
		mu_assert_true(rz_sorted_merged_range_set_contains(set, 0, UT64_MAX), "full space contains [0, UT64_MAX)"); \
		mu_assert_true(rz_sorted_merged_range_set_contains(set, 1, UT64_MAX), "full space contains [1, 2^64)"); \
		mu_assert_true(rz_sorted_merged_range_set_contains(set, 0x1234, 0x10), "full space contains a load in the middle"); \
		mu_assert_false(rz_sorted_merged_range_set_disjoint(set, 0, 1), "full space is not disjoint from 0"); \
		mu_assert_false(rz_sorted_merged_range_set_disjoint(set, UT64_MAX, 1), "full space is not disjoint from UT64_MAX"); \
		mu_assert_false(rz_sorted_merged_range_set_disjoint(set, 0x1234, 0x10), "full space is not disjoint from a load in the middle"); \
	} while (0)

bool test_empty(void) {
	RzSortedMergedRangeSet set;
	mu_assert_true(set_init(&set, NULL, 0), "init with no ranges");
	assert_empty(&set);
	rz_sorted_merged_range_set_fini(&set);

	SET_INIT(&set, { 5, 0 }, { 0, 0 }, { UT64_MAX, 0 });
	assert_empty(&set);
	rz_sorted_merged_range_set_fini(&set);
	mu_end;
}

bool test_merge(void) {
	RzSortedMergedRangeSet set;

	// unsorted and overlapping: [0, 15) and [20, 30)
	SET_INIT(&set, { 20, 10 }, { 0, 10 }, { 5, 10 });
	mu_assert_true(rz_sorted_merged_range_set_contains(&set, 0, 15), "overlapping ranges merged");
	mu_assert_true(rz_sorted_merged_range_set_contains(&set, 14, 1), "last byte of the merged range");
	mu_assert_false(rz_sorted_merged_range_set_contains(&set, 0, 16), "one byte past the merged range");
	mu_assert_false(rz_sorted_merged_range_set_contains(&set, 15, 1), "first byte of the gap");
	mu_assert_true(rz_sorted_merged_range_set_disjoint(&set, 15, 5), "the whole gap");
	mu_assert_false(rz_sorted_merged_range_set_disjoint(&set, 15, 6), "the gap and the next range");
	mu_assert_true(rz_sorted_merged_range_set_contains(&set, 20, 10), "the second range");
	mu_assert_false(rz_sorted_merged_range_set_contains(&set, 20, 11), "one byte past the second range");
	rz_sorted_merged_range_set_fini(&set);

	// touching
	SET_INIT(&set, { 10, 10 }, { 0, 10 });
	mu_assert_true(rz_sorted_merged_range_set_contains(&set, 0, 20), "touching ranges merged");
	rz_sorted_merged_range_set_fini(&set);

	// separated by one byte
	SET_INIT(&set, { 0, 10 }, { 11, 10 });
	mu_assert_false(rz_sorted_merged_range_set_contains(&set, 0, 21), "ranges separated by a byte not merged");
	mu_assert_false(rz_sorted_merged_range_set_contains(&set, 10, 1), "the separating byte");
	mu_assert_true(rz_sorted_merged_range_set_disjoint(&set, 10, 1), "the separating byte");
	mu_assert_false(rz_sorted_merged_range_set_disjoint(&set, 9, 2), "the separating byte and the byte before");
	mu_assert_false(rz_sorted_merged_range_set_disjoint(&set, 10, 2), "the separating byte and the byte after");
	rz_sorted_merged_range_set_fini(&set);

	// nested
	SET_INIT(&set, { 10, 5 }, { 0, 100 }, { 0, 1 });
	mu_assert_true(rz_sorted_merged_range_set_contains(&set, 0, 100), "nested ranges absorbed");
	mu_assert_false(rz_sorted_merged_range_set_contains(&set, 100, 1), "one byte past the outer range");
	rz_sorted_merged_range_set_fini(&set);
	mu_end;
}

bool test_queries(void) {
	RzSortedMergedRangeSet set;
	// [10, 20) and [30, 40)
	SET_INIT(&set, { 10, 10 }, { 30, 10 });

	mu_assert_false(rz_sorted_merged_range_set_contains(&set, 5, 10), "load starting before the first range");
	mu_assert_true(rz_sorted_merged_range_set_disjoint(&set, 0, 10), "load ending right before the first range");
	mu_assert_false(rz_sorted_merged_range_set_disjoint(&set, 5, 6), "load starting before the first range and ending in it");

	mu_assert_true(rz_sorted_merged_range_set_contains(&set, 10, 10), "exactly the first range");
	mu_assert_true(rz_sorted_merged_range_set_contains(&set, 19, 1), "last byte of the first range");
	mu_assert_false(rz_sorted_merged_range_set_contains(&set, 19, 2), "load one byte past the first range");

	mu_assert_false(rz_sorted_merged_range_set_contains(&set, 15, 20), "load across the gap");
	mu_assert_false(rz_sorted_merged_range_set_disjoint(&set, 15, 20), "load across the gap");
	mu_assert_true(rz_sorted_merged_range_set_disjoint(&set, 20, 10), "exactly the gap");
	mu_assert_false(rz_sorted_merged_range_set_disjoint(&set, 19, 1), "byte before the gap");
	mu_assert_false(rz_sorted_merged_range_set_disjoint(&set, 29, 2), "last byte of the gap and the next range");

	mu_assert_true(rz_sorted_merged_range_set_contains(&set, 39, 1), "last byte of the last range");
	mu_assert_true(rz_sorted_merged_range_set_disjoint(&set, 40, UT64_MAX - 39), "everything after the last range");
	mu_assert_false(rz_sorted_merged_range_set_disjoint(&set, 39, UT64_MAX - 38), "last byte of the last range and everything after");
	rz_sorted_merged_range_set_fini(&set);
	mu_end;
}

bool test_upper_edge(void) {
	RzSortedMergedRangeSet set;

	// ending exactly at 2^64
	SET_INIT(&set, { UT64_MAX - 1, 2 });
	mu_assert_true(rz_sorted_merged_range_set_contains(&set, UT64_MAX, 1), "UT64_MAX");
	mu_assert_true(rz_sorted_merged_range_set_contains(&set, UT64_MAX - 1, 2), "the whole range");
	mu_assert_false(rz_sorted_merged_range_set_contains(&set, UT64_MAX - 2, 1), "byte before the range");
	mu_assert_true(rz_sorted_merged_range_set_disjoint(&set, 0, UT64_MAX - 1), "everything before the range");
	rz_sorted_merged_range_set_fini(&set);

	// gap right before the last byte
	SET_INIT(&set, { UT64_MAX, 1 }, { UT64_MAX - 5, 3 });
	mu_assert_false(rz_sorted_merged_range_set_contains(&set, UT64_MAX - 2, 1), "first byte of the gap");
	mu_assert_true(rz_sorted_merged_range_set_disjoint(&set, UT64_MAX - 2, 2), "the whole gap");
	mu_assert_false(rz_sorted_merged_range_set_disjoint(&set, UT64_MAX - 2, 3), "the gap and UT64_MAX");
	mu_assert_true(rz_sorted_merged_range_set_contains(&set, UT64_MAX, 1), "UT64_MAX");
	rz_sorted_merged_range_set_fini(&set);

	// absorbing into a range ending at 2^64
	SET_INIT(&set, { UT64_MAX - 5, 2 }, { UT64_MAX - 9, 10 }, { UT64_MAX, 1 });
	mu_assert_true(rz_sorted_merged_range_set_contains(&set, UT64_MAX - 9, 10), "the outer range");
	mu_assert_false(rz_sorted_merged_range_set_contains(&set, UT64_MAX - 10, 1), "byte before the outer range");
	rz_sorted_merged_range_set_fini(&set);

	// extending past 2^64
	RzInterval past[] = { { 0, 10 }, { UT64_MAX, 2 } };
	mu_assert_false(set_init(&set, past, RZ_ARRAY_SIZE(past)), "range extending past 2^64 rejected");
	assert_empty(&set);
	rz_sorted_merged_range_set_fini(&set);
	mu_end;
}

bool test_full_space(void) {
	RzSortedMergedRangeSet set;

	// split at the last byte
	SET_INIT(&set, { UT64_MAX, 1 }, { 0, UT64_MAX });
	assert_full_space(&set);
	rz_sorted_merged_range_set_fini(&set);

	// split at the first byte
	SET_INIT(&set, { 1, UT64_MAX }, { 0, 1 });
	assert_full_space(&set);
	rz_sorted_merged_range_set_fini(&set);

	// merged in multiple steps
	const ut64 quarter = 1ULL << 62;
	SET_INIT(&set, { 2 * quarter, quarter }, { 0, quarter }, { 3 * quarter, quarter }, { quarter, quarter });
	assert_full_space(&set);
	rz_sorted_merged_range_set_fini(&set);

	// ranges after the full space is reached are absorbed
	SET_INIT(&set, { 0, UT64_MAX }, { UT64_MAX, 1 }, { 5, 10 }, { UT64_MAX, 1 }, { UT64_MAX - 3, 4 });
	assert_full_space(&set);
	rz_sorted_merged_range_set_fini(&set);
	mu_end;
}

/*
 * Reference model used by the tests below: an obviously correct, order-independent
 * interpretation of the raw input ranges (no sorting, no merging).
 */

#define TOP_END(x) ((ut64)0 - (x)) ///< size of the range [x, 2^64)
#define HALF       (1ULL << 63)

static bool model_has(const RzInterval *itvs, size_t n, ut64 x) {
	for (size_t i = 0; i < n; i++) {
		if (itvs[i].size && x >= itvs[i].addr && x - itvs[i].addr < itvs[i].size) {
			return true;
		}
	}
	return false;
}

/// smallest covered byte >= x
static bool model_next_covered(const RzInterval *itvs, size_t n, ut64 x, ut64 *out) {
	bool found = false;
	ut64 best = 0;
	for (size_t i = 0; i < n; i++) {
		ut64 c;
		if (!itvs[i].size) {
			continue;
		}
		if (x >= itvs[i].addr && x - itvs[i].addr < itvs[i].size) {
			c = x;
		} else if (itvs[i].addr > x) {
			c = itvs[i].addr;
		} else {
			continue;
		}
		if (!found || c < best) {
			best = c;
			found = true;
		}
	}
	*out = best;
	return found;
}

/// smallest uncovered byte >= x, false if all of [x, 2^64) is covered
static bool model_next_uncovered(const RzInterval *itvs, size_t n, ut64 x, ut64 *out) {
	ut64 y = x;
	while (true) {
		bool in = false;
		bool to_top = false;
		ut64 far = 0;
		for (size_t i = 0; i < n; i++) {
			if (!itvs[i].size || y < itvs[i].addr || y - itvs[i].addr >= itvs[i].size) {
				continue;
			}
			in = true;
			ut64 left = itvs[i].size - (y - itvs[i].addr); // bytes in [y, end of range), >= 1
			if (left - 1 == UT64_MAX - y) {
				to_top = true;
			} else if (y + left > far) {
				far = y + left;
			}
		}
		if (!in) {
			*out = y;
			return true;
		}
		if (to_top) {
			return false;
		}
		y = far;
	}
}

static bool model_contains(const RzInterval *itvs, size_t n, ut64 addr, ut64 size) {
	ut64 u;
	return !model_next_uncovered(itvs, n, addr, &u) || u > addr + size - 1;
}

static bool model_disjoint(const RzInterval *itvs, size_t n, ut64 addr, ut64 size) {
	ut64 c;
	return !model_next_covered(itvs, n, addr, &c) || c > addr + size - 1;
}

static bool check_query(const RzSortedMergedRangeSet *set, const RzInterval *itvs, size_t n, ut64 addr, ut64 size) {
	char msg[256];
	bool exp = model_contains(itvs, n, addr, size);
	if (rz_sorted_merged_range_set_contains(set, addr, size) != exp) {
		snprintf(msg, sizeof(msg), "contains(0x%" PFMT64x ", 0x%" PFMT64x ") should be %s", addr, size, exp ? "true" : "false");
		mu_fail(msg);
	}
	exp = model_disjoint(itvs, n, addr, size);
	if (rz_sorted_merged_range_set_disjoint(set, addr, size) != exp) {
		snprintf(msg, sizeof(msg), "disjoint(0x%" PFMT64x ", 0x%" PFMT64x ") should be %s", addr, size, exp ? "true" : "false");
		mu_fail(msg);
	}
	return true;
}

static int cmp_ut64(const void *a, const void *b) {
	ut64 x = *(const ut64 *)a, y = *(const ut64 *)b;
	return RZ_NUM_CMP(x, y);
}

#define MAX_PROBES 512

/// Interesting addresses: the edges of the address space and every range boundary +-1.
static size_t collect_probes(const RzInterval *itvs, size_t n, const ut64 *extra, size_t n_extra, ut64 *probes) {
	size_t np = 0;
	const ut64 base[] = { 0, 1, 2, HALF - 1, HALF, HALF + 1, UT64_MAX - 2, UT64_MAX - 1, UT64_MAX };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(base) && np < MAX_PROBES; i++) {
		probes[np++] = base[i];
	}
	for (size_t i = 0; i < n_extra && np < MAX_PROBES; i++) {
		probes[np++] = extra[i];
	}
	for (size_t i = 0; i < n && np + 6 <= MAX_PROBES; i++) {
		ut64 s = itvs[i].addr, e = itvs[i].addr + itvs[i].size;
		probes[np++] = s - 1;
		probes[np++] = s;
		probes[np++] = s + 1;
		probes[np++] = e - 2;
		probes[np++] = e - 1;
		probes[np++] = e;
	}
	qsort(probes, np, sizeof(ut64), cmp_ut64);
	size_t u = 0;
	for (size_t i = 0; i < np; i++) {
		if (!u || probes[u - 1] != probes[i]) {
			probes[u++] = probes[i];
		}
	}
	return u;
}

/// Every load [p, q] between two probes p <= q, compared with the model.
static bool check_probes(const RzSortedMergedRangeSet *set, const RzInterval *itvs, size_t n, const ut64 *probes, size_t np) {
	for (size_t i = 0; i < np; i++) {
		for (size_t j = i; j < np; j++) {
			ut64 size = probes[j] - probes[i] + 1;
			if (!size) {
				continue; // [0, 2^64) is not expressible as a load
			}
			if (!check_query(set, itvs, n, probes[i], size)) {
				return false;
			}
		}
	}
	return true;
}

/// Builds the set from itvs (in the given order) and compares it with the model.
static bool check_set_extra(const RzInterval *itvs, size_t n, const ut64 *extra, size_t n_extra) {
	RzSortedMergedRangeSet set;
	ut64 probes[MAX_PROBES];
	mu_assert_true(set_init(&set, itvs, n), "init");
	size_t np = collect_probes(itvs, n, extra, n_extra, probes);
	bool ok = check_probes(&set, itvs, n, probes, np);
	rz_sorted_merged_range_set_fini(&set);
	return ok;
}

static bool check_set(const RzInterval *itvs, size_t n) {
	return check_set_extra(itvs, n, NULL, 0);
}

/// init must fail and leave a usable empty set
static bool check_set_fails(const RzInterval *itvs, size_t n) {
	RzSortedMergedRangeSet set;
	ut64 probes[MAX_PROBES];
	mu_assert_false(set_init(&set, itvs, n), "init must reject a range past 2^64");
	size_t np = collect_probes(itvs, n, NULL, 0, probes);
	bool ok = check_probes(&set, NULL, 0, probes, np);
	rz_sorted_merged_range_set_fini(&set);
	return ok;
}

#define CHECK_SET(...) \
	do { \
		RzInterval itvs__[] = { __VA_ARGS__ }; \
		mu_assert_true(check_set(itvs__, RZ_ARRAY_SIZE(itvs__)), #__VA_ARGS__); \
	} while (0)

#define CHECK_SET_FAILS(...) \
	do { \
		RzInterval itvs__[] = { __VA_ARGS__ }; \
		mu_assert_true(check_set_fails(itvs__, RZ_ARRAY_SIZE(itvs__)), #__VA_ARGS__); \
	} while (0)

/// all n! orders for n <= 5, otherwise reversals and rotations
static bool check_all_orders(const RzInterval *itvs, size_t n) {
	RzInterval perm[16];
	if (n > RZ_ARRAY_SIZE(perm)) {
		return false;
	}
	if (n <= 5) {
		size_t idx[5] = { 0, 1, 2, 3, 4 };
		size_t total = 1;
		for (size_t i = 2; i <= n; i++) {
			total *= i;
		}
		for (size_t k = 0; k < total; k++) {
			// k-th permutation via the factorial number system
			size_t pool[5] = { 0, 1, 2, 3, 4 }, rest = n, kk = k;
			for (size_t i = 0; i < n; i++) {
				size_t f = 1;
				for (size_t j = 2; j < rest; j++) {
					f *= j;
				}
				size_t pick = kk / f;
				kk %= f;
				idx[i] = pool[pick];
				memmove(pool + pick, pool + pick + 1, (rest - pick - 1) * sizeof(size_t));
				rest--;
			}
			for (size_t i = 0; i < n; i++) {
				perm[i] = itvs[idx[i]];
			}
			if (!check_set(perm, n)) {
				return false;
			}
		}
		return true;
	}
	for (size_t r = 0; r < n; r++) {
		for (size_t i = 0; i < n; i++) {
			perm[i] = itvs[(i + r) % n];
		}
		if (!check_set(perm, n)) {
			return false;
		}
		for (size_t i = 0; i < n; i++) {
			perm[i] = itvs[(n - 1 - i + r) % n];
		}
		if (!check_set(perm, n)) {
			return false;
		}
	}
	return true;
}

#define CHECK_ALL_ORDERS(...) \
	do { \
		RzInterval itvs__[] = { __VA_ARGS__ }; \
		mu_assert_true(check_all_orders(itvs__, RZ_ARRAY_SIZE(itvs__)), #__VA_ARGS__); \
	} while (0)

bool test_zero_size_mixed(void) {
	RzSortedMergedRangeSet set;

	// {0, 0} must not turn into anything ending at UT64_MAX
	SET_INIT(&set, { 0, 0 }, { 5, 1 });
	mu_assert_true(rz_sorted_merged_range_set_contains(&set, 5, 1), "5");
	mu_assert_false(rz_sorted_merged_range_set_contains(&set, 0, 1), "0");
	mu_assert_false(rz_sorted_merged_range_set_contains(&set, UT64_MAX, 1), "UT64_MAX");
	mu_assert_true(rz_sorted_merged_range_set_disjoint(&set, 0, 5), "before 5");
	mu_assert_true(rz_sorted_merged_range_set_disjoint(&set, 6, UT64_MAX - 5), "after 5");
	rz_sorted_merged_range_set_fini(&set);

	// zero-size range sitting in a one-byte gap must not bridge it
	SET_INIT(&set, { 0, 10 }, { 10, 0 }, { 11, 5 });
	mu_assert_false(rz_sorted_merged_range_set_contains(&set, 10, 1), "the gap byte");
	mu_assert_true(rz_sorted_merged_range_set_disjoint(&set, 10, 1), "the gap byte");
	mu_assert_false(rz_sorted_merged_range_set_contains(&set, 0, 16), "across the gap");
	rz_sorted_merged_range_set_fini(&set);

	// zero-size range at UT64_MAX next to a range ending at UT64_MAX (not 2^64)
	SET_INIT(&set, { UT64_MAX, 0 }, { UT64_MAX - 5, 5 });
	mu_assert_true(rz_sorted_merged_range_set_contains(&set, UT64_MAX - 5, 5), "the range");
	mu_assert_false(rz_sorted_merged_range_set_contains(&set, UT64_MAX, 1), "UT64_MAX");
	mu_assert_true(rz_sorted_merged_range_set_disjoint(&set, UT64_MAX, 1), "UT64_MAX");
	rz_sorted_merged_range_set_fini(&set);

	CHECK_ALL_ORDERS({ 0, 0 }, { 5, 1 }, { UT64_MAX, 0 });
	CHECK_ALL_ORDERS({ 0, 10 }, { 10, 0 }, { 10, 10 }, { 20, 0 });
	CHECK_ALL_ORDERS({ 0, 0 }, { 1, UT64_MAX });
	CHECK_ALL_ORDERS({ HALF, 0 }, { HALF - 4, 4 }, { HALF + 1, 4 });
	CHECK_ALL_ORDERS({ UT64_MAX, 0 }, { UT64_MAX - 3, 3 }, { 0, 0 }, { 0, 1 });
	mu_end;
}

bool test_touching_and_gaps(void) {
	RzSortedMergedRangeSet set;

	SET_INIT(&set, { UT64_MAX, 1 }, { UT64_MAX - 1, 1 });
	mu_assert_true(rz_sorted_merged_range_set_contains(&set, UT64_MAX - 1, 2), "touching at the top");
	mu_assert_true(rz_sorted_merged_range_set_disjoint(&set, 0, UT64_MAX - 1), "everything below");
	rz_sorted_merged_range_set_fini(&set);

	SET_INIT(&set, { UT64_MAX - 2, 1 }, { UT64_MAX, 1 });
	mu_assert_false(rz_sorted_merged_range_set_contains(&set, UT64_MAX - 2, 3), "gap at the top");
	mu_assert_false(rz_sorted_merged_range_set_contains(&set, UT64_MAX - 1, 2), "gap and UT64_MAX");
	mu_assert_true(rz_sorted_merged_range_set_disjoint(&set, UT64_MAX - 1, 1), "the gap byte");
	rz_sorted_merged_range_set_fini(&set);

	// a range ending at 2^64 does not wrap around to touch a range starting at 0
	SET_INIT(&set, { 0, 10 }, { UT64_MAX - 9, 10 });
	mu_assert_true(rz_sorted_merged_range_set_contains(&set, 0, 10), "low range");
	mu_assert_true(rz_sorted_merged_range_set_contains(&set, UT64_MAX - 9, 10), "high range");
	mu_assert_false(rz_sorted_merged_range_set_contains(&set, 10, 1), "byte after the low range");
	mu_assert_true(rz_sorted_merged_range_set_disjoint(&set, 10, UT64_MAX - 19), "the whole middle");
	mu_assert_false(rz_sorted_merged_range_set_contains(&set, 0, UT64_MAX), "not the full space");
	mu_assert_false(rz_sorted_merged_range_set_contains(&set, 1, UT64_MAX), "not the full space");
	rz_sorted_merged_range_set_fini(&set);

	CHECK_ALL_ORDERS({ 0, 10 }, { 10, 10 });
	CHECK_ALL_ORDERS({ 0, 10 }, { 11, 10 });
	CHECK_ALL_ORDERS({ 0, 1 }, { 1, 1 }, { 3, 1 });
	CHECK_ALL_ORDERS({ HALF - 1, 1 }, { HALF, 1 }, { HALF + 2, 1 });
	CHECK_ALL_ORDERS({ UT64_MAX - 1, 1 }, { UT64_MAX, 1 }, { UT64_MAX - 3, 1 });
	CHECK_ALL_ORDERS({ 0, 10 }, { UT64_MAX - 9, 10 });
	CHECK_ALL_ORDERS({ 0, 1 }, { UT64_MAX, 1 }, { HALF, 1 });
	mu_end;
}

bool test_straddle(void) {
	RzSortedMergedRangeSet set;
	// [10, 20), [30, 40), [50, 60)
	SET_INIT(&set, { 50, 10 }, { 10, 10 }, { 30, 10 });
	mu_assert_false(rz_sorted_merged_range_set_disjoint(&set, 25, 20), "both ends in gaps, a range inside");
	mu_assert_false(rz_sorted_merged_range_set_disjoint(&set, 21, 34), "both ends in gaps, two ranges inside");
	mu_assert_false(rz_sorted_merged_range_set_disjoint(&set, 0, 70), "all ranges inside");
	mu_assert_false(rz_sorted_merged_range_set_disjoint(&set, 0, UT64_MAX), "almost the whole space");
	mu_assert_true(rz_sorted_merged_range_set_disjoint(&set, 21, 8), "inside a gap");
	mu_assert_true(rz_sorted_merged_range_set_disjoint(&set, 60, UT64_MAX - 59), "after the last range up to 2^64");
	mu_assert_false(rz_sorted_merged_range_set_contains(&set, 10, 50), "ends in the first and last range");
	mu_assert_false(rz_sorted_merged_range_set_contains(&set, 35, 20), "ends in two ranges");
	mu_assert_true(rz_sorted_merged_range_set_contains(&set, 50, 10), "last range");
	mu_assert_false(rz_sorted_merged_range_set_contains(&set, 49, 1), "byte before the last range");
	mu_assert_false(rz_sorted_merged_range_set_contains(&set, 60, 1), "byte after the last range");
	mu_assert_false(rz_sorted_merged_range_set_contains(&set, 9, 1), "byte before the first range");
	mu_assert_true(rz_sorted_merged_range_set_disjoint(&set, 9, 1), "byte before the first range");
	rz_sorted_merged_range_set_fini(&set);

	SET_INIT(&set, { 0x8000, 1 });
	mu_assert_false(rz_sorted_merged_range_set_disjoint(&set, 0, UT64_MAX), "a single byte inside");
	mu_assert_false(rz_sorted_merged_range_set_disjoint(&set, 1, UT64_MAX), "a single byte inside");
	mu_assert_true(rz_sorted_merged_range_set_disjoint(&set, 0, 0x8000), "everything before");
	mu_assert_true(rz_sorted_merged_range_set_disjoint(&set, 0x8001, UT64_MAX - 0x8000), "everything after");
	mu_assert_true(rz_sorted_merged_range_set_contains(&set, 0x8000, 1), "the byte");
	mu_assert_false(rz_sorted_merged_range_set_contains(&set, 0x7fff, 2), "the byte and the one before");
	mu_assert_false(rz_sorted_merged_range_set_contains(&set, 0x8000, 2), "the byte and the one after");
	rz_sorted_merged_range_set_fini(&set);

	// one-byte gap between two ranges, load with both ends covered
	SET_INIT(&set, { 0, 10 }, { 11, 10 });
	mu_assert_false(rz_sorted_merged_range_set_contains(&set, 5, 10), "both ends covered, the gap byte inside");
	rz_sorted_merged_range_set_fini(&set);

	CHECK_ALL_ORDERS({ 50, 10 }, { 10, 10 }, { 30, 10 });
	CHECK_ALL_ORDERS({ 1, 1 }, { 3, 1 }, { 5, 1 }, { 7, 1 }, { 9, 1 });
	CHECK_ALL_ORDERS({ UT64_MAX - 8, 1 }, { UT64_MAX - 6, 1 }, { UT64_MAX - 4, 1 }, { UT64_MAX - 2, 1 }, { UT64_MAX, 1 });
	mu_end;
}

bool test_sort_comparator(void) {
	RzSortedMergedRangeSet set;
	// differences that truncate badly to int: 2^32 - 1, multiples of 2^32, 2^63
	SET_INIT(&set, { 0x100000000ULL, 0x10 }, { 0x1, 0x10 }, { 0x200000005ULL, 3 }, { HALF, 1 }, { 0x100000005ULL, 0x10 }, { 0, 1 });
	mu_assert_true(rz_sorted_merged_range_set_contains(&set, 0, 0x11), "[0, 0x11)");
	mu_assert_true(rz_sorted_merged_range_set_contains(&set, 0x100000000ULL, 0x15), "[2^32, 2^32 + 0x15)");
	mu_assert_false(rz_sorted_merged_range_set_contains(&set, 0xffffffffULL, 1), "byte before 2^32");
	mu_assert_true(rz_sorted_merged_range_set_contains(&set, 0x200000005ULL, 3), "third range");
	mu_assert_true(rz_sorted_merged_range_set_contains(&set, HALF, 1), "2^63");
	mu_assert_true(rz_sorted_merged_range_set_disjoint(&set, 0x11, 0x100000000ULL - 0x11), "gap after the first range");
	mu_assert_true(rz_sorted_merged_range_set_disjoint(&set, HALF + 1, UT64_MAX - HALF), "after 2^63");
	rz_sorted_merged_range_set_fini(&set);

	CHECK_ALL_ORDERS({ 0x100000000ULL, 0x10 }, { 0x1, 0x10 }, { 0x200000005ULL, 3 }, { HALF, 1 }, { 0x5, 1 });
	CHECK_ALL_ORDERS({ 5, 1 }, { 0x100000005ULL, 1 }, { HALF + 5, 1 }, { 0xffffffff00000005ULL, 1 });
	CHECK_ALL_ORDERS({ 0x80000000ULL, 1 }, { 0, 1 }, { 0xffffffffULL, 1 }, { 0x7fffffffULL, 1 });
	CHECK_ALL_ORDERS({ HALF, 1 }, { 0, 1 }, { UT64_MAX, 1 }, { HALF - 1, 1 });
	mu_end;
}

bool test_merge_chains(void) {
	RzSortedMergedRangeSet set;

	// the running end must be the max of the merged ends
	SET_INIT(&set, { 0, 100 }, { 10, 5 }, { 120, 5 });
	mu_assert_true(rz_sorted_merged_range_set_contains(&set, 0, 100), "outer range");
	mu_assert_false(rz_sorted_merged_range_set_contains(&set, 100, 1), "byte after the outer range");
	mu_assert_true(rz_sorted_merged_range_set_disjoint(&set, 100, 20), "gap");
	mu_assert_true(rz_sorted_merged_range_set_contains(&set, 120, 5), "last range");
	rz_sorted_merged_range_set_fini(&set);

	SET_INIT(&set, { 0, 100 }, { 10, 5 }, { 50, 60 });
	mu_assert_true(rz_sorted_merged_range_set_contains(&set, 0, 110), "merged range");
	rz_sorted_merged_range_set_fini(&set);

	// same start, different sizes (tie in the sort)
	SET_INIT(&set, { 0x40, 8 }, { 0x40, 0x20 });
	mu_assert_true(rz_sorted_merged_range_set_contains(&set, 0x40, 0x20), "longer one wins");
	rz_sorted_merged_range_set_fini(&set);
	SET_INIT(&set, { 0x40, 0x20 }, { 0x40, 8 });
	mu_assert_true(rz_sorted_merged_range_set_contains(&set, 0x40, 0x20), "longer one wins");
	rz_sorted_merged_range_set_fini(&set);

	// ranges nested inside or touching ranges that end at 2^64
	SET_INIT(&set, { HALF, HALF }, { HALF + 5, 3 }, { UT64_MAX, 1 }, { HALF, 1 });
	mu_assert_true(rz_sorted_merged_range_set_contains(&set, HALF, HALF), "upper half");
	mu_assert_true(rz_sorted_merged_range_set_contains(&set, UT64_MAX, 1), "UT64_MAX");
	mu_assert_false(rz_sorted_merged_range_set_contains(&set, HALF - 1, 1), "byte before the upper half");
	mu_assert_true(rz_sorted_merged_range_set_disjoint(&set, 0, HALF), "lower half");
	rz_sorted_merged_range_set_fini(&set);

	SET_INIT(&set, { 0x500, 0x10 }, { 0x1000, TOP_END(0x1000) }, { 0x2000, 0x10 }, { 0x1000, 1 });
	mu_assert_true(rz_sorted_merged_range_set_contains(&set, 0x1000, TOP_END(0x1000)), "[0x1000, 2^64)");
	mu_assert_true(rz_sorted_merged_range_set_disjoint(&set, 0x510, 0x1000 - 0x510), "gap before it");
	mu_assert_true(rz_sorted_merged_range_set_contains(&set, 0x500, 0x10), "range before it");
	rz_sorted_merged_range_set_fini(&set);

	SET_INIT(&set, { UT64_MAX - 1, 2 }, { UT64_MAX - 9, 10 });
	mu_assert_true(rz_sorted_merged_range_set_contains(&set, UT64_MAX - 9, 10), "two ranges ending at 2^64");
	mu_assert_false(rz_sorted_merged_range_set_contains(&set, UT64_MAX - 10, 1), "byte before");
	rz_sorted_merged_range_set_fini(&set);

	SET_INIT(&set, { UT64_MAX - 9, 10 }, { UT64_MAX - 19, 10 });
	mu_assert_true(rz_sorted_merged_range_set_contains(&set, UT64_MAX - 19, 20), "touching a range ending at 2^64 from below");
	rz_sorted_merged_range_set_fini(&set);

	CHECK_ALL_ORDERS({ 0, 100 }, { 10, 5 }, { 120, 5 }, { 99, 1 }, { 100, 1 });
	CHECK_ALL_ORDERS({ 0x40, 8 }, { 0x40, 0x20 }, { 0x40, 0 }, { 0x40, 0x21 });
	CHECK_ALL_ORDERS({ HALF, HALF }, { HALF + 5, 3 }, { UT64_MAX, 1 }, { HALF, 1 }, { HALF - 2, 1 });
	CHECK_ALL_ORDERS({ UT64_MAX - 0xff, 0x100 }, { UT64_MAX - 0xff, 1 }, { UT64_MAX - 0x100, 1 }, { UT64_MAX, 1 });
	CHECK_ALL_ORDERS({ 0x500, 0x10 }, { 0x1000, TOP_END(0x1000) }, { 0x2000, 0x10 }, { 0x1000, 1 }, { 0xfff, 1 });
	CHECK_ALL_ORDERS({ UT64_MAX - 1, 2 }, { UT64_MAX - 9, 10 }, { UT64_MAX - 19, 10 }, { UT64_MAX - 30, 10 });
	CHECK_ALL_ORDERS({ 7, 3 }, { 7, 3 }, { 7, 3 }, { 7, 3 }, { 7, 3 });
	CHECK_ALL_ORDERS({ HALF - 10, 11 }, { HALF, 10 }, { HALF + 9, 1 }, { HALF + 11, 1 });
	mu_end;
}

bool test_not_full_space(void) {
	RzSortedMergedRangeSet set;

	// starts at 0 and ends at 2^64, but with a one-byte gap
	SET_INIT(&set, { 11, TOP_END(11) }, { 0, 10 });
	mu_assert_false(rz_sorted_merged_range_set_contains(&set, 10, 1), "gap byte");
	mu_assert_true(rz_sorted_merged_range_set_disjoint(&set, 10, 1), "gap byte");
	mu_assert_true(rz_sorted_merged_range_set_contains(&set, 0, 10), "low range");
	mu_assert_true(rz_sorted_merged_range_set_contains(&set, 11, TOP_END(11)), "high range");
	mu_assert_false(rz_sorted_merged_range_set_contains(&set, 0, UT64_MAX), "not full");
	mu_assert_false(rz_sorted_merged_range_set_contains(&set, 1, UT64_MAX), "not full");
	rz_sorted_merged_range_set_fini(&set);

	SET_INIT(&set, { 0, UT64_MAX });
	mu_assert_true(rz_sorted_merged_range_set_contains(&set, 0, UT64_MAX), "[0, UT64_MAX)");
	mu_assert_false(rz_sorted_merged_range_set_contains(&set, UT64_MAX, 1), "UT64_MAX");
	mu_assert_true(rz_sorted_merged_range_set_disjoint(&set, UT64_MAX, 1), "UT64_MAX");
	mu_assert_false(rz_sorted_merged_range_set_contains(&set, 1, UT64_MAX), "[1, 2^64)");
	mu_assert_true(rz_sorted_merged_range_set_contains(&set, 1, UT64_MAX - 1), "[1, UT64_MAX)");
	rz_sorted_merged_range_set_fini(&set);

	SET_INIT(&set, { 1, UT64_MAX });
	mu_assert_true(rz_sorted_merged_range_set_contains(&set, 1, UT64_MAX), "[1, 2^64)");
	mu_assert_false(rz_sorted_merged_range_set_contains(&set, 0, 1), "0");
	mu_assert_true(rz_sorted_merged_range_set_disjoint(&set, 0, 1), "0");
	mu_assert_false(rz_sorted_merged_range_set_contains(&set, 0, UT64_MAX), "[0, UT64_MAX)");
	rz_sorted_merged_range_set_fini(&set);

	CHECK_ALL_ORDERS({ 11, TOP_END(11) }, { 0, 10 });
	CHECK_ALL_ORDERS({ 0, HALF }, { HALF + 1, HALF - 1 });
	CHECK_ALL_ORDERS({ 0, UT64_MAX - 1 }, { UT64_MAX, 1 });
	CHECK_ALL_ORDERS({ 0, 1 }, { 2, UT64_MAX - 1 });
	CHECK_ALL_ORDERS({ 0, UT64_MAX });
	CHECK_ALL_ORDERS({ 1, UT64_MAX }, { 0, 0 });
	CHECK_ALL_ORDERS({ 0, UT64_MAX }, { 0, UT64_MAX }, { UT64_MAX, 0 });
	CHECK_ALL_ORDERS({ 0, 1ULL << 62 }, { (1ULL << 62) + 1, 1ULL << 62 }, { 1ULL << 62, 0 }, { HALF, HALF });
	mu_end;
}

bool test_full_space_more(void) {
	RzSortedMergedRangeSet set;

	SET_INIT(&set, { HALF, HALF }, { 0, HALF + 5 });
	assert_full_space(&set);
	mu_assert_true(rz_sorted_merged_range_set_contains(&set, HALF, HALF), "upper half");
	mu_assert_false(rz_sorted_merged_range_set_disjoint(&set, 1, UT64_MAX), "[1, 2^64)");
	mu_assert_true(rz_sorted_merged_range_set_contains(&set, UT64_MAX - 5, 6), "top bytes");
	rz_sorted_merged_range_set_fini(&set);

	SET_INIT(&set, { 5, TOP_END(5) }, { 0, 6 });
	assert_full_space(&set);
	rz_sorted_merged_range_set_fini(&set);

	SET_INIT(&set, { 0, UT64_MAX }, { 1, UT64_MAX });
	assert_full_space(&set);
	rz_sorted_merged_range_set_fini(&set);

	// overlapping pieces, nested, zero-size and duplicates
	const ut64 q = 1ULL << 62;
	SET_INIT(&set, { 0x10, 0x20 }, { q, 2 * q }, { 0, 0 }, { 3 * q - 1, q + 1 }, { 0, q + 1 }, { UT64_MAX, 0 }, { 0, q + 1 });
	assert_full_space(&set);
	rz_sorted_merged_range_set_fini(&set);

	// 64 touching pieces in a scrambled order
	const ut64 piece = 1ULL << 58;
	RzInterval pieces[64];
	for (size_t i = 0; i < 64; i++) {
		size_t k = (i * 37 + 11) % 64; // 37 is coprime with 64
		pieces[i].addr = k * piece;
		pieces[i].size = piece;
	}
	mu_assert_true(set_init(&set, pieces, 64), "init");
	assert_full_space(&set);
	rz_sorted_merged_range_set_fini(&set);
	// shrinking any piece by one byte leaves exactly its last byte uncovered
	for (size_t i = 0; i < 64; i += 7) {
		pieces[i].size--;
		ut64 hole = pieces[i].addr + pieces[i].size;
		mu_assert_true(set_init(&set, pieces, 64), "init");
		mu_assert_false(rz_sorted_merged_range_set_contains(&set, hole, 1), "hole");
		mu_assert_true(rz_sorted_merged_range_set_disjoint(&set, hole, 1), "hole");
		mu_assert_true(rz_sorted_merged_range_set_contains(&set, hole + 1, TOP_END(hole + 1) ? TOP_END(hole + 1) : 1), "after the hole");
		mu_assert_true(hole == 0 || rz_sorted_merged_range_set_contains(&set, 0, hole), "before the hole");
		mu_assert_false(rz_sorted_merged_range_set_contains(&set, 0, UT64_MAX), "not full");
		rz_sorted_merged_range_set_fini(&set);
		pieces[i].size++;
	}

	CHECK_ALL_ORDERS({ HALF, HALF }, { 0, HALF + 5 }, { 7, 7 });
	CHECK_ALL_ORDERS({ 5, TOP_END(5) }, { 0, 6 });
	CHECK_ALL_ORDERS({ 0, UT64_MAX }, { 1, UT64_MAX });
	CHECK_ALL_ORDERS({ 0, q + 1 }, { q, 2 * q }, { 3 * q - 1, q + 1 }, { UT64_MAX, 1 }, { 0, 1 });
	CHECK_ALL_ORDERS({ 0, q }, { q, q }, { 2 * q, q }, { 3 * q, q }, { 0, 0 });
	mu_end;
}

bool test_overflow_more(void) {
	RzSortedMergedRangeSet set;

	CHECK_SET_FAILS({ 2, UT64_MAX });
	CHECK_SET_FAILS({ UT64_MAX, UT64_MAX });
	CHECK_SET_FAILS({ HALF, HALF + 1 });
	CHECK_SET_FAILS({ UT64_MAX - 1, 3 }, { 0, 10 });
	CHECK_SET_FAILS({ 0, 10 }, { 5, UT64_MAX }, { 20, 5 });
	CHECK_SET_FAILS({ 0, 10 }, { 20, 5 }, { 1, UT64_MAX }, { 2, UT64_MAX });
	CHECK_SET_FAILS({ 0, UT64_MAX }, { UT64_MAX, 1 }, { UT64_MAX, 2 });
	CHECK_SET_FAILS({ 0, 0 }, { UT64_MAX, 0 }, { 3, TOP_END(3) + 1 });

	// valid ranges ending exactly at 2^64
	CHECK_SET({ 1, UT64_MAX });
	CHECK_SET({ HALF, HALF });
	CHECK_SET({ UT64_MAX, 1 }, { 2, TOP_END(2) });

	// a failed init leaves the set reusable
	RzInterval bad[] = { { 0, 10 }, { 3, UT64_MAX } };
	mu_assert_false(set_init(&set, bad, RZ_ARRAY_SIZE(bad)), "overflow");
	mu_assert_false(rz_sorted_merged_range_set_contains(&set, 5, 1), "valid range not kept after a failure");
	mu_assert_true(rz_sorted_merged_range_set_disjoint(&set, 0, UT64_MAX), "empty after failure");
	rz_sorted_merged_range_set_fini(&set);
	SET_INIT(&set, { 0, 10 });
	mu_assert_true(rz_sorted_merged_range_set_contains(&set, 0, 10), "reinit after failure");
	rz_sorted_merged_range_set_fini(&set);
	mu_end;
}

/// every load with both ends in [lo, hi]
static bool check_dense(const RzInterval *itvs, size_t n, ut64 lo, ut64 hi) {
	RzSortedMergedRangeSet set;
	mu_assert_true(set_init(&set, itvs, n), "init");
	for (ut64 a = lo;; a++) {
		for (ut64 b = a;; b++) {
			if (b - a + 1 && !check_query(&set, itvs, n, a, b - a + 1)) {
				rz_sorted_merged_range_set_fini(&set);
				return false;
			}
			if (b == hi) {
				break;
			}
		}
		if (a == hi) {
			break;
		}
	}
	rz_sorted_merged_range_set_fini(&set);
	return true;
}

bool test_all_sizes(void) {
	const ut64 bases[] = { 0, 3, HALF - 20, UT64_MAX - 40 };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(bases); i++) {
		ut64 b = bases[i];
		// [b+2, b+15), gap of one byte, [b+16, b+20), gap of 5 bytes, [b+25, b+38)
		RzInterval itvs[] = { { b + 16, 4 }, { b + 2, 13 }, { b + 25, 13 } };
		mu_assert_true(check_dense(itvs, RZ_ARRAY_SIZE(itvs), b ? b - 3 : 0, b + 40), "dense window");
	}
	// ending exactly at 2^64
	RzInterval top[] = { { UT64_MAX - 12, 13 }, { UT64_MAX - 20, 5 } };
	mu_assert_true(check_dense(top, RZ_ARRAY_SIZE(top), UT64_MAX - 30, UT64_MAX), "dense window at the top");
	RzInterval top_gap[] = { { UT64_MAX - 12, 12 }, { UT64_MAX - 20, 5 } };
	mu_assert_true(check_dense(top_gap, RZ_ARRAY_SIZE(top_gap), UT64_MAX - 30, UT64_MAX), "dense window at the top, UT64_MAX not covered");
	RzInterval bottom[] = { { 0, 13 }, { 14, 5 } };
	mu_assert_true(check_dense(bottom, RZ_ARRAY_SIZE(bottom), 0, 30), "dense window at the bottom");
	mu_end;
}

static ut64 lcg_state;

static ut64 lcg_next(void) {
	// xorshift64*
	lcg_state ^= lcg_state >> 12;
	lcg_state ^= lcg_state << 25;
	lcg_state ^= lcg_state >> 27;
	return lcg_state * 0x2545F4914F6CDD1DULL;
}

static void shuffle(RzInterval *itvs, size_t n) {
	for (size_t i = n; i > 1; i--) {
		size_t j = lcg_next() % i;
		RzInterval t = itvs[i - 1];
		itvs[i - 1] = itvs[j];
		itvs[j] = t;
	}
}

bool test_many_ranges(void) {
	RzSortedMergedRangeSet set;
	lcg_state = 0x9E3779B97F4A7C15ULL;

	// 1000 disjoint ranges with gaps of >= 9 bytes, plus one ending at 2^64
	enum { N = 1000 };
	RzInterval *itvs = malloc((N + 1) * sizeof(RzInterval));
	mu_assert_notnull(itvs, "malloc");
	for (size_t i = 0; i < N; i++) {
		itvs[i].addr = 0x1000 + i * 16;
		itvs[i].size = i % 7 + 1;
	}
	itvs[N].addr = UT64_MAX - 3;
	itvs[N].size = 4;
	shuffle(itvs, N + 1);
	mu_assert_true(set_init(&set, itvs, N + 1), "init");
	mu_assert_true(rz_sorted_merged_range_set_disjoint(&set, 0, 0x1000), "before the first range");
	mu_assert_true(rz_sorted_merged_range_set_contains(&set, UT64_MAX - 3, 4), "top range");
	mu_assert_true(rz_sorted_merged_range_set_disjoint(&set, 0x1000 + N * 16, UT64_MAX - 3 - (0x1000 + N * 16)), "between the last range and the top range");
	for (size_t i = 0; i < N; i++) {
		ut64 s = 0x1000 + i * 16, len = i % 7 + 1, e = s + len;
		mu_assert_true(rz_sorted_merged_range_set_contains(&set, s, len), "range");
		mu_assert_true(rz_sorted_merged_range_set_contains(&set, s, 1), "first byte");
		mu_assert_true(rz_sorted_merged_range_set_contains(&set, e - 1, 1), "last byte");
		mu_assert_false(rz_sorted_merged_range_set_contains(&set, s - 1, 1), "byte before");
		mu_assert_false(rz_sorted_merged_range_set_contains(&set, e, 1), "byte after");
		mu_assert_false(rz_sorted_merged_range_set_contains(&set, s - 1, len + 1), "range and byte before");
		mu_assert_false(rz_sorted_merged_range_set_contains(&set, s, len + 1), "range and byte after");
		mu_assert_true(rz_sorted_merged_range_set_disjoint(&set, e, s + 16 - e), "gap after");
		mu_assert_false(rz_sorted_merged_range_set_disjoint(&set, e - 1, s + 16 - e + 1), "last byte and gap after");
		mu_assert_true(i == N - 1 || !rz_sorted_merged_range_set_disjoint(&set, e, s + 16 - e + 1), "gap after and next range");
		mu_assert_false(rz_sorted_merged_range_set_contains(&set, s, 17), "across the gap");
		mu_assert_false(rz_sorted_merged_range_set_disjoint(&set, s - 1, 3), "around the first byte");
	}
	rz_sorted_merged_range_set_fini(&set);

	// touching chain of single bytes
	enum { M = 2000 };
	RzInterval *chain = malloc(M * sizeof(RzInterval));
	mu_assert_notnull(chain, "malloc");
	for (size_t i = 0; i < M; i++) {
		chain[i].addr = 1000 + i;
		chain[i].size = 1;
	}
	shuffle(chain, M);
	mu_assert_true(set_init(&set, chain, M), "init");
	mu_assert_true(rz_sorted_merged_range_set_contains(&set, 1000, M), "the whole chain");
	mu_assert_false(rz_sorted_merged_range_set_contains(&set, 999, 2), "byte before");
	mu_assert_false(rz_sorted_merged_range_set_contains(&set, 1000 + M - 1, 2), "byte after");
	mu_assert_true(rz_sorted_merged_range_set_disjoint(&set, 0, 1000), "before");
	mu_assert_true(rz_sorted_merged_range_set_disjoint(&set, 1000 + M, UT64_MAX - (1000 + M) + 1), "after");
	rz_sorted_merged_range_set_fini(&set);

	// overlapping chain ending at 2^64
	for (size_t i = 0; i < M; i++) {
		chain[i].addr = (ut64)0 - 15 - 10 * i;
		chain[i].size = 15;
	}
	shuffle(chain, M);
	mu_assert_true(set_init(&set, chain, M), "init");
	const ut64 start = (ut64)0 - 15 - 10 * (M - 1);
	mu_assert_true(rz_sorted_merged_range_set_contains(&set, start, TOP_END(start)), "the whole chain");
	mu_assert_false(rz_sorted_merged_range_set_contains(&set, start - 1, 1), "byte before");
	mu_assert_true(rz_sorted_merged_range_set_disjoint(&set, 0, start), "everything before");
	rz_sorted_merged_range_set_fini(&set);

	// overlapping chain from 0 merged with the previous one into the full space
	RzInterval *both = malloc(2 * M * sizeof(RzInterval));
	mu_assert_notnull(both, "malloc");
	memcpy(both, chain, M * sizeof(RzInterval));
	for (size_t i = 0; i < M; i++) {
		both[M + i].addr = i * (start / M + 1);
		both[M + i].size = start / M + 2;
	}
	shuffle(both, 2 * M);
	mu_assert_true(set_init(&set, both, 2 * M), "init");
	assert_full_space(&set);
	rz_sorted_merged_range_set_fini(&set);

	free(both);
	free(chain);
	free(itvs);
	mu_end;
}

/// 51 boundary positions: [0, 16], [2^63 - 8, 2^63 + 8], [2^64 - 16, 2^64] (2^64 wraps to 0)
static ut64 boundary(ut64 pos) {
	if (pos < 17) {
		return pos;
	}
	if (pos < 34) {
		return HALF - 8 + (pos - 17);
	}
	return (ut64)0 - 16 + (pos - 34);
}

bool test_random_windows(void) {
	lcg_state = 0x243F6A8885A308D3ULL;
	ut64 probes[64];
	size_t np = 0;
	for (ut64 i = 0; i < 17; i++) {
		probes[np++] = i;
		probes[np++] = HALF - 8 + i;
	}
	for (ut64 i = 0; i < 16; i++) {
		probes[np++] = (ut64)0 - 16 + i;
	}
	qsort(probes, np, sizeof(ut64), cmp_ut64);
	for (int iter = 0; iter < 600; iter++) {
		RzInterval itvs[12];
		size_t n = lcg_next() % 9;
		bool overflow = false;
		for (size_t i = 0; i < n; i++) {
			ut64 kind = lcg_next() % 20;
			if (kind == 0) {
				itvs[i].addr = boundary(lcg_next() % 50);
				itvs[i].size = 0;
				continue;
			}
			if (kind == 1 && i) {
				itvs[i] = itvs[lcg_next() % i]; // duplicate
				continue;
			}
			if (kind == 2 && iter % 5 == 0) {
				ut64 a = (ut64)0 - 1 - lcg_next() % 16;
				itvs[i].addr = a;
				itvs[i].size = TOP_END(a) + 1 + lcg_next() % 4;
				overflow = true;
				continue;
			}
			ut64 x = lcg_next() % 51, y = lcg_next() % 51;
			if (x > y) {
				ut64 t = x;
				x = y;
				y = t;
			}
			if (x == 50) {
				x = y = 49;
			}
			itvs[i].addr = boundary(x);
			itvs[i].size = boundary(y) - boundary(x); // wraps correctly when y is 2^64; zero if x == y
		}
		if (overflow) {
			mu_assert_true(check_set_fails(itvs, n), "random overflow");
			continue;
		}
		RzSortedMergedRangeSet set, mirror, rev;
		RzInterval mitvs[12], ritvs[12];
		for (size_t i = 0; i < n; i++) {
			mitvs[i].addr = (ut64)0 - itvs[i].addr - itvs[i].size;
			mitvs[i].size = itvs[i].size;
			ritvs[n - 1 - i] = itvs[i];
		}
		mu_assert_true(set_init(&set, itvs, n), "init");
		mu_assert_true(set_init(&mirror, mitvs, n), "init mirror");
		mu_assert_true(set_init(&rev, ritvs, n), "init reversed");
		bool ok = check_probes(&set, itvs, n, probes, np);
		for (size_t i = 0; ok && i < np; i++) {
			for (size_t j = i; ok && j < np; j++) {
				ut64 a = probes[i], size = probes[j] - probes[i] + 1;
				if (!size) {
					continue;
				}
				ut64 ma = (ut64)0 - a - size;
				bool c = rz_sorted_merged_range_set_contains(&set, a, size);
				bool d = rz_sorted_merged_range_set_disjoint(&set, a, size);
				ok = c == rz_sorted_merged_range_set_contains(&mirror, ma, size) &&
					d == rz_sorted_merged_range_set_disjoint(&mirror, ma, size) &&
					c == rz_sorted_merged_range_set_contains(&rev, a, size) &&
					d == rz_sorted_merged_range_set_disjoint(&rev, a, size) &&
					!(c && d);
			}
		}
		rz_sorted_merged_range_set_fini(&set);
		rz_sorted_merged_range_set_fini(&mirror);
		rz_sorted_merged_range_set_fini(&rev);
		if (!ok) {
			char msg[64];
			snprintf(msg, sizeof(msg), "random windows iteration %d", iter);
			mu_fail(msg);
		}
	}
	mu_end;
}

bool all_tests(void) {
	mu_run_test(test_empty);
	mu_run_test(test_merge);
	mu_run_test(test_queries);
	mu_run_test(test_upper_edge);
	mu_run_test(test_full_space);
	mu_run_test(test_zero_size_mixed);
	mu_run_test(test_touching_and_gaps);
	mu_run_test(test_straddle);
	mu_run_test(test_sort_comparator);
	mu_run_test(test_merge_chains);
	mu_run_test(test_not_full_space);
	mu_run_test(test_full_space_more);
	mu_run_test(test_overflow_more);
	mu_run_test(test_all_sizes);
	mu_run_test(test_many_ranges);
	mu_run_test(test_random_windows);
	return tests_passed != tests_run;
}

mu_main(all_tests)
