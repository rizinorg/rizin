// SPDX-FileCopyrightText: 2026 مصطفي محمود كمال الدين <48567303+moste00@users.noreply.github.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_sorted_merged_range_set.h>
#include <rz_util.h>

/// Inclusive last byte of a range. Wraps to UT64_MAX for the full-space range {0, 0}, as intended.
static inline ut64 range_last(const RzInterval *itv) {
	return itv->addr + itv->size - 1;
}

static int range_start_cmp(const void *a, const void *b, void *user) {
	const RzInterval *x = a, *y = b;
	return RZ_NUM_CMP(x->addr, y->addr);
}

#define CMP_ADDR_START(addr, elem) RZ_NUM_CMP(addr, ((const RzInterval *)(elem))->addr)

/**
 * \return the index of the first range starting after \p addr,
 * so index - 1 (if it exists) is the last range starting at or before \p addr.
 */
static size_t first_start_after(const RzVector /*<RzInterval>*/ *ranges, ut64 addr) {
	size_t i;
	rz_vector_upper_bound(ranges, addr, i, CMP_ADDR_START);
	return i;
}

/**
 * \brief Initialize \p set from an arbitrary vector of ranges by sorting and merging them in place in one batch.
 *
 * Empty ranges are dropped. Overlapping and touching ranges are merged.
 *
 * \param set The set to initialize.
 * \param ranges Unsorted ranges, possibly overlapping. Ownership is taken: its storage becomes the set's and the vector itself is freed, also on failure.
 * \return false if a range extends past 2^64. \p set is left empty in that case.
 *         If the ranges merge into the whole address space [0, 2^64), it is stored as the single range {0, 0}.
 */
RZ_API bool rz_sorted_merged_range_set_init(RZ_NONNULL RZ_OUT RzSortedMergedRangeSet *set, RZ_NONNULL RZ_OWN RzVector /*<RzInterval>*/ *ranges) {
	rz_return_val_if_fail(set && ranges && ranges->elem_size == sizeof(RzInterval), false);
	RzVector *v = &set->ranges;
	*v = *ranges;
	free(ranges);
	rz_vector_sort(v, range_start_cmp, false, NULL);

	size_t n_out = 0;
	for (size_t r = 0; r < rz_vector_len(v); r++) {
		RzInterval itv = *(RzInterval *)rz_vector_index_ptr(v, r);
		if (itv.size == 0) {
			continue;
		}
		if (UT64_ADD_OVFCHK(itv.addr, itv.size - 1)) {
			goto fail;
		}
		if (n_out > 0) {
			RzInterval *prev = rz_vector_index_ptr(v, n_out - 1);
			ut64 prev_last = range_last(prev);
			if (prev_last == UT64_MAX || itv.addr <= prev_last + 1) {
				ut64 last = RZ_MAX(prev_last, range_last(&itv));
				// Wraps to 0 for the full space [0, 2^64), which range_last() maps back to UT64_MAX.
				prev->size = last - prev->addr + 1;
				continue;
			}
		}
		rz_vector_assign_at(v, n_out++, &itv);
	}
	if (n_out < rz_vector_len(v)) {
		rz_vector_remove_range(v, n_out, rz_vector_len(v) - n_out, NULL);
	}
	return true;
fail:
	rz_vector_fini(v);
	rz_vector_init(v, sizeof(RzInterval), NULL, NULL);
	return false;
}

RZ_API void rz_sorted_merged_range_set_fini(RZ_NULLABLE RzSortedMergedRangeSet *set) {
	if (!set) {
		return;
	}
	rz_vector_fini(&set->ranges);
}

/**
 * \brief Check whether every byte of [addr, addr + size) is in \p set.
 *
 * Only the last range starting at or before \p addr can contain \p addr.
 * Because neighbouring ranges are separated by a gap, the load is in the set
 * iff it fits entirely inside that one range.
 *
 * \return false if size is 0 or addr + size overflows past 2^64.
 */
RZ_API bool rz_sorted_merged_range_set_contains(RZ_NONNULL const RzSortedMergedRangeSet *set, ut64 addr, ut64 size) {
	rz_return_val_if_fail(set && size > 0 && !UT64_ADD_OVFCHK(addr, size - 1), false);
	const RzVector *v = &set->ranges;
	size_t k = first_start_after(v, addr);
	if (k == 0) {
		return false;
	}
	const RzInterval *r = rz_vector_index_ptr(v, k - 1);
	return addr + size - 1 <= range_last(r);
}

/**
 * \brief Check whether no byte of [addr, addr + size) is in \p set.
 *
 * A range intersecting the load either starts at or before \p addr and reaches it
 * (only the last range starting at or before \p addr can do that), or starts inside
 * the load (then the first range starting after \p addr does, by sorting).
 *
 * \return false if size is 0 or addr + size overflows past 2^64.
 */
RZ_API bool rz_sorted_merged_range_set_disjoint(RZ_NONNULL const RzSortedMergedRangeSet *set, ut64 addr, ut64 size) {
	rz_return_val_if_fail(set && size > 0 && !UT64_ADD_OVFCHK(addr, size - 1), false);
	const RzVector *v = &set->ranges;
	size_t k = first_start_after(v, addr);
	if (k > 0 && addr <= range_last(rz_vector_index_ptr(v, k - 1))) {
		return false;
	}
	if (k < rz_vector_len(v) && ((const RzInterval *)rz_vector_index_ptr(v, k))->addr <= addr + size - 1) {
		return false;
	}
	return true;
}
