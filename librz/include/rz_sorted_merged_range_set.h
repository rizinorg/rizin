// SPDX-FileCopyrightText: 2026 مصطفي محمود كمال الدين <48567303+moste00@users.noreply.github.com>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef RZ_SORTED_MERGED_RANGE_SET_H
#define RZ_SORTED_MERGED_RANGE_SET_H

#include "rz_vector.h"
#include "rz_util/rz_itv.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * \brief Immutable set of byte addresses, stored as a sorted vector of merged ranges.
 *
 * Invariant over the half-open ranges [s_0, e_0), [s_1, e_1), ...:
 * s_0 < e_0 < s_1 < e_1 < ...
 * i.e. every range is non-empty, ranges are sorted, and any two neighbours
 * are separated by a gap of at least one byte (overlapping and touching ranges are merged).
 * The last range may end at 2^64, in which case its end wraps to 0.
 * The whole address space [0, 2^64) is stored as the single range {0, 0}: its size wraps to 0.
 */
typedef struct rz_sorted_merged_range_set_t {
	RzVector /*<RzInterval>*/ ranges; ///< The ranges, satisfying the invariant above. A zero-initialized vector is the empty set.
} RzSortedMergedRangeSet;

RZ_API bool rz_sorted_merged_range_set_init(RZ_NONNULL RZ_OUT RzSortedMergedRangeSet *set, RZ_NONNULL RZ_OWN RzVector /*<RzInterval>*/ *ranges);
RZ_API void rz_sorted_merged_range_set_fini(RZ_NULLABLE RzSortedMergedRangeSet *set);
RZ_API bool rz_sorted_merged_range_set_contains(RZ_NONNULL const RzSortedMergedRangeSet *set, ut64 addr, ut64 size);
RZ_API bool rz_sorted_merged_range_set_disjoint(RZ_NONNULL const RzSortedMergedRangeSet *set, ut64 addr, ut64 size);

#ifdef __cplusplus
}
#endif

#endif // RZ_SORTED_MERGED_RANGE_SET_H
