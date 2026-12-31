// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <simd>
#include "bytes_simd.h"

/**
 * \brief Skip impossible starts of a literal in a contiguous byte buffer.
 *
 * Each of the \p count starts must have at least \p probe + 1 bytes available.
 * Return the number of starts ruled out by comparing bytes 0 and \p probe. The caller
 * verifies the first remaining candidate with the full comparison.
 */
RZ_IPI size_t rz_search_bytes_skip(RZ_NONNULL const ut8 *data, size_t count,
	RZ_NONNULL const ut8 *pattern, size_t probe) {
	using Bytes = std::simd::vec<ut8>;
	constexpr size_t width = Bytes::size();
	static_assert(width > 1);
	size_t skip = 0;
	while (count - skip >= width) {
		const auto starts = std::simd::unchecked_load<Bytes>(data + skip, width);
		const auto probes = std::simd::unchecked_load<Bytes>(data + skip + probe, width);
		const auto matches = (starts == pattern[0]) & (probes == pattern[probe]);
		if (std::simd::any_of(matches)) {
			return skip + std::simd::reduce_min_index(matches);
		}
		skip += width;
	}
	// Finish the tail here so that a short window only calls the filter once per candidate.
	while (skip < count && data[skip] != pattern[0]) {
		skip++;
	}
	return skip;
}
