// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <simd>
#include "str_search_simd.h"

/**
 * \brief Count leading NUL bytes in complete vectors of \p buf.
 *
 * Leave any incomplete vector for the string scanner to process.
 */
RZ_IPI size_t rz_str_search_zero_prefix(RZ_NONNULL const ut8 *buf, size_t size) {
	using Bytes = std::simd::vec<ut8>;
	constexpr size_t width = Bytes::size();
	static_assert(width > 1);
	size_t prefix = 0;
	while (size - prefix >= width) {
		const auto bytes = std::simd::unchecked_load<Bytes>(buf + prefix, width);
		const auto nonzero = bytes != ut8(0);
		if (std::simd::any_of(nonzero)) {
			return prefix + std::simd::reduce_min_index(nonzero);
		}
		prefix += width;
	}
	return prefix;
}
