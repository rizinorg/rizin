// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef RZ_SEARCH_BYTES_SIMD_H
#define RZ_SEARCH_BYTES_SIMD_H

#include <rz_types.h>

/** \brief Prefer a byte unlike the first so padding runs do not match both probes. */
static inline size_t rz_search_bytes_probe(RZ_NONNULL const ut8 *pattern, size_t length) {
	size_t probe = length - 1;
	while (probe > 0 && pattern[probe] == pattern[0]) {
		probe--;
	}
	return probe;
}

#ifdef __cplusplus
extern "C" {
#endif

RZ_IPI size_t rz_search_bytes_skip(RZ_NONNULL const ut8 *data, size_t count,
	RZ_NONNULL const ut8 *pattern, size_t probe);

#ifdef __cplusplus
}
#endif

#endif
