// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef RZ_UTIL_STR_SEARCH_SIMD_H
#define RZ_UTIL_STR_SEARCH_SIMD_H

#include <rz_types.h>

#ifdef __cplusplus
extern "C" {
#endif

RZ_IPI size_t rz_str_search_zero_prefix(RZ_NONNULL const ut8 *buf, size_t size);

#ifdef __cplusplus
}
#endif

#endif
