// SPDX-FileCopyrightText: 2027 Vaibhav Dawange <vaibhavdawange07@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef RZ_CITYHASH_H
#define RZ_CITYHASH_H

#include <rz_types.h>

#define RZ_HASH_CITYHASH64_DIGEST_SIZE  8
#define RZ_HASH_CITYHASH64_BLOCK_LENGTH 0

RZ_IPI ut64 rz_cityhash64(RZ_NONNULL const ut8 *s, size_t len);

#endif /* RZ_CITY_H */