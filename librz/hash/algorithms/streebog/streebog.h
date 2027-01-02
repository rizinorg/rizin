// SPDX-FileCopyrightText: 2026 Hitesh Chandra <hiteshchandra2703@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef RZ_HASH_STREEBOG_H
#define RZ_HASH_STREEBOG_H

#include <rz_types.h>

#define RZ_HASH_STREEBOG_BLOCK_LENGTH    64
#define RZ_HASH_STREEBOG_256_DIGEST_SIZE 32
#define RZ_HASH_STREEBOG_512_DIGEST_SIZE 64
#define RZ_HASH_STREEBOG_NUM_ROUNDS      12

typedef struct {
	ut8 h[RZ_HASH_STREEBOG_BLOCK_LENGTH];
	ut8 N[RZ_HASH_STREEBOG_BLOCK_LENGTH]; /* number of message bits processed */
	ut8 sigma[RZ_HASH_STREEBOG_BLOCK_LENGTH]; /* sum of all message blocks, EPSILON in the RFC */
	ut8 buffer[RZ_HASH_STREEBOG_BLOCK_LENGTH];
	size_t buffer_len;
	size_t digest_size;
	ut64 table[8][256]; /* S and L of every byte value at every position, see fill_table() */
} RzStreebog;

RZ_IPI bool rz_streebog_init(RZ_NONNULL RzStreebog *ctx, size_t digest_size);
RZ_IPI bool rz_streebog_update(RZ_NONNULL RzStreebog *ctx, RZ_NONNULL const ut8 *data, ut64 size);
RZ_IPI bool rz_streebog_final(RZ_NONNULL RZ_OUT ut8 *digest, RZ_NONNULL RzStreebog *ctx);

#endif
