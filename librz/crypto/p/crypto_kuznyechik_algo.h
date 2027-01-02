// SPDX-FileCopyrightText: 2026 Hitesh Chandra <hiteshchandra2703@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef CRYPTO_KUZNYECHIK_ALGO_H
#define CRYPTO_KUZNYECHIK_ALGO_H

#include <rz_types.h>

#define KUZNYECHIK_BLOCK_SIZE 16
#define KUZNYECHIK_KEY_SIZE   32
#define KUZNYECHIK_KEY_STEPS  32
#define KUZNYECHIK_ROUNDS     9

typedef struct kuznyechik_state {
	ut8 round_keys[KUZNYECHIK_ROUNDS + 1][KUZNYECHIK_BLOCK_SIZE];
} kuznyechik_state_t;

RZ_IPI void kuznyechik_set_key(RZ_NONNULL kuznyechik_state_t *st, RZ_NONNULL const ut8 *key);
RZ_IPI void kuznyechik_encrypt(RZ_NONNULL const kuznyechik_state_t *st, RZ_NONNULL const ut8 *in, RZ_NONNULL RZ_OUT ut8 *out);
RZ_IPI void kuznyechik_decrypt(RZ_NONNULL const kuznyechik_state_t *st, RZ_NONNULL const ut8 *in, RZ_NONNULL RZ_OUT ut8 *out);

#endif
