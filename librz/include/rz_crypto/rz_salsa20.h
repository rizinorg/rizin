// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef RZ_SALSA20_H
#define RZ_SALSA20_H

#include <rz_types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define RZ_SALSA20_KEY128_SIZE      16
#define RZ_SALSA20_KEY256_SIZE      32
#define RZ_SALSA20_NONCE_SIZE       8
#define RZ_SALSA20_IV_COUNTER_SIZE  16
#define RZ_SALSA20_BLOCK_SIZE       64
#define RZ_HSALSA20_NONCE_SIZE      16
#define RZ_XSALSA20_NONCE_SIZE      24
#define RZ_XSALSA20_IV_COUNTER_SIZE 32

RZ_API bool rz_salsa20_crypt(RZ_NONNULL const ut8 *key, size_t keylen, RZ_NONNULL const ut8 *nonce,
	ut64 counter, RZ_NULLABLE const ut8 *in, RZ_NULLABLE ut8 *out, size_t len);
RZ_API void rz_hsalsa20(RZ_NONNULL const ut8 *key, RZ_NONNULL const ut8 *nonce, RZ_NONNULL ut8 *subkey);
RZ_API bool rz_xsalsa20_crypt(RZ_NONNULL const ut8 *key, RZ_NONNULL const ut8 *nonce, ut64 counter,
	RZ_NULLABLE const ut8 *in, RZ_NULLABLE ut8 *out, size_t len);

#ifdef __cplusplus
}
#endif

#endif // RZ_SALSA20_H
