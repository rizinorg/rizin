// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef RZ_CHACHA20_H
#define RZ_CHACHA20_H

#include <rz_types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define RZ_CHACHA20_KEY_SIZE         32
#define RZ_CHACHA20_NONCE_SIZE       12
#define RZ_CHACHA20_IV_COUNTER_SIZE  16
#define RZ_CHACHA20_BLOCK_SIZE       64
#define RZ_HCHACHA20_NONCE_SIZE      16
#define RZ_XCHACHA20_NONCE_SIZE      24
#define RZ_XCHACHA20_IV_COUNTER_SIZE 28

RZ_API bool rz_chacha20_crypt(RZ_NONNULL const ut8 *key, RZ_NONNULL const ut8 *nonce, ut32 counter,
	RZ_NULLABLE const ut8 *in, RZ_NULLABLE ut8 *out, size_t len);
RZ_API void rz_hchacha20(RZ_NONNULL const ut8 *key, RZ_NONNULL const ut8 *nonce, RZ_NONNULL ut8 *subkey);
RZ_API bool rz_xchacha20_crypt(RZ_NONNULL const ut8 *key, RZ_NONNULL const ut8 *nonce, ut32 counter,
	RZ_NULLABLE const ut8 *in, RZ_NULLABLE ut8 *out, size_t len);

#ifdef __cplusplus
}
#endif

#endif // RZ_CHACHA20_H
