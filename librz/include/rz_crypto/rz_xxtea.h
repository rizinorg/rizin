// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef RZ_CRYPTO_XXTEA_H
#define RZ_CRYPTO_XXTEA_H

#include <rz_types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define RZ_XXTEA_KEY_SIZE       16
#define RZ_XXTEA_KEY_WORDS      4
#define RZ_XXTEA_WORD_SIZE      4
#define RZ_XXTEA_MIN_WORDS      2
#define RZ_XXTEA_MIN_BLOCK_SIZE (RZ_XXTEA_MIN_WORDS * RZ_XXTEA_WORD_SIZE)

RZ_API bool rz_xxtea_encrypt(RZ_NONNULL ut32 *v, size_t n, RZ_NONNULL const ut32 key[RZ_XXTEA_KEY_WORDS]);
RZ_API bool rz_xxtea_decrypt(RZ_NONNULL ut32 *v, size_t n, RZ_NONNULL const ut32 key[RZ_XXTEA_KEY_WORDS]);

#ifdef __cplusplus
}
#endif

#endif
