// SPDX-FileCopyrightText: 2026 Hitesh Chandra <hiteshchandra2703@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_lib.h>
#include <rz_crypto.h>
#include "crypto_kuznyechik_algo.h"

static bool kuznyechik_ecb_set_key(RzCrypto *cry, const ut8 *key, int keylen, int mode, int direction) {
	rz_return_val_if_fail(cry->user && key, false);
	kuznyechik_state_t *st = (kuznyechik_state_t *)cry->user;

	if (keylen != KUZNYECHIK_KEY_SIZE) {
		return false;
	}
	kuznyechik_set_key(st, key);
	cry->dir = direction;
	return true;
}

static int kuznyechik_ecb_get_key_size(RzCrypto *cry) {
	return KUZNYECHIK_KEY_SIZE;
}

static bool kuznyechik_ecb_use(const char *algo) {
	return !strcmp(algo, "kuznyechik-ecb");
}

static bool kuznyechik_ecb_update(RzCrypto *cry, const ut8 *buf, int len) {
	rz_return_val_if_fail(cry->user, false);
	kuznyechik_state_t *st = (kuznyechik_state_t *)cry->user;
	if (len < 1) {
		return false;
	}

	// Pad the last block with zeros
	const int diff = (KUZNYECHIK_BLOCK_SIZE - (len % KUZNYECHIK_BLOCK_SIZE)) % KUZNYECHIK_BLOCK_SIZE;
	const int size = len + diff;

	ut8 *obuf = RZ_NEWS0(ut8, size);
	if (!obuf) {
		return false;
	}
	memcpy(obuf, buf, len);

	for (int i = 0; i < size; i += KUZNYECHIK_BLOCK_SIZE) {
		if (cry->dir == RZ_CRYPTO_DIR_ENCRYPT) {
			kuznyechik_encrypt(st, obuf + i, obuf + i);
		} else {
			kuznyechik_decrypt(st, obuf + i, obuf + i);
		}
	}

	rz_crypto_append(cry, obuf, size);
	free(obuf);
	return true;
}

static bool kuznyechik_ecb_final(RzCrypto *cry, const ut8 *buf, int len) {
	return kuznyechik_ecb_update(cry, buf, len);
}

static bool kuznyechik_ecb_init(RzCrypto *cry) {
	rz_return_val_if_fail(cry, false);

	cry->user = RZ_NEW0(kuznyechik_state_t);
	return cry->user != NULL;
}

static bool kuznyechik_ecb_fini(RzCrypto *cry) {
	rz_return_val_if_fail(cry, false);

	free(cry->user);
	return true;
}

RzCryptoPlugin rz_crypto_plugin_kuznyechik = {
	.name = "kuznyechik-ecb",
	.author = "Hitesh Chandra",
	.license = "LGPL-3",
	.description = "Kuznyechik symmetric-key block cipher (ECB block mode)",
	.set_key = kuznyechik_ecb_set_key,
	.get_key_size = kuznyechik_ecb_get_key_size,
	.use = kuznyechik_ecb_use,
	.update = kuznyechik_ecb_update,
	.final = kuznyechik_ecb_final,
	.init = kuznyechik_ecb_init,
	.fini = kuznyechik_ecb_fini,
};

#ifndef RZ_PLUGIN_INCORE
RZ_API RzLibStruct rizin_plugin = {
	.type = RZ_LIB_TYPE_CRYPTO,
	.data = &rz_crypto_plugin_kuznyechik,
	.version = RZ_VERSION
};
#endif
