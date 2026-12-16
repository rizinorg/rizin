// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_lib.h>
#include <rz_crypto.h>
#include <rz_util.h>
#include <aes.h>

typedef struct aes_ctr_context_t {
	struct aes_ctx st;
	bool key_set;
	bool iv_set;
	ut8 counter[AES_BLOCK_SIZE];
	ut8 keystream[AES_BLOCK_SIZE];
	size_t keystream_offset;
} AesCtrCtx;

static void aes_ctr_encrypt_block(struct aes_ctx *ctx, const ut8 *in, ut8 *out) {
	switch (ctx->key_size) {
	case AES128_KEY_SIZE:
		aes128_encrypt(&ctx->u.ctx128, AES_BLOCK_SIZE, out, in);
		break;
	case AES192_KEY_SIZE:
		aes192_encrypt(&ctx->u.ctx192, AES_BLOCK_SIZE, out, in);
		break;
	case AES256_KEY_SIZE:
		aes256_encrypt(&ctx->u.ctx256, AES_BLOCK_SIZE, out, in);
		break;
	default:
		rz_warn_if_reached();
		break;
	}
}

static void aes_ctr_increment_counter(ut8 counter[AES_BLOCK_SIZE]) {
	for (int i = AES_BLOCK_SIZE - 1; i >= 0; i--) {
		counter[i]++;
		if (counter[i] != 0) {
			break;
		}
	}
}

static bool aes_ctr_set_key(RzCrypto *cry, const ut8 *key, int keylen, int mode, int direction) {
	rz_return_val_if_fail(cry && cry->user && key, false);
	(void)mode;

	if (keylen != AES128_KEY_SIZE && keylen != AES192_KEY_SIZE && keylen != AES256_KEY_SIZE) {
		return false;
	}

	AesCtrCtx *ctx = (AesCtrCtx *)cry->user;
	ctx->st.key_size = keylen;
	// CTR mode always uses the AES block encryption function for both encryption and decryption.
	switch (keylen) {
	case AES128_KEY_SIZE:
		aes128_set_encrypt_key(&ctx->st.u.ctx128, key);
		break;
	case AES192_KEY_SIZE:
		aes192_set_encrypt_key(&ctx->st.u.ctx192, key);
		break;
	case AES256_KEY_SIZE:
		aes256_set_encrypt_key(&ctx->st.u.ctx256, key);
		break;
	default:
		rz_warn_if_reached();
		return false;
	}

	ctx->key_set = true;
	ctx->keystream_offset = AES_BLOCK_SIZE;
	cry->dir = direction;
	return true;
}

static int aes_ctr_get_key_size(RzCrypto *cry) {
	rz_return_val_if_fail(cry && cry->user, 0);
	AesCtrCtx *ctx = (AesCtrCtx *)cry->user;
	return ctx->st.key_size;
}

static bool aes_ctr_set_iv(RzCrypto *cry, const ut8 *iv_src, int ivlen) {
	rz_return_val_if_fail(cry && cry->user && iv_src, false);

	if (ivlen != AES_BLOCK_SIZE) {
		return false;
	}

	AesCtrCtx *ctx = (AesCtrCtx *)cry->user;
	memcpy(ctx->counter, iv_src, AES_BLOCK_SIZE);
	ctx->iv_set = true;
	ctx->keystream_offset = AES_BLOCK_SIZE;
	return true;
}

static bool aes_ctr_use(const char *algo) {
	return algo && !strcmp(algo, "aes-ctr");
}

static bool aes_ctr_update(RzCrypto *cry, const ut8 *buf, int len) {
	rz_return_val_if_fail(cry && cry->user, false);
	if (len < 0) {
		return false;
	}

	AesCtrCtx *ctx = (AesCtrCtx *)cry->user;
	if (!ctx->key_set) {
		RZ_LOG_ERROR("aes-ctr: key not set\n");
		return false;
	}
	if (!ctx->iv_set) {
		RZ_LOG_ERROR("aes-ctr: IV not set (16 bytes required)\n");
		return false;
	}
	if (len == 0) {
		return true;
	}
	if (!buf) {
		return false;
	}

	ut8 *obuf = malloc((size_t)len);
	if (!obuf) {
		return false;
	}

	size_t pos = 0;
	while (pos < (size_t)len) {
		if (ctx->keystream_offset == AES_BLOCK_SIZE) {
			aes_ctr_encrypt_block(&ctx->st, ctx->counter, ctx->keystream);
			aes_ctr_increment_counter(ctx->counter);
			ctx->keystream_offset = 0;
		}
		size_t chunk = RZ_MIN((size_t)len - pos, AES_BLOCK_SIZE - ctx->keystream_offset);
		for (size_t i = 0; i < chunk; i++) {
			obuf[pos + i] = buf[pos + i] ^ ctx->keystream[ctx->keystream_offset + i];
		}
		ctx->keystream_offset += chunk;
		pos += chunk;
	}

	rz_crypto_append(cry, obuf, len);
	free(obuf);
	return true;
}

static bool aes_ctr_final(RzCrypto *cry, const ut8 *buf, int len) {
	return aes_ctr_update(cry, buf, len);
}

static bool aes_ctr_init(RzCrypto *cry) {
	rz_return_val_if_fail(cry, false);
	AesCtrCtx *ctx = RZ_NEW0(AesCtrCtx);
	if (!ctx) {
		return false;
	}
	ctx->keystream_offset = AES_BLOCK_SIZE;
	cry->user = ctx;
	return true;
}

static bool aes_ctr_fini(RzCrypto *cry) {
	rz_return_val_if_fail(cry, false);
	if (cry->user) {
		memset(cry->user, 0, sizeof(AesCtrCtx));
		RZ_FREE(cry->user);
	}
	return true;
}

RzCryptoPlugin rz_crypto_plugin_aes_ctr = {
	.name = "aes-ctr",
	.author = "doomedraven",
	.license = "LGPL-3",
	.description = "AES symmetric-key block cipher (CTR stream mode)",
	.set_key = aes_ctr_set_key,
	.get_key_size = aes_ctr_get_key_size,
	.set_iv = aes_ctr_set_iv,
	.use = aes_ctr_use,
	.update = aes_ctr_update,
	.final = aes_ctr_final,
	.init = aes_ctr_init,
	.fini = aes_ctr_fini,
};

#ifndef RZ_PLUGIN_INCORE
RZ_API RzLibStruct rizin_plugin = {
	.type = RZ_LIB_TYPE_CRYPTO,
	.data = &rz_crypto_plugin_aes_ctr,
	.version = RZ_VERSION
};
#endif
