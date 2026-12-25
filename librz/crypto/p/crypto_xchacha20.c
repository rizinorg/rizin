// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_crypto.h>
#include <rz_crypto/rz_chacha20.h>
#include <rz_endian.h>
#include <rz_lib.h>

#define XCHACHA20_COUNTER_BYTES       sizeof(ut32)
#define XCHACHA20_SUBNONCE_ZERO_BYTES 4
#define XCHACHA20_SUBNONCE_TAIL_BYTES 8

typedef struct xchacha20_ctx_t {
	ut8 raw_key[RZ_CHACHA20_KEY_SIZE];
	ut8 raw_nonce[RZ_XCHACHA20_NONCE_SIZE];
	ut8 subkey[RZ_CHACHA20_KEY_SIZE];
	ut8 subnonce[RZ_CHACHA20_NONCE_SIZE];
	ut32 counter;
	bool key_set;
	bool iv_set;
	bool counter_exhausted;
	ut8 keystream[RZ_CHACHA20_BLOCK_SIZE];
	size_t ks_pos;
} Xchacha20Ctx;

static void xchacha20_rekey(Xchacha20Ctx *ctx) {
	ctx->counter_exhausted = false;
	ctx->ks_pos = RZ_CHACHA20_BLOCK_SIZE;
	if (!ctx->key_set || !ctx->iv_set) {
		return;
	}
	rz_hchacha20(ctx->raw_key, ctx->raw_nonce, ctx->subkey);
	memset(ctx->subnonce, 0, XCHACHA20_SUBNONCE_ZERO_BYTES);
	memcpy(ctx->subnonce + XCHACHA20_SUBNONCE_ZERO_BYTES,
		ctx->raw_nonce + RZ_HCHACHA20_NONCE_SIZE, XCHACHA20_SUBNONCE_TAIL_BYTES);
}

static bool xchacha20_next_block(Xchacha20Ctx *ctx) {
	if (ctx->counter_exhausted) {
		RZ_LOG_ERROR("xchacha20: 32-bit block counter exhausted\n");
		return false;
	}
	memset(ctx->keystream, 0, sizeof(ctx->keystream));
	if (!rz_chacha20_crypt(ctx->subkey, ctx->subnonce, ctx->counter,
		    ctx->keystream, ctx->keystream, sizeof(ctx->keystream))) {
		return false;
	}
	if (ctx->counter == UT32_MAX) {
		ctx->counter_exhausted = true;
	} else {
		ctx->counter++;
	}
	ctx->ks_pos = 0;
	return true;
}

static bool xchacha20_set_key(RzCrypto *cry, const ut8 *key, int keylen, int mode, int direction) {
	rz_return_val_if_fail(cry && cry->user && key, false);
	(void)mode;
	if (keylen != RZ_CHACHA20_KEY_SIZE) {
		RZ_LOG_ERROR("xchacha20: key size must be %d bytes (got %d)\n",
			RZ_CHACHA20_KEY_SIZE, keylen);
		return false;
	}
	Xchacha20Ctx *ctx = (Xchacha20Ctx *)cry->user;
	memcpy(ctx->raw_key, key, RZ_CHACHA20_KEY_SIZE);
	ctx->key_set = true;
	xchacha20_rekey(ctx);
	cry->dir = direction;
	return true;
}

static int xchacha20_get_key_size(RzCrypto *cry) {
	rz_return_val_if_fail(cry && cry->user, 0);
	const Xchacha20Ctx *ctx = (const Xchacha20Ctx *)cry->user;
	return ctx->key_set ? RZ_CHACHA20_KEY_SIZE : 0;
}

static bool xchacha20_set_iv(RzCrypto *cry, const ut8 *iv, int ivlen) {
	rz_return_val_if_fail(cry && cry->user && iv, false);
	Xchacha20Ctx *ctx = (Xchacha20Ctx *)cry->user;
	if (ivlen == RZ_XCHACHA20_NONCE_SIZE) {
		ctx->counter = 0;
		memcpy(ctx->raw_nonce, iv, RZ_XCHACHA20_NONCE_SIZE);
		ctx->iv_set = true;
		xchacha20_rekey(ctx);
		return true;
	}
	if (ivlen == RZ_XCHACHA20_IV_COUNTER_SIZE) {
		ctx->counter = rz_read_le32(iv);
		memcpy(ctx->raw_nonce, iv + XCHACHA20_COUNTER_BYTES, RZ_XCHACHA20_NONCE_SIZE);
		ctx->iv_set = true;
		xchacha20_rekey(ctx);
		return true;
	}
	RZ_LOG_ERROR("xchacha20: IV size must be %d (nonce) or %d (le32 counter + nonce) bytes (got %d)\n",
		RZ_XCHACHA20_NONCE_SIZE, RZ_XCHACHA20_IV_COUNTER_SIZE, ivlen);
	return false;
}

static bool xchacha20_use(const char *algo) {
	return algo && RZ_STR_EQ(algo, "xchacha20");
}

static bool xchacha20_update(RzCrypto *cry, const ut8 *buf, int len) {
	rz_return_val_if_fail(cry && cry->user, false);
	if (len < 0 || (len > 0 && !buf)) {
		return false;
	}
	if (len == 0) {
		return true;
	}
	Xchacha20Ctx *ctx = (Xchacha20Ctx *)cry->user;
	if (!ctx->key_set) {
		RZ_LOG_ERROR("xchacha20: key not set\n");
		return false;
	}
	if (!ctx->iv_set) {
		RZ_LOG_ERROR("xchacha20: IV/nonce not set\n");
		return false;
	}
	ut8 *obuf = malloc((size_t)len);
	if (!obuf) {
		return false;
	}
	size_t off = 0;
	size_t ulen = (size_t)len;
	bool ok = true;
	while (off < ulen) {
		if (ctx->ks_pos >= RZ_CHACHA20_BLOCK_SIZE) {
			if (!xchacha20_next_block(ctx)) {
				ok = false;
				break;
			}
		}
		size_t avail = RZ_CHACHA20_BLOCK_SIZE - ctx->ks_pos;
		size_t chunk = RZ_MIN(avail, ulen - off);
		for (size_t i = 0; i < chunk; i++) {
			obuf[off + i] = buf[off + i] ^ ctx->keystream[ctx->ks_pos + i];
		}
		ctx->ks_pos += chunk;
		off += chunk;
	}
	if (ok) {
		rz_crypto_append(cry, obuf, len);
	}
	free(obuf);
	return ok;
}

static bool xchacha20_final(RzCrypto *cry, const ut8 *buf, int len) {
	rz_return_val_if_fail(cry && cry->user, false);
	if (len == 0) {
		return true;
	}
	return xchacha20_update(cry, buf, len);
}

static bool xchacha20_init(RzCrypto *cry) {
	rz_return_val_if_fail(cry, false);
	Xchacha20Ctx *ctx = RZ_NEW0(Xchacha20Ctx);
	if (!ctx) {
		return false;
	}
	ctx->ks_pos = RZ_CHACHA20_BLOCK_SIZE;
	cry->user = ctx;
	return true;
}

static bool xchacha20_fini(RzCrypto *cry) {
	rz_return_val_if_fail(cry, false);
	if (cry->user) {
		memset(cry->user, 0, sizeof(Xchacha20Ctx));
		RZ_FREE(cry->user);
	}
	return true;
}

RzCryptoPlugin rz_crypto_plugin_xchacha20 = {
	.name = "xchacha20",
	.author = "doomedraven",
	.license = "LGPL-3",
	.description = "XChaCha20 extended-nonce stream cipher (draft-irtf-cfrg-xchacha)",
	.set_key = xchacha20_set_key,
	.get_key_size = xchacha20_get_key_size,
	.set_iv = xchacha20_set_iv,
	.use = xchacha20_use,
	.update = xchacha20_update,
	.final = xchacha20_final,
	.init = xchacha20_init,
	.fini = xchacha20_fini,
};

#ifndef RZ_PLUGIN_INCORE
RZ_API RzLibStruct rizin_plugin = {
	.type = RZ_LIB_TYPE_CRYPTO,
	.data = &rz_crypto_plugin_xchacha20,
	.version = RZ_VERSION
};
#endif
