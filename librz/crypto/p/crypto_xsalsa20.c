// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_crypto.h>
#include <rz_crypto/rz_salsa20.h>
#include <rz_endian.h>
#include <rz_lib.h>

typedef struct xsalsa20_ctx_t {
	ut8 raw_key[RZ_SALSA20_KEY256_SIZE];
	ut8 raw_nonce[RZ_XSALSA20_NONCE_SIZE];
	ut8 subkey[RZ_SALSA20_KEY256_SIZE];
	ut64 counter;
	bool key_set;
	bool iv_set;
	bool counter_exhausted;
	ut8 keystream[RZ_SALSA20_BLOCK_SIZE];
	size_t ks_pos;
} Xsalsa20Ctx;

static void xsalsa20_rekey(Xsalsa20Ctx *ctx) {
	ctx->counter_exhausted = false;
	ctx->ks_pos = RZ_SALSA20_BLOCK_SIZE;
	if (!ctx->key_set || !ctx->iv_set) {
		return;
	}
	rz_hsalsa20(ctx->raw_key, ctx->raw_nonce, ctx->subkey);
}

static bool xsalsa20_next_block(Xsalsa20Ctx *ctx) {
	memset(ctx->keystream, 0, sizeof(ctx->keystream));
	if (!rz_salsa20_crypt(ctx->subkey, sizeof(ctx->subkey),
		    ctx->raw_nonce + RZ_HSALSA20_NONCE_SIZE, ctx->counter,
		    ctx->keystream, ctx->keystream, sizeof(ctx->keystream))) {
		return false;
	}
	if (ctx->counter == UT64_MAX) {
		ctx->counter_exhausted = true;
	} else {
		ctx->counter++;
	}
	ctx->ks_pos = 0;
	return true;
}

static bool xsalsa20_set_key(RzCrypto *cry, const ut8 *key, int keylen, int mode, int direction) {
	rz_return_val_if_fail(cry && cry->user && key, false);
	(void)mode;
	if (keylen != RZ_SALSA20_KEY256_SIZE) {
		RZ_LOG_ERROR("xsalsa20: key size must be %d bytes (got %d)\n",
			RZ_SALSA20_KEY256_SIZE, keylen);
		return false;
	}
	Xsalsa20Ctx *ctx = (Xsalsa20Ctx *)cry->user;
	memcpy(ctx->raw_key, key, RZ_SALSA20_KEY256_SIZE);
	ctx->key_set = true;
	xsalsa20_rekey(ctx);
	cry->dir = direction;
	return true;
}

static int xsalsa20_get_key_size(RzCrypto *cry) {
	rz_return_val_if_fail(cry && cry->user, 0);
	const Xsalsa20Ctx *ctx = (const Xsalsa20Ctx *)cry->user;
	return ctx->key_set ? RZ_SALSA20_KEY256_SIZE : 0;
}

static bool xsalsa20_set_iv(RzCrypto *cry, const ut8 *iv, int ivlen) {
	rz_return_val_if_fail(cry && cry->user && iv, false);
	Xsalsa20Ctx *ctx = (Xsalsa20Ctx *)cry->user;
	if (ivlen == RZ_XSALSA20_NONCE_SIZE) {
		ctx->counter = 0;
		memcpy(ctx->raw_nonce, iv, RZ_XSALSA20_NONCE_SIZE);
		ctx->iv_set = true;
		xsalsa20_rekey(ctx);
		return true;
	}
	if (ivlen == RZ_XSALSA20_IV_COUNTER_SIZE) {
		memcpy(ctx->raw_nonce, iv, RZ_XSALSA20_NONCE_SIZE);
		ctx->counter = rz_read_le64(iv + RZ_XSALSA20_NONCE_SIZE);
		ctx->iv_set = true;
		xsalsa20_rekey(ctx);
		return true;
	}
	RZ_LOG_ERROR("xsalsa20: IV size must be %d (nonce) or %d (nonce + le64 counter) bytes (got %d)\n",
		RZ_XSALSA20_NONCE_SIZE, RZ_XSALSA20_IV_COUNTER_SIZE, ivlen);
	return false;
}

static bool xsalsa20_use(const char *algo) {
	return algo && RZ_STR_EQ(algo, "xsalsa20");
}

static bool xsalsa20_update(RzCrypto *cry, const ut8 *buf, int len) {
	rz_return_val_if_fail(cry && cry->user, false);
	if (len < 0 || (len > 0 && !buf)) {
		return false;
	}
	if (len == 0) {
		return true;
	}
	Xsalsa20Ctx *ctx = (Xsalsa20Ctx *)cry->user;
	if (!ctx->key_set) {
		RZ_LOG_ERROR("xsalsa20: key not set\n");
		return false;
	}
	if (!ctx->iv_set) {
		RZ_LOG_ERROR("xsalsa20: IV/nonce not set\n");
		return false;
	}
	size_t ulen = (size_t)len;
	size_t avail_ks = RZ_SALSA20_BLOCK_SIZE - ctx->ks_pos;
	size_t rem = ulen > avail_ks ? ulen - avail_ks : 0;
	size_t full_blocks = rem / RZ_SALSA20_BLOCK_SIZE;
	size_t tail = rem % RZ_SALSA20_BLOCK_SIZE;
	size_t needed_blocks = full_blocks + (tail > 0 ? 1 : 0);
	if (needed_blocks > 0 &&
		(ctx->counter_exhausted || (ut64)(needed_blocks - 1) > UT64_MAX - ctx->counter)) {
		RZ_LOG_ERROR("xsalsa20: 64-bit block counter exhausted\n");
		return false;
	}

	ut8 *obuf = malloc(ulen);
	if (!obuf) {
		return false;
	}
	size_t off = 0;

	if (avail_ks > 0) {
		size_t head = RZ_MIN(avail_ks, ulen);
		for (size_t i = 0; i < head; i++) {
			obuf[i] = buf[i] ^ ctx->keystream[ctx->ks_pos + i];
		}
		ctx->ks_pos += head;
		off += head;
	}

	bool ok = true;
	if (full_blocks > 0) {
		size_t full_bytes = full_blocks * RZ_SALSA20_BLOCK_SIZE;
		ok = rz_salsa20_crypt(ctx->subkey, sizeof(ctx->subkey),
			ctx->raw_nonce + RZ_HSALSA20_NONCE_SIZE, ctx->counter,
			buf + off, obuf + off, full_bytes);
		if (ok) {
			if ((ut64)(full_blocks - 1) == UT64_MAX - ctx->counter) {
				ctx->counter = UT64_MAX;
				ctx->counter_exhausted = true;
			} else {
				ctx->counter += (ut64)full_blocks;
			}
			off += full_bytes;
		}
	}

	if (ok && tail > 0) {
		ok = xsalsa20_next_block(ctx);
		if (ok) {
			for (size_t i = 0; i < tail; i++) {
				obuf[off + i] = buf[off + i] ^ ctx->keystream[i];
			}
			ctx->ks_pos = tail;
		}
	}

	if (ok) {
		rz_crypto_append(cry, obuf, len);
	}
	free(obuf);
	return ok;
}

static bool xsalsa20_final(RzCrypto *cry, const ut8 *buf, int len) {
	rz_return_val_if_fail(cry && cry->user, false);
	if (len == 0) {
		return true;
	}
	return xsalsa20_update(cry, buf, len);
}

static bool xsalsa20_init(RzCrypto *cry) {
	rz_return_val_if_fail(cry, false);
	Xsalsa20Ctx *ctx = RZ_NEW0(Xsalsa20Ctx);
	if (!ctx) {
		return false;
	}
	ctx->ks_pos = RZ_SALSA20_BLOCK_SIZE;
	cry->user = ctx;
	return true;
}

static bool xsalsa20_fini(RzCrypto *cry) {
	rz_return_val_if_fail(cry, false);
	if (cry->user) {
		memset(cry->user, 0, sizeof(Xsalsa20Ctx));
		RZ_FREE(cry->user);
	}
	return true;
}

RzCryptoPlugin rz_crypto_plugin_xsalsa20 = {
	.name = "xsalsa20",
	.author = "doomedraven",
	.license = "LGPL-3",
	.description = "XSalsa20 extended-nonce stream cipher",
	.set_key = xsalsa20_set_key,
	.get_key_size = xsalsa20_get_key_size,
	.set_iv = xsalsa20_set_iv,
	.use = xsalsa20_use,
	.update = xsalsa20_update,
	.final = xsalsa20_final,
	.init = xsalsa20_init,
	.fini = xsalsa20_fini,
};

#ifndef RZ_PLUGIN_INCORE
RZ_API RzLibStruct rizin_plugin = {
	.type = RZ_LIB_TYPE_CRYPTO,
	.data = &rz_crypto_plugin_xsalsa20,
	.version = RZ_VERSION
};
#endif
