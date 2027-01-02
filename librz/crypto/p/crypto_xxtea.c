// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_lib.h>
#include <rz_crypto.h>
#include <rz_crypto/rz_xxtea.h>
#include <rz_endian.h>
#include <rz_util.h>
#include <limits.h>

#define XXTEA_DELTA           0x9e3779b9U
#define XXTEA_BASE_ROUNDS     6
#define XXTEA_ROUNDS_DIVIDEND 52
#define XXTEA_KEY_INDEX_MASK  3U
#define XXTEA_SUM_SHIFT       2
#define XXTEA_Z_RSHIFT        5
#define XXTEA_Y_LSHIFT        2
#define XXTEA_Y_RSHIFT        3
#define XXTEA_Z_LSHIFT        4
#define XXTEA_INIT_BUF_CAP    64

#define XXTEA_MX(z, y, sum, key, p, e) \
	(((((z) >> XXTEA_Z_RSHIFT) ^ ((y) << XXTEA_Y_LSHIFT)) + \
		 (((y) >> XXTEA_Y_RSHIFT) ^ ((z) << XXTEA_Z_LSHIFT))) ^ \
		(((sum) ^ (y)) + ((key)[((p) & XXTEA_KEY_INDEX_MASK) ^ (e)] ^ (z))))

typedef struct xxtea_context_t {
	ut32 key[RZ_XXTEA_KEY_WORDS];
	bool key_set;
	ut8 *buf;
	size_t buf_len;
	size_t buf_cap;
} XxteaCtx;

/**
 * \brief Encrypt an array of 32-bit words in-place using XXTEA (Corrected Block TEA).
 *
 * \param v Array of at least 2 32-bit words to encrypt in-place.
 * \param n Number of 32-bit words in \p v (must be >= 2).
 * \param key Four 32-bit key words.
 * \return true on success, false on invalid arguments.
 */
RZ_API bool rz_xxtea_encrypt(RZ_NONNULL ut32 *v, size_t n, RZ_NONNULL const ut32 key[RZ_XXTEA_KEY_WORDS]) {
	rz_return_val_if_fail(v && key, false);
	if (n < RZ_XXTEA_MIN_WORDS) {
		return false;
	}

	size_t rounds = XXTEA_BASE_ROUNDS + XXTEA_ROUNDS_DIVIDEND / n;
	ut32 sum = 0;
	ut32 z = v[n - 1];

	while (rounds-- > 0) {
		sum += XXTEA_DELTA;
		ut32 e = (sum >> XXTEA_SUM_SHIFT) & XXTEA_KEY_INDEX_MASK;
		for (size_t p = 0; p < n - 1; p++) {
			ut32 y = v[p + 1];
			z = v[p] += XXTEA_MX(z, y, sum, key, p, e);
		}
		ut32 y = v[0];
		z = v[n - 1] += XXTEA_MX(z, y, sum, key, n - 1, e);
	}
	return true;
}

/**
 * \brief Decrypt an array of 32-bit words in-place using XXTEA (Corrected Block TEA).
 *
 * \param v Array of at least 2 32-bit words to decrypt in-place.
 * \param n Number of 32-bit words in \p v (must be >= 2).
 * \param key Four 32-bit key words.
 * \return true on success, false on invalid arguments.
 */
RZ_API bool rz_xxtea_decrypt(RZ_NONNULL ut32 *v, size_t n, RZ_NONNULL const ut32 key[RZ_XXTEA_KEY_WORDS]) {
	rz_return_val_if_fail(v && key, false);
	if (n < RZ_XXTEA_MIN_WORDS) {
		return false;
	}

	size_t rounds = XXTEA_BASE_ROUNDS + XXTEA_ROUNDS_DIVIDEND / n;
	ut32 sum = (ut32)(rounds * XXTEA_DELTA);
	ut32 y = v[0];

	while (rounds-- > 0) {
		ut32 e = (sum >> XXTEA_SUM_SHIFT) & XXTEA_KEY_INDEX_MASK;
		for (size_t p = n - 1; p > 0; p--) {
			ut32 z = v[p - 1];
			y = v[p] -= XXTEA_MX(z, y, sum, key, p, e);
		}
		ut32 z = v[n - 1];
		y = v[0] -= XXTEA_MX(z, y, sum, key, 0, e);
		sum -= XXTEA_DELTA;
	}
	return true;
}

static bool xxtea_buffer_append(XxteaCtx *ctx, const ut8 *data, size_t len) {
	if (len > SIZE_MAX - ctx->buf_len) {
		return false;
	}
	size_t needed = ctx->buf_len + len;
	if (needed > ctx->buf_cap) {
		size_t new_cap = ctx->buf_cap ? ctx->buf_cap : XXTEA_INIT_BUF_CAP;
		while (new_cap < needed) {
			if (new_cap > SIZE_MAX / 2) {
				new_cap = needed;
				break;
			}
			new_cap *= 2;
		}
		ut8 *new_buf = realloc(ctx->buf, new_cap);
		if (!new_buf) {
			return false;
		}
		ctx->buf = new_buf;
		ctx->buf_cap = new_cap;
	}
	memcpy(ctx->buf + ctx->buf_len, data, len);
	ctx->buf_len += len;
	return true;
}

static bool xxtea_set_key(RzCrypto *cry, const ut8 *key, int keylen, int mode, int direction) {
	rz_return_val_if_fail(cry && cry->user && key, false);
	(void)mode;

	if (keylen != RZ_XXTEA_KEY_SIZE) {
		return false;
	}

	XxteaCtx *ctx = (XxteaCtx *)cry->user;
	for (size_t i = 0; i < RZ_XXTEA_KEY_WORDS; i++) {
		ctx->key[i] = rz_read_le32(key + i * RZ_XXTEA_WORD_SIZE);
	}
	ctx->key_set = true;
	ctx->buf_len = 0;
	cry->dir = direction;
	return true;
}

static int xxtea_get_key_size(RzCrypto *cry) {
	rz_return_val_if_fail(cry && cry->user, 0);
	XxteaCtx *ctx = (XxteaCtx *)cry->user;
	return ctx->key_set ? RZ_XXTEA_KEY_SIZE : 0;
}

static bool xxtea_use(const char *algo) {
	return algo && !strcmp(algo, "xxtea");
}

static bool xxtea_update(RzCrypto *cry, const ut8 *buf, int len) {
	rz_return_val_if_fail(cry && cry->user, false);
	if (len < 0) {
		return false;
	}

	XxteaCtx *ctx = (XxteaCtx *)cry->user;
	if (!ctx->key_set) {
		RZ_LOG_ERROR("xxtea: key not set\n");
		return false;
	}
	if (len == 0) {
		return true;
	}
	if (!buf) {
		return false;
	}

	return xxtea_buffer_append(ctx, buf, (size_t)len);
}

static bool xxtea_final(RzCrypto *cry, const ut8 *buf, int len) {
	rz_return_val_if_fail(cry && cry->user, false);
	if (len < 0) {
		return false;
	}

	XxteaCtx *ctx = (XxteaCtx *)cry->user;
	if (!ctx->key_set) {
		RZ_LOG_ERROR("xxtea: key not set\n");
		return false;
	}
	if (len > 0) {
		if (!buf || !xxtea_buffer_append(ctx, buf, (size_t)len)) {
			return false;
		}
	}

	if (ctx->buf_len < RZ_XXTEA_MIN_BLOCK_SIZE || (ctx->buf_len % RZ_XXTEA_WORD_SIZE) != 0 || ctx->buf_len > (size_t)INT_MAX) {
		RZ_LOG_ERROR("xxtea: input length (%" PFMTSZu ") must be at least %d bytes and a multiple of %d\n",
			ctx->buf_len, RZ_XXTEA_MIN_BLOCK_SIZE, RZ_XXTEA_WORD_SIZE);
		ctx->buf_len = 0;
		return false;
	}

	size_t n = ctx->buf_len / RZ_XXTEA_WORD_SIZE;
	ut32 *words = RZ_NEWS(ut32, n);
	ut8 *out = malloc(ctx->buf_len);
	if (!words || !out) {
		free(words);
		free(out);
		return false;
	}

	for (size_t i = 0; i < n; i++) {
		words[i] = rz_read_le32(ctx->buf + i * RZ_XXTEA_WORD_SIZE);
	}

	bool ok = (cry->dir == RZ_CRYPTO_DIR_ENCRYPT)
		? rz_xxtea_encrypt(words, n, ctx->key)
		: rz_xxtea_decrypt(words, n, ctx->key);

	if (ok) {
		for (size_t i = 0; i < n; i++) {
			rz_write_le32(out + i * RZ_XXTEA_WORD_SIZE, words[i]);
		}
		rz_crypto_append(cry, out, (int)ctx->buf_len);
	}

	memset(words, 0, n * sizeof(ut32));
	memset(out, 0, ctx->buf_len);
	free(words);
	free(out);
	if (ctx->buf) {
		memset(ctx->buf, 0, ctx->buf_len);
	}
	ctx->buf_len = 0;
	return ok;
}

static bool xxtea_init(RzCrypto *cry) {
	rz_return_val_if_fail(cry, false);
	cry->user = RZ_NEW0(XxteaCtx);
	return cry->user != NULL;
}

static bool xxtea_fini(RzCrypto *cry) {
	rz_return_val_if_fail(cry, false);
	if (cry->user) {
		XxteaCtx *ctx = (XxteaCtx *)cry->user;
		if (ctx->buf) {
			memset(ctx->buf, 0, ctx->buf_cap);
			free(ctx->buf);
		}
		memset(ctx, 0, sizeof(XxteaCtx));
		RZ_FREE(cry->user);
	}
	return true;
}

RzCryptoPlugin rz_crypto_plugin_xxtea = {
	.name = "xxtea",
	.author = "doomedraven",
	.license = "LGPL-3",
	.description = "XXTEA (Corrected Block TEA) symmetric-key block cipher",
	.set_key = xxtea_set_key,
	.get_key_size = xxtea_get_key_size,
	.use = xxtea_use,
	.update = xxtea_update,
	.final = xxtea_final,
	.init = xxtea_init,
	.fini = xxtea_fini,
};

#ifndef RZ_PLUGIN_INCORE
RZ_API RzLibStruct rizin_plugin = {
	.type = RZ_LIB_TYPE_CRYPTO,
	.data = &rz_crypto_plugin_xxtea,
	.version = RZ_VERSION
};
#endif
