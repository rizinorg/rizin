// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <limits.h>
#include <rz_crypto.h>
#include <rz_crypto/rz_salsa20.h>
#include <rz_endian.h>
#include <rz_lib.h>

#define SALSA20_STATE_WORDS    16
#define SALSA20_KEY_HALF_WORDS 4
#define SALSA20_NONCE_WORDS    2
#define HSALSA20_NONCE_WORDS   4
#define SALSA20_DOUBLE_ROUNDS  10
#define SALSA20_COUNTER_SHIFT  32U

/* "expand 32-byte k" in little-endian words (sigma). */
#define SALSA20_SIGMA_0 0x61707865U
#define SALSA20_SIGMA_1 0x3320646eU
#define SALSA20_SIGMA_2 0x79622d32U
#define SALSA20_SIGMA_3 0x6b206574U

/* "expand 16-byte k" in little-endian words (tau). */
#define SALSA20_TAU_0 0x61707865U
#define SALSA20_TAU_1 0x3120646eU
#define SALSA20_TAU_2 0x79622d36U
#define SALSA20_TAU_3 0x6b206574U

#define SALSA20_ROT_7  7U
#define SALSA20_ROT_9  9U
#define SALSA20_ROT_13 13U
#define SALSA20_ROT_18 18U

#define SALSA20_KEY1_OFFSET    1
#define SALSA20_NONCE_OFFSET   6
#define SALSA20_COUNTER_LO_IDX 8
#define SALSA20_COUNTER_HI_IDX 9
#define SALSA20_KEY2_OFFSET    11

#define HSALSA20_OUT_WORD_0 0
#define HSALSA20_OUT_WORD_1 5
#define HSALSA20_OUT_WORD_2 10
#define HSALSA20_OUT_WORD_3 15
#define HSALSA20_OUT_WORD_4 6
#define HSALSA20_OUT_WORD_5 7
#define HSALSA20_OUT_WORD_6 8
#define HSALSA20_OUT_WORD_7 9

typedef struct salsa20_ctx_t {
	ut32 consts[SALSA20_KEY_HALF_WORDS];
	ut32 key1[SALSA20_KEY_HALF_WORDS];
	ut32 key2[SALSA20_KEY_HALF_WORDS];
	ut32 nonce[SALSA20_NONCE_WORDS];
	ut64 counter;
	int key_size;
	bool key_set;
	bool iv_set;
	bool counter_exhausted;
	ut8 keystream[RZ_SALSA20_BLOCK_SIZE];
	size_t ks_pos;
} Salsa20Ctx;

static inline ut32 salsa20_rotl32(ut32 v, ut32 shift) {
	return (v << shift) | (v >> ((CHAR_BIT * sizeof(ut32)) - shift));
}

static inline void salsa20_quarter_round(ut32 *y0, ut32 *y1, ut32 *y2, ut32 *y3) {
	*y1 ^= salsa20_rotl32(*y0 + *y3, SALSA20_ROT_7);
	*y2 ^= salsa20_rotl32(*y1 + *y0, SALSA20_ROT_9);
	*y3 ^= salsa20_rotl32(*y2 + *y1, SALSA20_ROT_13);
	*y0 ^= salsa20_rotl32(*y3 + *y2, SALSA20_ROT_18);
}

static void salsa20_double_rounds(ut32 state[SALSA20_STATE_WORDS]) {
	for (size_t i = 0; i < SALSA20_DOUBLE_ROUNDS; i++) {
		/* Column rounds */
		salsa20_quarter_round(&state[0], &state[4], &state[8], &state[12]);
		salsa20_quarter_round(&state[5], &state[9], &state[13], &state[1]);
		salsa20_quarter_round(&state[10], &state[14], &state[2], &state[6]);
		salsa20_quarter_round(&state[15], &state[3], &state[7], &state[11]);
		/* Row rounds */
		salsa20_quarter_round(&state[0], &state[1], &state[2], &state[3]);
		salsa20_quarter_round(&state[5], &state[6], &state[7], &state[4]);
		salsa20_quarter_round(&state[10], &state[11], &state[8], &state[9]);
		salsa20_quarter_round(&state[15], &state[12], &state[13], &state[14]);
	}
}

static bool salsa20_load_key(Salsa20Ctx *ctx, const ut8 *key, size_t keylen) {
	if (keylen == RZ_SALSA20_KEY256_SIZE) {
		ctx->consts[0] = SALSA20_SIGMA_0;
		ctx->consts[1] = SALSA20_SIGMA_1;
		ctx->consts[2] = SALSA20_SIGMA_2;
		ctx->consts[3] = SALSA20_SIGMA_3;
		for (size_t i = 0; i < SALSA20_KEY_HALF_WORDS; i++) {
			ctx->key1[i] = rz_read_le32(key + i * sizeof(ut32));
			ctx->key2[i] = rz_read_le32(key + RZ_SALSA20_KEY128_SIZE + i * sizeof(ut32));
		}
	} else if (keylen == RZ_SALSA20_KEY128_SIZE) {
		ctx->consts[0] = SALSA20_TAU_0;
		ctx->consts[1] = SALSA20_TAU_1;
		ctx->consts[2] = SALSA20_TAU_2;
		ctx->consts[3] = SALSA20_TAU_3;
		for (size_t i = 0; i < SALSA20_KEY_HALF_WORDS; i++) {
			ctx->key1[i] = rz_read_le32(key + i * sizeof(ut32));
			ctx->key2[i] = ctx->key1[i];
		}
	} else {
		return false;
	}
	ctx->key_size = (int)keylen;
	ctx->key_set = true;
	ctx->counter_exhausted = false;
	ctx->ks_pos = RZ_SALSA20_BLOCK_SIZE;
	return true;
}

static void salsa20_load_nonce(Salsa20Ctx *ctx, const ut8 *nonce, ut64 counter) {
	for (size_t i = 0; i < SALSA20_NONCE_WORDS; i++) {
		ctx->nonce[i] = rz_read_le32(nonce + i * sizeof(ut32));
	}
	ctx->counter = counter;
	ctx->iv_set = true;
	ctx->counter_exhausted = false;
	ctx->ks_pos = RZ_SALSA20_BLOCK_SIZE;
}

static bool salsa20_next_block(Salsa20Ctx *ctx) {
	if (ctx->counter_exhausted) {
		RZ_LOG_ERROR("salsa20: 64-bit block counter exhausted\n");
		return false;
	}

	ut32 initial[SALSA20_STATE_WORDS];
	initial[0] = ctx->consts[0];
	for (size_t i = 0; i < SALSA20_KEY_HALF_WORDS; i++) {
		initial[SALSA20_KEY1_OFFSET + i] = ctx->key1[i];
		initial[SALSA20_KEY2_OFFSET + i] = ctx->key2[i];
	}
	initial[5] = ctx->consts[1];
	initial[SALSA20_NONCE_OFFSET] = ctx->nonce[0];
	initial[SALSA20_NONCE_OFFSET + 1] = ctx->nonce[1];
	initial[SALSA20_COUNTER_LO_IDX] = (ut32)ctx->counter;
	initial[SALSA20_COUNTER_HI_IDX] = (ut32)(ctx->counter >> SALSA20_COUNTER_SHIFT);
	initial[10] = ctx->consts[2];
	initial[15] = ctx->consts[3];

	ut32 state[SALSA20_STATE_WORDS];
	memcpy(state, initial, sizeof(state));
	salsa20_double_rounds(state);

	for (size_t i = 0; i < SALSA20_STATE_WORDS; i++) {
		rz_write_le32(ctx->keystream + i * sizeof(ut32), state[i] + initial[i]);
	}

	if (ctx->counter == UT64_MAX) {
		ctx->counter_exhausted = true;
	} else {
		ctx->counter++;
	}
	ctx->ks_pos = 0;
	return true;
}

static bool salsa20_xor_stream(Salsa20Ctx *ctx, const ut8 *in, ut8 *out, size_t len) {
	size_t off = 0;
	while (off < len) {
		if (ctx->ks_pos >= RZ_SALSA20_BLOCK_SIZE) {
			if (!salsa20_next_block(ctx)) {
				return false;
			}
		}
		size_t avail = RZ_SALSA20_BLOCK_SIZE - ctx->ks_pos;
		size_t chunk = RZ_MIN(avail, len - off);
		for (size_t i = 0; i < chunk; i++) {
			out[off + i] = in[off + i] ^ ctx->keystream[ctx->ks_pos + i];
		}
		ctx->ks_pos += chunk;
		off += chunk;
	}
	return true;
}

/**
 * \brief One-shot Salsa20 encryption/decryption (128-bit or 256-bit key).
 *
 * \param key     16-byte or 32-byte Salsa20 key.
 * \param keylen  Key length in bytes (16 or 32).
 * \param nonce   8-byte Salsa20 nonce.
 * \param counter Initial 64-bit block counter.
 * \param in      Input bytes (may alias \p out; may be NULL when \p len is 0).
 * \param out     Output buffer of at least \p len bytes (may be NULL when \p len is 0).
 * \param len     Number of bytes to process.
 * \return true on success, false if key length is invalid or the 64-bit counter overflows.
 */
RZ_API bool rz_salsa20_crypt(RZ_NONNULL const ut8 *key, size_t keylen, RZ_NONNULL const ut8 *nonce,
	ut64 counter, RZ_NULLABLE const ut8 *in, RZ_NULLABLE ut8 *out, size_t len) {
	rz_return_val_if_fail(key && nonce && (len == 0 || (in && out)), false);
	Salsa20Ctx ctx = { 0 };
	if (!salsa20_load_key(&ctx, key, keylen)) {
		return false;
	}
	if (len == 0) {
		memset(&ctx, 0, sizeof(ctx));
		return true;
	}
	salsa20_load_nonce(&ctx, nonce, counter);
	bool ok = salsa20_xor_stream(&ctx, in, out, len);
	memset(&ctx, 0, sizeof(ctx));
	return ok;
}

/**
 * \brief Derive a 32-byte HSalsa20 subkey from a 32-byte key and 16-byte nonce.
 *
 * \param key    32-byte input key.
 * \param nonce  16-byte input nonce.
 * \param subkey Output buffer of 32 bytes receiving the derived subkey.
 */
RZ_API void rz_hsalsa20(RZ_NONNULL const ut8 *key, RZ_NONNULL const ut8 *nonce, RZ_NONNULL ut8 *subkey) {
	rz_return_if_fail(key && nonce && subkey);
	ut32 state[SALSA20_STATE_WORDS];
	state[0] = SALSA20_SIGMA_0;
	for (size_t i = 0; i < SALSA20_KEY_HALF_WORDS; i++) {
		state[SALSA20_KEY1_OFFSET + i] = rz_read_le32(key + i * sizeof(ut32));
		state[SALSA20_KEY2_OFFSET + i] = rz_read_le32(key + RZ_SALSA20_KEY128_SIZE + i * sizeof(ut32));
	}
	state[5] = SALSA20_SIGMA_1;
	for (size_t i = 0; i < HSALSA20_NONCE_WORDS; i++) {
		state[SALSA20_NONCE_OFFSET + i] = rz_read_le32(nonce + i * sizeof(ut32));
	}
	state[10] = SALSA20_SIGMA_2;
	state[15] = SALSA20_SIGMA_3;

	salsa20_double_rounds(state);

	const size_t out_idx[] = {
		HSALSA20_OUT_WORD_0, HSALSA20_OUT_WORD_1, HSALSA20_OUT_WORD_2, HSALSA20_OUT_WORD_3,
		HSALSA20_OUT_WORD_4, HSALSA20_OUT_WORD_5, HSALSA20_OUT_WORD_6, HSALSA20_OUT_WORD_7
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(out_idx); i++) {
		rz_write_le32(subkey + i * sizeof(ut32), state[out_idx[i]]);
	}
	memset(state, 0, sizeof(state));
}

/**
 * \brief One-shot XSalsa20 encryption/decryption (256-bit key, 24-byte nonce).
 *
 * \param key     32-byte XSalsa20 key.
 * \param nonce   24-byte XSalsa20 nonce.
 * \param counter Initial 64-bit block counter.
 * \param in      Input bytes (may alias \p out; may be NULL when \p len is 0).
 * \param out     Output buffer of at least \p len bytes (may be NULL when \p len is 0).
 * \param len     Number of bytes to process.
 * \return true on success, false if arguments are invalid or the 64-bit counter overflows.
 */
RZ_API bool rz_xsalsa20_crypt(RZ_NONNULL const ut8 *key, RZ_NONNULL const ut8 *nonce, ut64 counter,
	RZ_NULLABLE const ut8 *in, RZ_NULLABLE ut8 *out, size_t len) {
	rz_return_val_if_fail(key && nonce && (len == 0 || (in && out)), false);
	if (len == 0) {
		return true;
	}
	ut8 subkey[RZ_SALSA20_KEY256_SIZE];
	rz_hsalsa20(key, nonce, subkey);
	bool ok = rz_salsa20_crypt(subkey, sizeof(subkey), nonce + RZ_HSALSA20_NONCE_SIZE,
		counter, in, out, len);
	memset(subkey, 0, sizeof(subkey));
	return ok;
}

static bool salsa20_set_key(RzCrypto *cry, const ut8 *key, int keylen, int mode, int direction) {
	rz_return_val_if_fail(cry && cry->user && key, false);
	(void)mode;
	Salsa20Ctx *ctx = (Salsa20Ctx *)cry->user;
	if (keylen < 0 || !salsa20_load_key(ctx, key, (size_t)keylen)) {
		RZ_LOG_ERROR("salsa20: key size must be %d or %d bytes (got %d)\n",
			RZ_SALSA20_KEY128_SIZE, RZ_SALSA20_KEY256_SIZE, keylen);
		return false;
	}
	cry->dir = direction;
	return true;
}

static int salsa20_get_key_size(RzCrypto *cry) {
	rz_return_val_if_fail(cry && cry->user, 0);
	const Salsa20Ctx *ctx = (const Salsa20Ctx *)cry->user;
	return ctx->key_set ? ctx->key_size : 0;
}

static bool salsa20_set_iv(RzCrypto *cry, const ut8 *iv, int ivlen) {
	rz_return_val_if_fail(cry && cry->user && iv, false);
	Salsa20Ctx *ctx = (Salsa20Ctx *)cry->user;
	if (ivlen == RZ_SALSA20_NONCE_SIZE) {
		salsa20_load_nonce(ctx, iv, 0);
		return true;
	}
	if (ivlen == RZ_SALSA20_IV_COUNTER_SIZE) {
		ut64 counter = rz_read_le64(iv + RZ_SALSA20_NONCE_SIZE);
		salsa20_load_nonce(ctx, iv, counter);
		return true;
	}
	RZ_LOG_ERROR("salsa20: IV size must be %d (nonce) or %d (nonce + le64 counter) bytes (got %d)\n",
		RZ_SALSA20_NONCE_SIZE, RZ_SALSA20_IV_COUNTER_SIZE, ivlen);
	return false;
}

static bool salsa20_use(const char *algo) {
	return algo && RZ_STR_EQ(algo, "salsa20");
}

static bool salsa20_update(RzCrypto *cry, const ut8 *buf, int len) {
	rz_return_val_if_fail(cry && cry->user, false);
	if (len < 0 || (len > 0 && !buf)) {
		return false;
	}
	if (len == 0) {
		return true;
	}
	Salsa20Ctx *ctx = (Salsa20Ctx *)cry->user;
	if (!ctx->key_set) {
		RZ_LOG_ERROR("salsa20: key not set\n");
		return false;
	}
	if (!ctx->iv_set) {
		RZ_LOG_ERROR("salsa20: IV/nonce not set\n");
		return false;
	}
	ut8 *obuf = malloc((size_t)len);
	if (!obuf) {
		return false;
	}
	bool ok = salsa20_xor_stream(ctx, buf, obuf, (size_t)len);
	if (ok) {
		rz_crypto_append(cry, obuf, len);
	}
	free(obuf);
	return ok;
}

static bool salsa20_final(RzCrypto *cry, const ut8 *buf, int len) {
	rz_return_val_if_fail(cry && cry->user, false);
	if (len == 0) {
		return true;
	}
	return salsa20_update(cry, buf, len);
}

static bool salsa20_init(RzCrypto *cry) {
	rz_return_val_if_fail(cry, false);
	Salsa20Ctx *ctx = RZ_NEW0(Salsa20Ctx);
	if (!ctx) {
		return false;
	}
	ctx->ks_pos = RZ_SALSA20_BLOCK_SIZE;
	cry->user = ctx;
	return true;
}

static bool salsa20_fini(RzCrypto *cry) {
	rz_return_val_if_fail(cry, false);
	if (cry->user) {
		memset(cry->user, 0, sizeof(Salsa20Ctx));
		RZ_FREE(cry->user);
	}
	return true;
}

RzCryptoPlugin rz_crypto_plugin_salsa20 = {
	.name = "salsa20",
	.author = "doomedraven",
	.license = "LGPL-3",
	.description = "Salsa20 symmetric-key stream cipher",
	.set_key = salsa20_set_key,
	.get_key_size = salsa20_get_key_size,
	.set_iv = salsa20_set_iv,
	.use = salsa20_use,
	.update = salsa20_update,
	.final = salsa20_final,
	.init = salsa20_init,
	.fini = salsa20_fini,
};

#ifndef RZ_PLUGIN_INCORE
RZ_API RzLibStruct rizin_plugin = {
	.type = RZ_LIB_TYPE_CRYPTO,
	.data = &rz_crypto_plugin_salsa20,
	.version = RZ_VERSION
};
#endif
