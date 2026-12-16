// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <limits.h>
#include <rz_crypto.h>
#include <rz_crypto/rz_chacha20.h>
#include <rz_endian.h>
#include <rz_lib.h>

#define CHACHA20_STATE_WORDS          16
#define CHACHA20_KEY_WORDS            (RZ_CHACHA20_KEY_SIZE / sizeof(ut32))
#define CHACHA20_NONCE_WORDS          (RZ_CHACHA20_NONCE_SIZE / sizeof(ut32))
#define HCHACHA20_NONCE_WORDS         (RZ_HCHACHA20_NONCE_SIZE / sizeof(ut32))
#define HCHACHA20_OUT_HALF_WORDS      4
#define HCHACHA20_OUT_TAIL_OFFSET     12
#define XCHACHA20_SUBNONCE_ZERO_BYTES 4
#define XCHACHA20_SUBNONCE_TAIL_BYTES 8
#define CHACHA20_DOUBLE_ROUNDS        10
#define CHACHA20_COUNTER_BYTES        sizeof(ut32)

#define CHACHA20_KEY_WORD_OFFSET     4
#define CHACHA20_COUNTER_WORD_OFFSET 12
#define CHACHA20_NONCE_WORD_OFFSET   13

/* RFC 8439 Section 2.3 constant words ("expand 32-byte k" in little-endian). */
#define CHACHA20_CONST_0 0x61707865U
#define CHACHA20_CONST_1 0x3320646eU
#define CHACHA20_CONST_2 0x79622d32U
#define CHACHA20_CONST_3 0x6b206574U

#define CHACHA20_ROT_16 16U
#define CHACHA20_ROT_12 12U
#define CHACHA20_ROT_8  8U
#define CHACHA20_ROT_7  7U

typedef struct chacha20_ctx_t {
	ut32 key[CHACHA20_KEY_WORDS];
	ut32 nonce[CHACHA20_NONCE_WORDS];
	ut32 counter;
	bool key_set;
	bool iv_set;
	bool counter_exhausted;
	ut8 keystream[RZ_CHACHA20_BLOCK_SIZE];
	size_t ks_pos;
} Chacha20Ctx;

static inline ut32 chacha20_rotl32(ut32 v, ut32 shift) {
	return (v << shift) | (v >> ((CHAR_BIT * sizeof(ut32)) - shift));
}

static inline void chacha20_quarter_round(ut32 *a, ut32 *b, ut32 *c, ut32 *d) {
	*a += *b;
	*d ^= *a;
	*d = chacha20_rotl32(*d, CHACHA20_ROT_16);

	*c += *d;
	*b ^= *c;
	*b = chacha20_rotl32(*b, CHACHA20_ROT_12);

	*a += *b;
	*d ^= *a;
	*d = chacha20_rotl32(*d, CHACHA20_ROT_8);

	*c += *d;
	*b ^= *c;
	*b = chacha20_rotl32(*b, CHACHA20_ROT_7);
}

static void chacha20_load_key(Chacha20Ctx *ctx, const ut8 *key) {
	for (size_t i = 0; i < CHACHA20_KEY_WORDS; i++) {
		ctx->key[i] = rz_read_le32(key + i * sizeof(ut32));
	}
	ctx->key_set = true;
	ctx->counter_exhausted = false;
	ctx->ks_pos = RZ_CHACHA20_BLOCK_SIZE;
}

static void chacha20_load_nonce(Chacha20Ctx *ctx, const ut8 *nonce, ut32 counter) {
	for (size_t i = 0; i < CHACHA20_NONCE_WORDS; i++) {
		ctx->nonce[i] = rz_read_le32(nonce + i * sizeof(ut32));
	}
	ctx->counter = counter;
	ctx->iv_set = true;
	ctx->counter_exhausted = false;
	ctx->ks_pos = RZ_CHACHA20_BLOCK_SIZE;
}

static void chacha20_double_rounds(ut32 state[CHACHA20_STATE_WORDS]) {
	for (size_t i = 0; i < CHACHA20_DOUBLE_ROUNDS; i++) {
		/* Column rounds */
		chacha20_quarter_round(&state[0], &state[4], &state[8], &state[12]);
		chacha20_quarter_round(&state[1], &state[5], &state[9], &state[13]);
		chacha20_quarter_round(&state[2], &state[6], &state[10], &state[14]);
		chacha20_quarter_round(&state[3], &state[7], &state[11], &state[15]);
		/* Diagonal rounds */
		chacha20_quarter_round(&state[0], &state[5], &state[10], &state[15]);
		chacha20_quarter_round(&state[1], &state[6], &state[11], &state[12]);
		chacha20_quarter_round(&state[2], &state[7], &state[8], &state[13]);
		chacha20_quarter_round(&state[3], &state[4], &state[9], &state[14]);
	}
}

static bool chacha20_next_block(Chacha20Ctx *ctx) {
	if (ctx->counter_exhausted) {
		RZ_LOG_ERROR("chacha20: 32-bit block counter exhausted\n");
		return false;
	}

	ut32 initial[CHACHA20_STATE_WORDS];
	initial[0] = CHACHA20_CONST_0;
	initial[1] = CHACHA20_CONST_1;
	initial[2] = CHACHA20_CONST_2;
	initial[3] = CHACHA20_CONST_3;
	for (size_t i = 0; i < CHACHA20_KEY_WORDS; i++) {
		initial[CHACHA20_KEY_WORD_OFFSET + i] = ctx->key[i];
	}
	initial[CHACHA20_COUNTER_WORD_OFFSET] = ctx->counter;
	for (size_t i = 0; i < CHACHA20_NONCE_WORDS; i++) {
		initial[CHACHA20_NONCE_WORD_OFFSET + i] = ctx->nonce[i];
	}

	ut32 state[CHACHA20_STATE_WORDS];
	memcpy(state, initial, sizeof(state));
	chacha20_double_rounds(state);

	for (size_t i = 0; i < CHACHA20_STATE_WORDS; i++) {
		rz_write_le32(ctx->keystream + i * sizeof(ut32), state[i] + initial[i]);
	}

	if (ctx->counter == UT32_MAX) {
		ctx->counter_exhausted = true;
	} else {
		ctx->counter++;
	}
	ctx->ks_pos = 0;
	return true;
}

static bool chacha20_xor_stream(Chacha20Ctx *ctx, const ut8 *in, ut8 *out, size_t len) {
	size_t off = 0;
	while (off < len) {
		if (ctx->ks_pos >= RZ_CHACHA20_BLOCK_SIZE) {
			if (!chacha20_next_block(ctx)) {
				return false;
			}
		}
		size_t avail = RZ_CHACHA20_BLOCK_SIZE - ctx->ks_pos;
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
 * \brief One-shot RFC 8439 ChaCha20 encryption/decryption.
 *
 * \param key     32-byte ChaCha20 key.
 * \param nonce   12-byte RFC 8439 nonce.
 * \param counter Initial 32-bit block counter.
 * \param in      Input bytes (may alias \p out; may be NULL when \p len is 0).
 * \param out     Output buffer of at least \p len bytes (may be NULL when \p len is 0).
 * \param len     Number of bytes to process.
 * \return true on success, false if arguments are invalid or the 32-bit block counter overflows.
 */
RZ_API bool rz_chacha20_crypt(RZ_NONNULL const ut8 *key, RZ_NONNULL const ut8 *nonce, ut32 counter,
	RZ_NULLABLE const ut8 *in, RZ_NULLABLE ut8 *out, size_t len) {
	rz_return_val_if_fail(key && nonce && (len == 0 || (in && out)), false);
	if (len == 0) {
		return true;
	}
	Chacha20Ctx ctx = { 0 };
	chacha20_load_key(&ctx, key);
	chacha20_load_nonce(&ctx, nonce, counter);
	bool ok = chacha20_xor_stream(&ctx, in, out, len);
	memset(&ctx, 0, sizeof(ctx));
	return ok;
}

/**
 * \brief Derive a 32-byte HChaCha20 subkey (draft-irtf-cfrg-xchacha Section 2.2).
 *
 * \param key    32-byte input key.
 * \param nonce  16-byte input nonce.
 * \param subkey Output buffer of 32 bytes receiving the derived subkey.
 */
RZ_API void rz_hchacha20(RZ_NONNULL const ut8 *key, RZ_NONNULL const ut8 *nonce, RZ_NONNULL ut8 *subkey) {
	rz_return_if_fail(key && nonce && subkey);
	ut32 state[CHACHA20_STATE_WORDS];
	state[0] = CHACHA20_CONST_0;
	state[1] = CHACHA20_CONST_1;
	state[2] = CHACHA20_CONST_2;
	state[3] = CHACHA20_CONST_3;
	for (size_t i = 0; i < CHACHA20_KEY_WORDS; i++) {
		state[CHACHA20_KEY_WORD_OFFSET + i] = rz_read_le32(key + i * sizeof(ut32));
	}
	for (size_t i = 0; i < HCHACHA20_NONCE_WORDS; i++) {
		state[CHACHA20_COUNTER_WORD_OFFSET + i] = rz_read_le32(nonce + i * sizeof(ut32));
	}
	chacha20_double_rounds(state);
	for (size_t i = 0; i < HCHACHA20_OUT_HALF_WORDS; i++) {
		rz_write_le32(subkey + i * sizeof(ut32), state[i]);
		rz_write_le32(subkey + (HCHACHA20_OUT_HALF_WORDS + i) * sizeof(ut32),
			state[HCHACHA20_OUT_TAIL_OFFSET + i]);
	}
	memset(state, 0, sizeof(state));
}

/**
 * \brief One-shot XChaCha20 encryption/decryption (draft-irtf-cfrg-xchacha Section 2.3).
 *
 * \param key     32-byte XChaCha20 key.
 * \param nonce   24-byte XChaCha20 nonce.
 * \param counter Initial 32-bit block counter.
 * \param in      Input bytes (may alias \p out; may be NULL when \p len is 0).
 * \param out     Output buffer of at least \p len bytes (may be NULL when \p len is 0).
 * \param len     Number of bytes to process.
 * \return true on success, false if arguments are invalid or the 32-bit block counter overflows.
 */
RZ_API bool rz_xchacha20_crypt(RZ_NONNULL const ut8 *key, RZ_NONNULL const ut8 *nonce, ut32 counter,
	RZ_NULLABLE const ut8 *in, RZ_NULLABLE ut8 *out, size_t len) {
	rz_return_val_if_fail(key && nonce && (len == 0 || (in && out)), false);
	if (len == 0) {
		return true;
	}
	ut8 subkey[RZ_CHACHA20_KEY_SIZE];
	ut8 subnonce[RZ_CHACHA20_NONCE_SIZE] = { 0 };
	rz_hchacha20(key, nonce, subkey);
	memcpy(subnonce + XCHACHA20_SUBNONCE_ZERO_BYTES,
		nonce + RZ_HCHACHA20_NONCE_SIZE, XCHACHA20_SUBNONCE_TAIL_BYTES);
	bool ok = rz_chacha20_crypt(subkey, subnonce, counter, in, out, len);
	memset(subkey, 0, sizeof(subkey));
	memset(subnonce, 0, sizeof(subnonce));
	return ok;
}

static bool chacha20_set_key(RzCrypto *cry, const ut8 *key, int keylen, int mode, int direction) {
	rz_return_val_if_fail(cry && cry->user && key, false);
	(void)mode;
	if (keylen != RZ_CHACHA20_KEY_SIZE) {
		RZ_LOG_ERROR("chacha20: key size must be %d bytes (got %d)\n",
			RZ_CHACHA20_KEY_SIZE, keylen);
		return false;
	}
	Chacha20Ctx *ctx = (Chacha20Ctx *)cry->user;
	chacha20_load_key(ctx, key);
	cry->dir = direction;
	return true;
}

static int chacha20_get_key_size(RzCrypto *cry) {
	rz_return_val_if_fail(cry && cry->user, 0);
	const Chacha20Ctx *ctx = (const Chacha20Ctx *)cry->user;
	return ctx->key_set ? RZ_CHACHA20_KEY_SIZE : 0;
}

static bool chacha20_set_iv(RzCrypto *cry, const ut8 *iv, int ivlen) {
	rz_return_val_if_fail(cry && cry->user && iv, false);
	Chacha20Ctx *ctx = (Chacha20Ctx *)cry->user;
	if (ivlen == RZ_CHACHA20_NONCE_SIZE) {
		chacha20_load_nonce(ctx, iv, 0);
		return true;
	}
	if (ivlen == RZ_CHACHA20_IV_COUNTER_SIZE) {
		ut32 counter = rz_read_le32(iv);
		chacha20_load_nonce(ctx, iv + CHACHA20_COUNTER_BYTES, counter);
		return true;
	}
	RZ_LOG_ERROR("chacha20: IV size must be %d (nonce) or %d (le32 counter + nonce) bytes (got %d)\n",
		RZ_CHACHA20_NONCE_SIZE, RZ_CHACHA20_IV_COUNTER_SIZE, ivlen);
	return false;
}

static bool chacha20_use(const char *algo) {
	return algo && RZ_STR_EQ(algo, "chacha20");
}

static bool chacha20_update(RzCrypto *cry, const ut8 *buf, int len) {
	rz_return_val_if_fail(cry && cry->user, false);
	if (len < 0 || (len > 0 && !buf)) {
		return false;
	}
	if (len == 0) {
		return true;
	}
	Chacha20Ctx *ctx = (Chacha20Ctx *)cry->user;
	if (!ctx->key_set) {
		RZ_LOG_ERROR("chacha20: key not set\n");
		return false;
	}
	if (!ctx->iv_set) {
		RZ_LOG_ERROR("chacha20: IV/nonce not set\n");
		return false;
	}
	ut8 *obuf = malloc((size_t)len);
	if (!obuf) {
		return false;
	}
	bool ok = chacha20_xor_stream(ctx, buf, obuf, (size_t)len);
	if (ok) {
		rz_crypto_append(cry, obuf, len);
	}
	free(obuf);
	return ok;
}

static bool chacha20_final(RzCrypto *cry, const ut8 *buf, int len) {
	rz_return_val_if_fail(cry && cry->user, false);
	if (len == 0) {
		return true;
	}
	return chacha20_update(cry, buf, len);
}

static bool chacha20_init(RzCrypto *cry) {
	rz_return_val_if_fail(cry, false);
	Chacha20Ctx *ctx = RZ_NEW0(Chacha20Ctx);
	if (!ctx) {
		return false;
	}
	ctx->ks_pos = RZ_CHACHA20_BLOCK_SIZE;
	cry->user = ctx;
	return true;
}

static bool chacha20_fini(RzCrypto *cry) {
	rz_return_val_if_fail(cry, false);
	if (cry->user) {
		memset(cry->user, 0, sizeof(Chacha20Ctx));
		RZ_FREE(cry->user);
	}
	return true;
}

RzCryptoPlugin rz_crypto_plugin_chacha20 = {
	.name = "chacha20",
	.author = "doomedraven",
	.license = "LGPL-3",
	.description = "ChaCha20 symmetric-key stream cipher (RFC 8439)",
	.set_key = chacha20_set_key,
	.get_key_size = chacha20_get_key_size,
	.set_iv = chacha20_set_iv,
	.use = chacha20_use,
	.update = chacha20_update,
	.final = chacha20_final,
	.init = chacha20_init,
	.fini = chacha20_fini,
};

#ifndef RZ_PLUGIN_INCORE
RZ_API RzLibStruct rizin_plugin = {
	.type = RZ_LIB_TYPE_CRYPTO,
	.data = &rz_crypto_plugin_chacha20,
	.version = RZ_VERSION
};
#endif
