// SPDX-FileCopyrightText: 2023 Riccardo Schirone <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_crypto.h>
#include <rz_crypto/rz_chacha20.h>
#include "minunit.h"

bool test_use(void) {
	RzCrypto *cry = rz_crypto_new();
	rz_crypto_use(cry, "xor");
	rz_crypto_set_key(cry, (ut8 *)"ABCD", 4, 0, RZ_CRYPTO_DIR_ENCRYPT);
	rz_crypto_final(cry, (ut8 *)"ABCD", 4);
	mu_assert_memeq(rz_crypto_get_output(cry, NULL), (ut8 *)"\x00\x00\x00\x00", 4, "xor same msg is 0");
	rz_crypto_free(cry);
	mu_end;
}

bool test_multi_use(void) {
	RzCrypto *cry = rz_crypto_new();
	rz_crypto_use(cry, "xor");
	rz_crypto_set_key(cry, (ut8 *)"ABCD", 4, 0, RZ_CRYPTO_DIR_ENCRYPT);
	rz_crypto_final(cry, (ut8 *)"ABCD", 4);
	rz_crypto_reset(cry);
	rz_crypto_use(cry, "xor");
	rz_crypto_set_key(cry, (ut8 *)"ABCD", 4, 0, RZ_CRYPTO_DIR_DECRYPT);
	rz_crypto_update(cry, (ut8 *)"\x00\x00\x00\x00", 4);
	mu_assert_memeq(rz_crypto_get_output(cry, NULL), (ut8 *)"ABCD", 4, "xor with 0 is msg");
	rz_crypto_free(cry);
	mu_end;
}

bool test_base16_decrypt_unterminated(void) {
	// The input is not NUL-terminated and is followed by more hex digits.
	// Only the first 4 bytes must be decoded.
	const char data[] = "41424344454647484950";
	RzCrypto *cry = rz_crypto_new();
	mu_assert_true(rz_crypto_use(cry, "base16"), "use base16");
	mu_assert_true(rz_crypto_set_key(cry, NULL, 0, 0, RZ_CRYPTO_DIR_DECRYPT), "set key");
	mu_assert_true(rz_crypto_update(cry, (const ut8 *)data, 4), "update");
	int out_len = 0;
	const ut8 *out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, 2, "only 4 hex digits decoded");
	mu_assert_memeq(out, (const ut8 *)"AB", 2, "decoded bytes");
	rz_crypto_free(cry);
	mu_end;
}

bool test_base16_decrypt_odd(void) {
	// 47 nibbles: 24 decoded bytes, followed by the NUL terminator.
	char data[48];
	memset(data, '4', 47);
	data[47] = '\0';
	RzCrypto *cry = rz_crypto_new();
	mu_assert_true(rz_crypto_use(cry, "base16"), "use base16");
	mu_assert_true(rz_crypto_set_key(cry, NULL, 0, 0, RZ_CRYPTO_DIR_DECRYPT), "set key");
	mu_assert_true(rz_crypto_update(cry, (const ut8 *)data, 47), "update");
	int out_len = 0;
	const ut8 *out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, 24, "odd nibble count padded");
	mu_assert_eq(out[23], 0x40, "last byte padded with a 0 nibble");
	rz_crypto_free(cry);
	mu_end;
}

static bool test_chacha20_rfc8439(void) {
	/* RFC 8439 Section 2.4.2 test vector */
	const ut8 key[RZ_CHACHA20_KEY_SIZE] = {
		0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
		0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
		0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
		0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
	};
	const ut8 iv_ctr1[RZ_CHACHA20_IV_COUNTER_SIZE] = {
		0x01, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00
	};
	const ut8 *nonce = iv_ctr1 + sizeof(ut32);
	const char plaintext[] =
		"Ladies and Gentlemen of the class of '99: "
		"If I could offer you only one tip for the future, sunscreen would be it.";
	const size_t pt_len = sizeof(plaintext) - 1;
	const ut8 expected_ct[] = {
		0x6e, 0x2e, 0x35, 0x9a, 0x25, 0x68, 0xf9, 0x80,
		0x41, 0xba, 0x07, 0x28, 0xdd, 0x0d, 0x69, 0x81,
		0xe9, 0x7e, 0x7a, 0xec, 0x1d, 0x43, 0x60, 0xc2,
		0x0a, 0x27, 0xaf, 0xcc, 0xfd, 0x9f, 0xae, 0x0b,
		0xf9, 0x1b, 0x65, 0xc5, 0x52, 0x47, 0x33, 0xab,
		0x8f, 0x59, 0x3d, 0xab, 0xcd, 0x62, 0xb3, 0x57,
		0x16, 0x39, 0xd6, 0x24, 0xe6, 0x51, 0x52, 0xab,
		0x8f, 0x53, 0x0c, 0x35, 0x9f, 0x08, 0x61, 0xd8,
		0x07, 0xca, 0x0d, 0xbf, 0x50, 0x0d, 0x6a, 0x61,
		0x56, 0xa3, 0x8e, 0x08, 0x8a, 0x22, 0xb6, 0x5e,
		0x52, 0xbc, 0x51, 0x4d, 0x16, 0xcc, 0xf8, 0x06,
		0x81, 0x8c, 0xe9, 0x1a, 0xb7, 0x79, 0x37, 0x36,
		0x5a, 0xf9, 0x0b, 0xbf, 0x74, 0xa3, 0x5b, 0xe6,
		0xb4, 0x0b, 0x8e, 0xed, 0xf2, 0x78, 0x5e, 0x42,
		0x87, 0x4d
	};
	mu_assert_eq(pt_len, sizeof(expected_ct), "RFC 8439 vector length");
	mu_assert_streq(rz_crypto_name(RZ_CRYPTO_CHACHA20), "chacha20", "crypto selector name");

	/* One-shot API encrypt, zero-len no-op, and in-place decrypt */
	ut8 buf[sizeof(expected_ct)] = { 0 };
	mu_assert_true(rz_chacha20_crypt(key, nonce, 1, NULL, NULL, 0), "zero-len crypt");
	mu_assert_true(rz_chacha20_crypt(key, nonce, 1, (const ut8 *)plaintext, buf, pt_len), "one-shot encrypt");
	mu_assert_memeq(buf, expected_ct, sizeof(expected_ct), "one-shot RFC 8439 ciphertext");
	mu_assert_true(rz_chacha20_crypt(key, nonce, 1, buf, buf, pt_len), "in-place decrypt");
	mu_assert_memeq(buf, (const ut8 *)plaintext, pt_len, "in-place decrypted plaintext");

	/* Plugin API: single-shot encrypt + chunked streaming decrypt across block boundaries */
	RzCrypto *cry = rz_crypto_new();
	mu_assert_notnull(cry, "crypto_new");
	mu_assert_true(rz_crypto_use(cry, "chacha20"), "use chacha20");
	mu_assert_true(rz_crypto_set_key(cry, key, sizeof(key), 0, RZ_CRYPTO_DIR_ENCRYPT), "set key");
	mu_assert_eq(cry->h->get_key_size(cry), RZ_CHACHA20_KEY_SIZE, "key size");
	mu_assert_true(rz_crypto_set_iv(cry, iv_ctr1, sizeof(iv_ctr1)), "set 16-byte IV");
	mu_assert_true(rz_crypto_update(cry, (const ut8 *)plaintext, (int)pt_len), "plugin encrypt");
	mu_assert_true(rz_crypto_final(cry, NULL, 0), "plugin empty final");
	int out_len = 0;
	const ut8 *out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, (int)sizeof(expected_ct), "plugin ciphertext len");
	mu_assert_memeq(out, expected_ct, sizeof(expected_ct), "plugin RFC 8439 ciphertext");

	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "chacha20"), "reuse chacha20");
	mu_assert_true(rz_crypto_set_key(cry, key, sizeof(key), 0, RZ_CRYPTO_DIR_DECRYPT), "set decrypt key");
	mu_assert_true(rz_crypto_set_iv(cry, iv_ctr1, sizeof(iv_ctr1)), "set decrypt IV");
	const size_t chunks[] = { 7, 57, 13, 37 };
	size_t off = 0;
	for (size_t i = 0; i < RZ_ARRAY_SIZE(chunks) - 1; i++) {
		mu_assert_true(rz_crypto_update(cry, expected_ct + off, (int)chunks[i]), "chunk update");
		off += chunks[i];
	}
	mu_assert_true(rz_crypto_final(cry, expected_ct + off, (int)chunks[RZ_ARRAY_SIZE(chunks) - 1]), "chunk final");
	out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, (int)pt_len, "streamed plaintext len");
	mu_assert_memeq(out, (const ut8 *)plaintext, pt_len, "streamed RFC 8439 plaintext");

	/* 12-byte nonce (default counter = 0) */
	const char msg0[] = "hello rizin chacha20!";
	const ut8 expected_ctr0[] = {
		0xc7, 0x60, 0x72, 0x2c, 0xd4, 0x80, 0x47, 0x20,
		0xfb, 0x5b, 0xf4, 0xa0, 0x09, 0x7c, 0x6f, 0xcc,
		0xba, 0x39, 0x90, 0x1a, 0x4c
	};
	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "chacha20"), "use chacha20 ctr0");
	mu_assert_true(rz_crypto_set_key(cry, key, sizeof(key), 0, RZ_CRYPTO_DIR_ENCRYPT), "set key ctr0");
	mu_assert_true(rz_crypto_set_iv(cry, nonce, RZ_CHACHA20_NONCE_SIZE), "set 12-byte nonce");
	mu_assert_true(rz_crypto_final(cry, (const ut8 *)msg0, (int)(sizeof(msg0) - 1)), "encrypt ctr0");
	out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, (int)sizeof(expected_ctr0), "ctr0 len");
	mu_assert_memeq(out, expected_ctr0, sizeof(expected_ctr0), "ctr0 ciphertext");

	rz_crypto_free(cry);
	mu_end;
}

static bool test_chacha20_errors(void) {
	const ut8 key[RZ_CHACHA20_KEY_SIZE] = { 0 };
	const ut8 iv_max_ctr[RZ_CHACHA20_IV_COUNTER_SIZE] = {
		0xff, 0xff, 0xff, 0xff,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00
	};
	const ut8 block[RZ_CHACHA20_BLOCK_SIZE] = { 0 };
	ut8 over_out[RZ_CHACHA20_BLOCK_SIZE + 1] = { 0 };

	RzCrypto *cry = rz_crypto_new();
	mu_assert_notnull(cry, "crypto_new");
	mu_assert_true(rz_crypto_use(cry, "chacha20"), "use chacha20");
	mu_assert_eq(cry->h->get_key_size(cry), 0, "unset key size is 0");
	mu_assert_false(rz_crypto_update(cry, block, sizeof(block)), "update without key fails");
	mu_assert_false(rz_crypto_set_key(cry, key, RZ_CHACHA20_KEY_SIZE / 2, 0, RZ_CRYPTO_DIR_ENCRYPT), "short key rejected");
	mu_assert_true(rz_crypto_set_key(cry, key, sizeof(key), 0, RZ_CRYPTO_DIR_ENCRYPT), "valid key");
	mu_assert_false(rz_crypto_update(cry, block, sizeof(block)), "update without IV fails");
	mu_assert_false(rz_crypto_set_iv(cry, iv_max_ctr, RZ_CHACHA20_NONCE_SIZE - 1), "invalid IV length rejected");
	mu_assert_true(rz_crypto_set_iv(cry, iv_max_ctr, sizeof(iv_max_ctr)), "max counter IV accepted");
	mu_assert_true(rz_crypto_update(cry, NULL, 0), "zero-len update succeeds");
	mu_assert_false(rz_crypto_update(cry, block, -1), "negative len fails");
	mu_assert_false(rz_crypto_update(cry, NULL, 1), "NULL buf with positive len fails");
	mu_assert_true(rz_crypto_update(cry, block, sizeof(block)), "last block at UT32_MAX succeeds");
	mu_assert_false(rz_crypto_update(cry, block, 1), "counter wrap past UT32_MAX fails");
	mu_assert_false(rz_chacha20_crypt(key, iv_max_ctr + sizeof(ut32), UT32_MAX, over_out, over_out, sizeof(over_out)), "one-shot counter wrap fails");
	rz_crypto_free(cry);
	mu_end;
}

static bool test_xchacha20_draft(void) {
	/* draft-irtf-cfrg-xchacha Section 2.2.1 (HChaCha20) */
	const ut8 hkey[RZ_CHACHA20_KEY_SIZE] = {
		0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
		0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
		0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
		0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
	};
	const ut8 hnonce[RZ_HCHACHA20_NONCE_SIZE] = {
		0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a,
		0x00, 0x00, 0x00, 0x00, 0x31, 0x41, 0x59, 0x27
	};
	const ut8 expected_subkey[RZ_CHACHA20_KEY_SIZE] = {
		0x82, 0x41, 0x3b, 0x42, 0x27, 0xb2, 0x7b, 0xfe,
		0xd3, 0x0e, 0x42, 0x50, 0x8a, 0x87, 0x7d, 0x73,
		0xa0, 0xf9, 0xe4, 0xd5, 0x8a, 0x74, 0xa8, 0x53,
		0xc1, 0x2e, 0xc4, 0x13, 0x26, 0xd3, 0xec, 0xdc
	};
	ut8 subkey[RZ_CHACHA20_KEY_SIZE] = { 0 };
	rz_hchacha20(hkey, hnonce, subkey);
	mu_assert_memeq(subkey, expected_subkey, sizeof(expected_subkey), "HChaCha20 Section 2.2.1");

	/* draft-irtf-cfrg-xchacha Section 2.3.1 (XChaCha20) */
	const ut8 xkey[RZ_CHACHA20_KEY_SIZE] = {
		0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
		0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
		0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97,
		0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f
	};
	const ut8 iv_ctr1[RZ_XCHACHA20_IV_COUNTER_SIZE] = {
		0x01, 0x00, 0x00, 0x00,
		0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
		0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f,
		0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57
	};
	const ut8 *xnonce = iv_ctr1 + sizeof(ut32);
	const char plaintext[] =
		"Ladies and Gentlemen of the class of '99: "
		"If I could offer you only one tip for the future, sunscreen would be it.";
	const size_t pt_len = sizeof(plaintext) - 1;
	const ut8 expected_ct[] = {
		0xbd, 0x6d, 0x17, 0x9d, 0x3e, 0x83, 0xd4, 0x3b,
		0x95, 0x76, 0x57, 0x94, 0x93, 0xc0, 0xe9, 0x39,
		0x57, 0x2a, 0x17, 0x00, 0x25, 0x2b, 0xfa, 0xcc,
		0xbe, 0xd2, 0x90, 0x2c, 0x21, 0x39, 0x6c, 0xbb,
		0x73, 0x1c, 0x7f, 0x1b, 0x0b, 0x4a, 0xa6, 0x44,
		0x0b, 0xf3, 0xa8, 0x2f, 0x4e, 0xda, 0x7e, 0x39,
		0xae, 0x64, 0xc6, 0x70, 0x8c, 0x54, 0xc2, 0x16,
		0xcb, 0x96, 0xb7, 0x2e, 0x12, 0x13, 0xb4, 0x52,
		0x2f, 0x8c, 0x9b, 0xa4, 0x0d, 0xb5, 0xd9, 0x45,
		0xb1, 0x1b, 0x69, 0xb9, 0x82, 0xc1, 0xbb, 0x9e,
		0x3f, 0x3f, 0xac, 0x2b, 0xc3, 0x69, 0x48, 0x8f,
		0x76, 0xb2, 0x38, 0x35, 0x65, 0xd3, 0xff, 0xf9,
		0x21, 0xf9, 0x66, 0x4c, 0x97, 0x63, 0x7d, 0xa9,
		0x76, 0x88, 0x12, 0xf6, 0x15, 0xc6, 0x8b, 0x13,
		0xb5, 0x2e
	};
	mu_assert_eq(pt_len, sizeof(expected_ct), "XChaCha20 vector length");
	mu_assert_streq(rz_crypto_name(RZ_CRYPTO_XCHACHA20), "xchacha20", "xchacha20 selector name");

	ut8 buf[sizeof(expected_ct)] = { 0 };
	mu_assert_true(rz_xchacha20_crypt(xkey, xnonce, 1, NULL, NULL, 0), "zero-len xchacha20");
	mu_assert_true(rz_xchacha20_crypt(xkey, xnonce, 1, (const ut8 *)plaintext, buf, pt_len), "one-shot xchacha20 encrypt");
	mu_assert_memeq(buf, expected_ct, sizeof(expected_ct), "one-shot XChaCha20 ciphertext");
	mu_assert_true(rz_xchacha20_crypt(xkey, xnonce, 1, buf, buf, pt_len), "in-place xchacha20 decrypt");
	mu_assert_memeq(buf, (const ut8 *)plaintext, pt_len, "in-place XChaCha20 plaintext");

	/* Plugin API: set_iv BEFORE set_key, single-shot encrypt + chunked streaming decrypt */
	RzCrypto *cry = rz_crypto_new();
	mu_assert_notnull(cry, "crypto_new");
	mu_assert_true(rz_crypto_use(cry, "xchacha20"), "use xchacha20");
	mu_assert_true(rz_crypto_set_iv(cry, iv_ctr1, sizeof(iv_ctr1)), "set 28-byte IV first");
	mu_assert_true(rz_crypto_set_key(cry, xkey, sizeof(xkey), 0, RZ_CRYPTO_DIR_ENCRYPT), "set key after IV");
	mu_assert_eq(cry->h->get_key_size(cry), RZ_CHACHA20_KEY_SIZE, "xchacha20 key size");
	mu_assert_true(rz_crypto_update(cry, (const ut8 *)plaintext, (int)pt_len), "plugin xchacha20 encrypt");
	mu_assert_true(rz_crypto_final(cry, NULL, 0), "plugin xchacha20 empty final");
	int out_len = 0;
	const ut8 *out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, (int)sizeof(expected_ct), "plugin xchacha20 ct len");
	mu_assert_memeq(out, expected_ct, sizeof(expected_ct), "plugin XChaCha20 ciphertext");

	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "xchacha20"), "reuse xchacha20");
	mu_assert_true(rz_crypto_set_key(cry, xkey, sizeof(xkey), 0, RZ_CRYPTO_DIR_DECRYPT), "set decrypt key");
	mu_assert_true(rz_crypto_set_iv(cry, iv_ctr1, sizeof(iv_ctr1)), "set decrypt IV");
	const size_t chunks[] = { 11, 53, 19, 31 };
	size_t off = 0;
	for (size_t i = 0; i < RZ_ARRAY_SIZE(chunks) - 1; i++) {
		mu_assert_true(rz_crypto_update(cry, expected_ct + off, (int)chunks[i]), "xchacha20 chunk update");
		off += chunks[i];
	}
	mu_assert_true(rz_crypto_final(cry, expected_ct + off, (int)chunks[RZ_ARRAY_SIZE(chunks) - 1]), "xchacha20 chunk final");
	out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, (int)pt_len, "streamed xchacha20 pt len");
	mu_assert_memeq(out, (const ut8 *)plaintext, pt_len, "streamed XChaCha20 plaintext");

	/* 24-byte nonce (default counter = 0) */
	const char msg0[] = "hello rizin xchacha20!";
	const ut8 expected_ctr0[] = {
		0xed, 0x8b, 0x5d, 0x7a, 0x5c, 0x5d, 0x51, 0xaf,
		0x58, 0x7c, 0x5a, 0x7c, 0x2a, 0x45, 0x25, 0x1e,
		0x5f, 0x06, 0xeb, 0xa1, 0x69, 0x11
	};
	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "xchacha20"), "use xchacha20 ctr0");
	mu_assert_true(rz_crypto_set_key(cry, hkey, sizeof(hkey), 0, RZ_CRYPTO_DIR_ENCRYPT), "set key ctr0");
	mu_assert_true(rz_crypto_set_iv(cry, xnonce, RZ_XCHACHA20_NONCE_SIZE), "set 24-byte nonce");
	mu_assert_true(rz_crypto_final(cry, (const ut8 *)msg0, (int)(sizeof(msg0) - 1)), "encrypt ctr0");
	out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, (int)sizeof(expected_ctr0), "xchacha20 ctr0 len");
	mu_assert_memeq(out, expected_ctr0, sizeof(expected_ctr0), "xchacha20 ctr0 ct");

	rz_crypto_free(cry);
	mu_end;
}

static bool test_xchacha20_errors(void) {
	const ut8 key[RZ_CHACHA20_KEY_SIZE] = { 0 };
	const ut8 iv_max_ctr[RZ_XCHACHA20_IV_COUNTER_SIZE] = {
		0xff, 0xff, 0xff, 0xff,
		0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
		0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f,
		0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57
	};
	const ut8 block[RZ_CHACHA20_BLOCK_SIZE] = { 0 };
	ut8 over_out[RZ_CHACHA20_BLOCK_SIZE + 1] = { 0 };

	RzCrypto *cry = rz_crypto_new();
	mu_assert_notnull(cry, "crypto_new");
	mu_assert_true(rz_crypto_use(cry, "xchacha20"), "use xchacha20");
	mu_assert_eq(cry->h->get_key_size(cry), 0, "unset key size is 0");
	mu_assert_false(rz_crypto_update(cry, block, sizeof(block)), "update without key fails");
	mu_assert_false(rz_crypto_set_key(cry, key, RZ_CHACHA20_KEY_SIZE / 2, 0, RZ_CRYPTO_DIR_ENCRYPT), "short key rejected");
	mu_assert_true(rz_crypto_set_key(cry, key, sizeof(key), 0, RZ_CRYPTO_DIR_ENCRYPT), "valid key");
	mu_assert_false(rz_crypto_update(cry, block, sizeof(block)), "update without IV fails");
	mu_assert_false(rz_crypto_set_iv(cry, iv_max_ctr, RZ_CHACHA20_NONCE_SIZE), "12-byte IV rejected for xchacha20");
	mu_assert_true(rz_crypto_set_iv(cry, iv_max_ctr, sizeof(iv_max_ctr)), "28-byte max counter IV accepted");
	mu_assert_true(rz_crypto_update(cry, NULL, 0), "zero-len update succeeds");
	mu_assert_false(rz_crypto_update(cry, block, -1), "negative len fails");
	mu_assert_false(rz_crypto_update(cry, NULL, 1), "NULL buf with positive len fails");
	mu_assert_true(rz_crypto_update(cry, block, sizeof(block)), "last block at UT32_MAX succeeds");
	mu_assert_false(rz_crypto_update(cry, block, 1), "counter wrap past UT32_MAX fails");
	mu_assert_false(rz_xchacha20_crypt(key, iv_max_ctr + sizeof(ut32), UT32_MAX, over_out, over_out, sizeof(over_out)), "one-shot counter wrap fails");

	/* Multi-block counter boundary at UT32_MAX - 1: atomic rejection, exact drain, and aligned exhaustion */
	ut8 iv_near_max[RZ_XCHACHA20_IV_COUNTER_SIZE];
	memcpy(iv_near_max, iv_max_ctr, sizeof(iv_near_max));
	iv_near_max[0] = 0xfe;
	ut8 msg2[RZ_CHACHA20_BLOCK_SIZE * 2];
	ut8 ref2[RZ_CHACHA20_BLOCK_SIZE * 2];
	for (size_t i = 0; i < sizeof(msg2); i++) {
		msg2[i] = (ut8)(i * 7U + 3U);
	}
	mu_assert_true(rz_xchacha20_crypt(key, iv_near_max + sizeof(ut32), UT32_MAX - 1, msg2, ref2, sizeof(msg2)), "one-shot near-max 2 blocks");

	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "xchacha20"), "use xchacha20 near-max partial");
	mu_assert_true(rz_crypto_set_key(cry, key, sizeof(key), 0, RZ_CRYPTO_DIR_ENCRYPT), "set key near-max");
	mu_assert_true(rz_crypto_set_iv(cry, iv_near_max, sizeof(iv_near_max)), "set near-max IV");
	ut8 over2[RZ_CHACHA20_BLOCK_SIZE * 2 + 1] = { 0 };
	mu_assert_false(rz_crypto_update(cry, over2, sizeof(over2)), "3 blocks at UT32_MAX-1 rejected");
	mu_assert_true(rz_crypto_update(cry, msg2, 100), "100 bytes across UT32_MAX-1 and UT32_MAX");
	mu_assert_false(rz_crypto_update(cry, msg2 + 100, 29), "exceeding remaining buffered bytes fails");
	mu_assert_true(rz_crypto_update(cry, msg2 + 100, 28), "exact drain of remaining buffered bytes succeeds");
	mu_assert_false(rz_crypto_update(cry, block, 1), "byte after exact drain fails");
	int out_len = 0;
	const ut8 *out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, (int)sizeof(ref2), "near-max partial total len");
	mu_assert_memeq(out, ref2, sizeof(ref2), "near-max partial matches one-shot");

	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "xchacha20"), "use xchacha20 near-max aligned");
	mu_assert_true(rz_crypto_set_key(cry, key, sizeof(key), 0, RZ_CRYPTO_DIR_ENCRYPT), "set key near-max aligned");
	mu_assert_true(rz_crypto_set_iv(cry, iv_near_max, sizeof(iv_near_max)), "set near-max IV aligned");
	mu_assert_true(rz_crypto_update(cry, msg2, sizeof(msg2)), "exact 2 full blocks at UT32_MAX-1");
	mu_assert_false(rz_crypto_update(cry, block, 1), "byte after aligned UT32_MAX exhaustion fails");
	out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, (int)sizeof(ref2), "near-max aligned total len");
	mu_assert_memeq(out, ref2, sizeof(ref2), "near-max aligned matches one-shot");

	rz_crypto_free(cry);
	mu_end;
}

static bool test_xchacha20_streaming_boundaries(void) {
	const ut8 key[RZ_CHACHA20_KEY_SIZE] = {
		0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
		0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
		0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97,
		0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f
	};
	const ut8 iv_ctr5[RZ_XCHACHA20_IV_COUNTER_SIZE] = {
		0x05, 0x00, 0x00, 0x00,
		0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
		0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f,
		0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57
	};
	const ut8 *nonce = iv_ctr5 + sizeof(ut32);

	/* 658 bytes (> 10 blocks) covering every partial-drain, full-block, and tail transition */
	const size_t chunks[] = { 1, 7, 56, 128, 130, 63, 191, 65, 17 };
	ut8 pt[658];
	ut8 expected[658];
	for (size_t i = 0; i < sizeof(pt); i++) {
		pt[i] = (ut8)((i * 31U + 17U) & 0xffU);
	}
	mu_assert_true(rz_xchacha20_crypt(key, nonce, 5, pt, expected, sizeof(pt)), "one-shot 658B");

	RzCrypto *cry = rz_crypto_new();
	mu_assert_notnull(cry, "crypto_new");
	mu_assert_true(rz_crypto_use(cry, "xchacha20"), "use xchacha20 single-shot");
	mu_assert_true(rz_crypto_set_key(cry, key, sizeof(key), 0, RZ_CRYPTO_DIR_ENCRYPT), "set key");
	mu_assert_true(rz_crypto_set_iv(cry, iv_ctr5, sizeof(iv_ctr5)), "set IV");
	mu_assert_true(rz_crypto_update(cry, pt, (int)sizeof(pt)), "plugin single-shot 658B");
	int out_len = 0;
	const ut8 *out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, (int)sizeof(expected), "single-shot len");
	mu_assert_memeq(out, expected, sizeof(expected), "single-shot matches one-shot");

	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "xchacha20"), "use xchacha20 multi-chunk");
	mu_assert_true(rz_crypto_set_key(cry, key, sizeof(key), 0, RZ_CRYPTO_DIR_ENCRYPT), "set key chunked");
	mu_assert_true(rz_crypto_set_iv(cry, iv_ctr5, sizeof(iv_ctr5)), "set IV chunked");
	size_t off = 0;
	for (size_t i = 0; i < RZ_ARRAY_SIZE(chunks); i++) {
		mu_assert_true(rz_crypto_update(cry, pt + off, (int)chunks[i]), "chunked update");
		off += chunks[i];
	}
	mu_assert_eq(off, sizeof(pt), "chunk sum matches payload");
	mu_assert_true(rz_crypto_final(cry, NULL, 0), "chunked final");
	out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, (int)sizeof(expected), "chunked len");
	mu_assert_memeq(out, expected, sizeof(expected), "chunked matches one-shot");

	/* Multi-KiB contiguous chunk (1 + 4096 + 64 = 4161 bytes) */
	ut8 large_pt[4161];
	ut8 large_expected[4161];
	for (size_t i = 0; i < sizeof(large_pt); i++) {
		large_pt[i] = (ut8)((i * 13U + 5U) & 0xffU);
	}
	mu_assert_true(rz_xchacha20_crypt(key, nonce, 0, large_pt, large_expected, sizeof(large_pt)), "one-shot 4161B");

	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "xchacha20"), "use xchacha20 4KiB");
	mu_assert_true(rz_crypto_set_key(cry, key, sizeof(key), 0, RZ_CRYPTO_DIR_ENCRYPT), "set key 4KiB");
	mu_assert_true(rz_crypto_set_iv(cry, nonce, RZ_XCHACHA20_NONCE_SIZE), "set 24B nonce 4KiB");
	mu_assert_true(rz_crypto_update(cry, large_pt, 1), "4KiB chunk 1B");
	mu_assert_true(rz_crypto_update(cry, large_pt + 1, 4096), "4KiB chunk 4096B");
	mu_assert_true(rz_crypto_final(cry, large_pt + 4097, 64), "4KiB chunk 64B");
	out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, (int)sizeof(large_expected), "4KiB len");
	mu_assert_memeq(out, large_expected, sizeof(large_expected), "4KiB chunked matches one-shot");

	rz_crypto_free(cry);
	mu_end;
}

bool all_tests() {
	mu_run_test(test_use);
	mu_run_test(test_multi_use);
	mu_run_test(test_base16_decrypt_unterminated);
	mu_run_test(test_base16_decrypt_odd);
	mu_run_test(test_chacha20_rfc8439);
	mu_run_test(test_chacha20_errors);
	mu_run_test(test_xchacha20_draft);
	mu_run_test(test_xchacha20_errors);
	mu_run_test(test_xchacha20_streaming_boundaries);
	return tests_passed != tests_run;
}

mu_main(all_tests)
