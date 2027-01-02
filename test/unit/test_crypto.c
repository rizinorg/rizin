// SPDX-FileCopyrightText: 2023 Riccardo Schirone <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_crypto.h>
#include <rz_crypto/rz_xxtea.h>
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

bool test_xxtea_vectors(void) {
	static const ut8 key[16] = {
		0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
		0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
	};
	// 8-byte (2-word) vector
	static const ut8 pt8[8] = { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };
	static const ut8 ct8[8] = { 0x56, 0xf7, 0x99, 0x1f, 0xe6, 0x94, 0x6d, 0x54 };

	// 20-byte (5-word) vector
	static const ut8 pt20[20] = "Hello XXTEA Rizin!!!";
	static const ut8 ct20[20] = {
		0x3e, 0x7b, 0x0f, 0xb8, 0x36, 0x31, 0xfc, 0x3a,
		0x54, 0xc3, 0x06, 0x07, 0x26, 0x14, 0x1d, 0x32,
		0x07, 0x1a, 0xca, 0x88
	};

	// Direct C API test
	ut32 key_words[4] = { 0x03020100U, 0x07060504U, 0x0b0a0908U, 0x0f0e0d0cU };
	ut32 block[2] = { 0x04030201U, 0x08070605U };
	mu_assert_true(rz_xxtea_encrypt(block, 2, key_words), "rz_xxtea_encrypt 2 words");
	mu_assert_eq(block[0], 0x1f99f756U, "word 0 encrypted");
	mu_assert_eq(block[1], 0x546d94e6U, "word 1 encrypted");
	mu_assert_true(rz_xxtea_decrypt(block, 2, key_words), "rz_xxtea_decrypt 2 words");
	mu_assert_eq(block[0], 0x04030201U, "word 0 decrypted");
	mu_assert_eq(block[1], 0x08070605U, "word 1 decrypted");

	// Plugin API: 8-byte single-shot encrypt/decrypt
	RzCrypto *cry = rz_crypto_new();
	mu_assert_true(rz_crypto_use(cry, "xxtea"), "use xxtea");
	mu_assert_eq(cry->h->get_key_size(cry), 0, "key size 0 before set_key");
	mu_assert_true(rz_crypto_set_key(cry, key, sizeof(key), 0, RZ_CRYPTO_DIR_ENCRYPT), "set key enc");
	mu_assert_eq(cry->h->get_key_size(cry), 16, "key size 16 after set_key");
	mu_assert_true(rz_crypto_final(cry, pt8, sizeof(pt8)), "encrypt 8B");
	int out_len = 0;
	const ut8 *out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, (int)sizeof(ct8), "8B ct len");
	mu_assert_memeq(out, ct8, sizeof(ct8), "8B ct match");

	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "xxtea"), "use xxtea dec");
	mu_assert_true(rz_crypto_set_key(cry, key, sizeof(key), 0, RZ_CRYPTO_DIR_DECRYPT), "set key dec");
	mu_assert_true(rz_crypto_update(cry, ct8, sizeof(ct8)), "update 8B ct");
	mu_assert_true(rz_crypto_final(cry, NULL, 0), "final 8B ct");
	out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, (int)sizeof(pt8), "8B pt len");
	mu_assert_memeq(out, pt8, sizeof(pt8), "8B pt match");

	// Chunked buffering across arbitrary boundaries (3 + 5 + 12 = 20B) and >64B buffer growth
	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "xxtea"), "use xxtea chunked");
	mu_assert_true(rz_crypto_set_key(cry, key, sizeof(key), 0, RZ_CRYPTO_DIR_ENCRYPT), "set key chunked");
	mu_assert_true(rz_crypto_update(cry, pt20, 3), "chunk 3B");
	mu_assert_true(rz_crypto_update(cry, pt20 + 3, 5), "chunk 5B");
	mu_assert_true(rz_crypto_update(cry, pt20 + 8, 12), "chunk 12B");
	mu_assert_true(rz_crypto_final(cry, NULL, 0), "final 20B");
	out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, (int)sizeof(ct20), "20B ct len");
	mu_assert_memeq(out, ct20, sizeof(ct20), "20B ct match");

	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "xxtea"), "use xxtea 20B dec");
	mu_assert_true(rz_crypto_set_key(cry, key, sizeof(key), 0, RZ_CRYPTO_DIR_DECRYPT), "set key 20B dec");
	mu_assert_true(rz_crypto_update(cry, ct20, 11), "dec chunk 11B");
	mu_assert_true(rz_crypto_final(cry, ct20 + 11, 9), "dec final 9B");
	out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, (int)sizeof(pt20), "20B pt len");
	mu_assert_memeq(out, pt20, sizeof(pt20), "20B pt match");

	// Multi-block buffer growth (>64B initial cap: 128B round-trip)
	ut8 large_pt[128];
	for (size_t i = 0; i < sizeof(large_pt); i++) {
		large_pt[i] = (ut8)i;
	}
	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "xxtea"), "use xxtea 128B enc");
	mu_assert_true(rz_crypto_set_key(cry, key, sizeof(key), 0, RZ_CRYPTO_DIR_ENCRYPT), "set key 128B");
	mu_assert_true(rz_crypto_update(cry, large_pt, 48), "enc 48B");
	mu_assert_true(rz_crypto_update(cry, large_pt + 48, 80), "enc 80B");
	mu_assert_true(rz_crypto_final(cry, NULL, 0), "final 128B");
	out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, (int)sizeof(large_pt), "128B ct len");
	ut8 large_ct[128];
	memcpy(large_ct, out, sizeof(large_ct));

	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "xxtea"), "use xxtea 128B dec");
	mu_assert_true(rz_crypto_set_key(cry, key, sizeof(key), 0, RZ_CRYPTO_DIR_DECRYPT), "set key 128B dec");
	mu_assert_true(rz_crypto_final(cry, large_ct, sizeof(large_ct)), "dec 128B");
	out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, (int)sizeof(large_pt), "128B pt len");
	mu_assert_memeq(out, large_pt, sizeof(large_pt), "128B round-trip");

	mu_assert_streq(rz_crypto_name(RZ_CRYPTO_XXTEA), "xxtea", "rz_crypto_name xxtea");
	rz_crypto_free(cry);
	mu_end;
}

bool test_xxtea_errors(void) {
	static const ut8 key[16] = { 0 };
	static const ut8 msg[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
	ut32 word[1] = { 0x12345678U };
	ut32 k[4] = { 0 };

	// Direct API invalid lengths
	mu_assert_false(rz_xxtea_encrypt(word, 1, k), "encrypt n=1 rejected");
	mu_assert_false(rz_xxtea_decrypt(word, 1, k), "decrypt n=1 rejected");

	RzCrypto *cry = rz_crypto_new();
	mu_assert_true(rz_crypto_use(cry, "xxtea"), "use xxtea");

	// Missing key / wrong key lengths
	mu_assert_false(rz_crypto_update(cry, msg, sizeof(msg)), "update without key fails");
	mu_assert_false(rz_crypto_final(cry, msg, sizeof(msg)), "final without key fails");
	mu_assert_false(rz_crypto_set_key(cry, key, 15, 0, RZ_CRYPTO_DIR_ENCRYPT), "15-byte key rejected");
	mu_assert_false(rz_crypto_set_key(cry, key, 17, 0, RZ_CRYPTO_DIR_ENCRYPT), "17-byte key rejected");

	mu_assert_true(rz_crypto_set_key(cry, key, sizeof(key), 0, RZ_CRYPTO_DIR_ENCRYPT), "16-byte key accepted");
	mu_assert_false(rz_crypto_update(cry, msg, -1), "negative len update rejected");
	mu_assert_false(rz_crypto_update(cry, NULL, 8), "null buf update rejected");
	mu_assert_true(rz_crypto_update(cry, NULL, 0), "zero-len update is no-op");
	mu_assert_false(rz_crypto_final(cry, msg, -1), "negative len final rejected");
	mu_assert_false(rz_crypto_final(cry, NULL, 8), "null buf final rejected");

	// Too short (<8B) or unaligned (not multiple of 4B)
	mu_assert_false(rz_crypto_final(cry, NULL, 0), "0-byte message rejected");
	mu_assert_false(rz_crypto_final(cry, msg, 4), "4-byte message rejected");
	mu_assert_false(rz_crypto_final(cry, msg, 7), "7-byte message rejected");

	rz_crypto_free(cry);
	mu_end;
}

bool all_tests() {
	mu_run_test(test_use);
	mu_run_test(test_multi_use);
	mu_run_test(test_base16_decrypt_unterminated);
	mu_run_test(test_base16_decrypt_odd);
	mu_run_test(test_xxtea_vectors);
	mu_run_test(test_xxtea_errors);
	return tests_passed != tests_run;
}

mu_main(all_tests)
