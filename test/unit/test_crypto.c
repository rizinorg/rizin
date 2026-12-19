// SPDX-FileCopyrightText: 2023 Riccardo Schirone <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_crypto.h>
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

bool test_aes_ctr_nist_vectors(void) {
	// NIST SP 800-38A F.5.1 / F.5.3 / F.5.5 (AES-128/192/256-CTR)
	static const ut8 iv[16] = {
		0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7,
		0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff
	};
	static const ut8 pt[64] = {
		0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96,
		0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a,
		0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c,
		0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51,
		0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4, 0x11,
		0xe5, 0xfb, 0xc1, 0x19, 0x1a, 0x0a, 0x52, 0xef,
		0xf6, 0x9f, 0x24, 0x45, 0xdf, 0x4f, 0x9b, 0x17,
		0xad, 0x2b, 0x41, 0x7b, 0xe6, 0x6c, 0x37, 0x10
	};
	static const ut8 key128[16] = {
		0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
		0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c
	};
	static const ut8 ct128[64] = {
		0x87, 0x4d, 0x61, 0x91, 0xb6, 0x20, 0xe3, 0x26,
		0x1b, 0xef, 0x68, 0x64, 0x99, 0x0d, 0xb6, 0xce,
		0x98, 0x06, 0xf6, 0x6b, 0x79, 0x70, 0xfd, 0xff,
		0x86, 0x17, 0x18, 0x7b, 0xb9, 0xff, 0xfd, 0xff,
		0x5a, 0xe4, 0xdf, 0x3e, 0xdb, 0xd5, 0xd3, 0x5e,
		0x5b, 0x4f, 0x09, 0x02, 0x0d, 0xb0, 0x3e, 0xab,
		0x1e, 0x03, 0x1d, 0xda, 0x2f, 0xbe, 0x03, 0xd1,
		0x79, 0x21, 0x70, 0xa0, 0xf3, 0x00, 0x9c, 0xee
	};
	static const ut8 key192[24] = {
		0x8e, 0x73, 0xb0, 0xf7, 0xda, 0x0e, 0x64, 0x52,
		0xc8, 0x10, 0xf3, 0x2b, 0x80, 0x90, 0x79, 0xe5,
		0x62, 0xf8, 0xea, 0xd2, 0x52, 0x2c, 0x6b, 0x7b
	};
	static const ut8 ct192[64] = {
		0x1a, 0xbc, 0x93, 0x24, 0x17, 0x52, 0x1c, 0xa2,
		0x4f, 0x2b, 0x04, 0x59, 0xfe, 0x7e, 0x6e, 0x0b,
		0x09, 0x03, 0x39, 0xec, 0x0a, 0xa6, 0xfa, 0xef,
		0xd5, 0xcc, 0xc2, 0xc6, 0xf4, 0xce, 0x8e, 0x94,
		0x1e, 0x36, 0xb2, 0x6b, 0xd1, 0xeb, 0xc6, 0x70,
		0xd1, 0xbd, 0x1d, 0x66, 0x56, 0x20, 0xab, 0xf7,
		0x4f, 0x78, 0xa7, 0xf6, 0xd2, 0x98, 0x09, 0x58,
		0x5a, 0x97, 0xda, 0xec, 0x58, 0xc6, 0xb0, 0x50
	};
	static const ut8 key256[32] = {
		0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe,
		0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d, 0x77, 0x81,
		0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7,
		0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14, 0xdf, 0xf4
	};
	static const ut8 ct256[64] = {
		0x60, 0x1e, 0xc3, 0x13, 0x77, 0x57, 0x89, 0xa5,
		0xb7, 0xa7, 0xf5, 0x04, 0xbb, 0xf3, 0xd2, 0x28,
		0xf4, 0x43, 0xe3, 0xca, 0x4d, 0x62, 0xb5, 0x9a,
		0xca, 0x84, 0xe9, 0x90, 0xca, 0xca, 0xf5, 0xc5,
		0x2b, 0x09, 0x30, 0xda, 0xa2, 0x3d, 0xe9, 0x4c,
		0xe8, 0x70, 0x17, 0xba, 0x2d, 0x84, 0x98, 0x8d,
		0xdf, 0xc9, 0xc5, 0x8d, 0xb6, 0x7a, 0xad, 0xa6,
		0x13, 0xc2, 0xdd, 0x08, 0x45, 0x79, 0x41, 0xa6
	};
	static const struct {
		const ut8 *key;
		int keylen;
		const ut8 *ct;
	} cases[] = {
		{ key128, 16, ct128 },
		{ key192, 24, ct192 },
		{ key256, 32, ct256 },
	};

	RzCrypto *cry = rz_crypto_new();
	for (size_t c = 0; c < RZ_ARRAY_SIZE(cases); c++) {
		rz_crypto_reset(cry);
		mu_assert_true(rz_crypto_use(cry, "aes-ctr"), "use aes-ctr");
		mu_assert_true(rz_crypto_set_key(cry, cases[c].key, cases[c].keylen, 0, RZ_CRYPTO_DIR_ENCRYPT), "set key enc");
		mu_assert_eq(cry->h->get_key_size(cry), cases[c].keylen, "get_key_size");
		mu_assert_true(rz_crypto_set_iv(cry, iv, sizeof(iv)), "set iv");
		mu_assert_true(rz_crypto_update(cry, pt, sizeof(pt)), "encrypt");
		mu_assert_true(rz_crypto_final(cry, NULL, 0), "final");
		int out_len = 0;
		const ut8 *out = rz_crypto_get_output(cry, &out_len);
		mu_assert_eq(out_len, (int)sizeof(pt), "ct len");
		mu_assert_memeq(out, cases[c].ct, sizeof(pt), "NIST SP 800-38A ct");

		// Decrypt across unaligned streaming chunks (1, 15, 7, 41 bytes)
		rz_crypto_reset(cry);
		mu_assert_true(rz_crypto_use(cry, "aes-ctr"), "use aes-ctr dec");
		mu_assert_true(rz_crypto_set_key(cry, cases[c].key, cases[c].keylen, 0, RZ_CRYPTO_DIR_DECRYPT), "set key dec");
		mu_assert_true(rz_crypto_set_iv(cry, iv, sizeof(iv)), "set iv dec");
		mu_assert_true(rz_crypto_update(cry, cases[c].ct, 1), "chunk 1");
		mu_assert_true(rz_crypto_update(cry, cases[c].ct + 1, 15), "chunk 2");
		mu_assert_true(rz_crypto_update(cry, cases[c].ct + 16, 7), "chunk 3");
		mu_assert_true(rz_crypto_final(cry, cases[c].ct + 23, 41), "chunk 4 final");
		out = rz_crypto_get_output(cry, &out_len);
		mu_assert_eq(out_len, (int)sizeof(pt), "pt len");
		mu_assert_memeq(out, pt, sizeof(pt), "NIST SP 800-38A pt");
	}

	// Verify 128-bit big-endian counter carry/wrap from ff..ff -> 00..00
	static const ut8 wrap_iv[16] = {
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
	};
	static const ut8 zeros[32] = { 0 };
	static const ut8 expected_wrap[32] = {
		0x8a, 0xf2, 0x86, 0x01, 0x42, 0xf7, 0x86, 0xf4,
		0x09, 0x30, 0x7c, 0x1a, 0x3f, 0x7e, 0xaa, 0xac,
		0x7d, 0xf7, 0x6b, 0x0c, 0x1a, 0xb8, 0x99, 0xb3,
		0x3e, 0x42, 0xf0, 0x47, 0xb9, 0x1b, 0x54, 0x6f
	};
	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "aes-ctr"), "use aes-ctr wrap");
	mu_assert_true(rz_crypto_set_key(cry, key128, sizeof(key128), 0, RZ_CRYPTO_DIR_ENCRYPT), "set key wrap");
	mu_assert_true(rz_crypto_set_iv(cry, wrap_iv, sizeof(wrap_iv)), "set wrap iv");
	mu_assert_true(rz_crypto_update(cry, zeros, sizeof(zeros)), "wrap update");
	int wrap_len = 0;
	const ut8 *wrap_out = rz_crypto_get_output(cry, &wrap_len);
	mu_assert_eq(wrap_len, (int)sizeof(zeros), "wrap len");
	mu_assert_memeq(wrap_out, expected_wrap, sizeof(expected_wrap), "128-bit counter wrap");

	mu_assert_streq(rz_crypto_name(RZ_CRYPTO_AES_CTR), "aes-ctr", "rz_crypto_name aes-ctr");
	rz_crypto_free(cry);
	mu_end;
}

bool test_aes_ctr_errors(void) {
	static const ut8 key[16] = { 0 };
	static const ut8 iv[16] = { 0 };
	static const ut8 msg[4] = { 1, 2, 3, 4 };

	RzCrypto *cry = rz_crypto_new();
	mu_assert_true(rz_crypto_use(cry, "aes-ctr"), "use aes-ctr");

	// Missing key / invalid key lengths
	mu_assert_false(rz_crypto_update(cry, msg, sizeof(msg)), "update before key fails");
	mu_assert_false(rz_crypto_set_key(cry, key, 15, 0, RZ_CRYPTO_DIR_ENCRYPT), "15-byte key rejected");
	mu_assert_false(rz_crypto_set_key(cry, key, 17, 0, RZ_CRYPTO_DIR_ENCRYPT), "17-byte key rejected");

	// Missing IV / invalid IV length
	mu_assert_true(rz_crypto_set_key(cry, key, sizeof(key), 0, RZ_CRYPTO_DIR_ENCRYPT), "16-byte key accepted");
	mu_assert_false(rz_crypto_update(cry, msg, sizeof(msg)), "update before iv fails");
	mu_assert_false(rz_crypto_set_iv(cry, iv, 12), "12-byte iv rejected");
	mu_assert_false(rz_crypto_set_iv(cry, iv, 24), "24-byte iv rejected");

	// Invalid length and NULL buffer
	mu_assert_true(rz_crypto_set_iv(cry, iv, sizeof(iv)), "16-byte iv accepted");
	mu_assert_false(rz_crypto_update(cry, msg, -1), "negative len rejected");
	mu_assert_false(rz_crypto_update(cry, NULL, 4), "null buf with len > 0 rejected");
	mu_assert_true(rz_crypto_update(cry, NULL, 0), "zero-len update is no-op");
	mu_assert_true(rz_crypto_final(cry, NULL, 0), "zero-len final is no-op");

	rz_crypto_free(cry);
	mu_end;
}

bool all_tests() {
	mu_run_test(test_use);
	mu_run_test(test_multi_use);
	mu_run_test(test_base16_decrypt_unterminated);
	mu_run_test(test_base16_decrypt_odd);
	mu_run_test(test_aes_ctr_nist_vectors);
	mu_run_test(test_aes_ctr_errors);
	return tests_passed != tests_run;
}

mu_main(all_tests)
