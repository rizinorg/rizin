// SPDX-FileCopyrightText: 2023 Riccardo Schirone <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_crypto.h>
#include <rz_crypto/rz_salsa20.h>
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

static bool test_salsa20_vectors(void) {
	/* eSTREAM Set 1 Vector 0 (256-bit and 128-bit) */
	ut8 k_estream[RZ_SALSA20_KEY256_SIZE] = { 0 };
	k_estream[0] = 0x80;
	const ut8 n_zero[RZ_SALSA20_NONCE_SIZE] = { 0 };
	const ut8 zeros[16] = { 0 };
	const ut8 estream_256[16] = {
		0xe3, 0xbe, 0x8f, 0xdd, 0x8b, 0xec, 0xa2, 0xe3,
		0xea, 0x8e, 0xf9, 0x47, 0x5b, 0x29, 0xa6, 0xe7
	};
	const ut8 estream_128[16] = {
		0x4d, 0xfa, 0x5e, 0x48, 0x1d, 0xa2, 0x3e, 0xa0,
		0x9a, 0x31, 0x02, 0x20, 0x50, 0x85, 0x99, 0x36
	};
	ut8 out_ks[16] = { 0 };
	mu_assert_true(rz_salsa20_crypt(k_estream, RZ_SALSA20_KEY256_SIZE, n_zero, 0, zeros, out_ks, sizeof(zeros)), "eSTREAM 256");
	mu_assert_memeq(out_ks, estream_256, sizeof(estream_256), "eSTREAM Salsa20-256 vector");
	mu_assert_true(rz_salsa20_crypt(k_estream, RZ_SALSA20_KEY128_SIZE, n_zero, 0, zeros, out_ks, sizeof(zeros)), "eSTREAM 128");
	mu_assert_memeq(out_ks, estream_128, sizeof(estream_128), "eSTREAM Salsa20-128 vector");
	mu_assert_true(rz_salsa20_crypt(k_estream, RZ_SALSA20_KEY256_SIZE, n_zero, 0, NULL, NULL, 0), "zero-len salsa20");
	mu_assert_false(rz_salsa20_crypt(k_estream, RZ_SALSA20_KEY128_SIZE - 1, n_zero, 0, zeros, out_ks, sizeof(zeros)), "bad keylen");
	mu_assert_streq(rz_crypto_name(RZ_CRYPTO_SALSA20), "salsa20", "salsa20 selector");

	/* Multi-block streaming & counter IV (74 bytes > 64-byte block) */
	const ut8 key[RZ_SALSA20_KEY256_SIZE] = {
		0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
		0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
		0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
		0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
	};
	const ut8 iv_ctr1[RZ_SALSA20_IV_COUNTER_SIZE] = {
		0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
		0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
	};
	const char pt[] = "Salsa20 stream cipher verification across 64-byte block boundary in rizin!";
	const size_t pt_len = sizeof(pt) - 1;
	const ut8 expected_256[] = {
		0x7e, 0xe7, 0x4a, 0xd5, 0xef, 0x16, 0x2c, 0xb2, 0x07, 0xe9, 0xb5, 0x8a,
		0xc6, 0x26, 0x4e, 0x87, 0xd1, 0x1f, 0x5f, 0x3b, 0xd7, 0xde, 0x83, 0x19,
		0x7f, 0x15, 0x3b, 0x2a, 0x7f, 0x76, 0xa8, 0x55, 0xb3, 0xe9, 0x48, 0x2d,
		0x91, 0x6f, 0x8f, 0x40, 0x1f, 0x64, 0x3c, 0x7c, 0x7b, 0xfb, 0x7f, 0x25,
		0x69, 0x15, 0x46, 0x85, 0xce, 0x73, 0x1c, 0xee, 0x17, 0xad, 0x46, 0x4f,
		0xaa, 0x2b, 0x8e, 0xa5, 0x29, 0xc3, 0xda, 0xe3, 0xa2, 0x58, 0x3c, 0x13,
		0xdc, 0x67
	};
	const ut8 expected_128[] = {
		0x75, 0xbf, 0x40, 0xa7, 0xbf, 0xa6, 0xee, 0xd2, 0x35, 0xf6, 0x37, 0xdb,
		0x69, 0xa2, 0x83, 0xd0, 0xc5, 0x22, 0xbb, 0x99, 0x06, 0x92, 0x37, 0x6f,
		0x37, 0xd5, 0x61, 0x22, 0xd1, 0x9b, 0x6e, 0x3d, 0x85, 0x59, 0xc2, 0xc8,
		0xf0, 0x6a, 0x57, 0x32, 0x33, 0xb9, 0x13, 0x13, 0xa7, 0x5d, 0x08, 0x4c,
		0x9c, 0x08, 0xc9, 0x6a, 0xb9, 0x4a, 0x5b, 0xe0, 0x25, 0x2a, 0xef, 0xef,
		0xf9, 0xa1, 0xf8, 0xc3, 0x9b, 0x4d, 0x8e, 0xa8, 0xce, 0x5d, 0x25, 0xfa,
		0x80, 0x02
	};
	const ut8 expected_ctr1[] = {
		0x5a, 0xcb, 0xd8, 0xb0, 0xb1, 0x03, 0x76, 0x5a, 0xc1, 0x32, 0xd7, 0x16,
		0x4a, 0xa3, 0x7b, 0x4f, 0x21, 0x12, 0x2b, 0x22, 0x2a, 0x39, 0x10, 0x0e,
		0x8b, 0xcf, 0xfe, 0x90, 0x6e, 0x5d, 0xc2, 0x22, 0x24, 0x26, 0x0e, 0x3f,
		0x8e, 0x3f, 0x6c, 0x50, 0x94, 0xf6, 0x62, 0xb9, 0x19, 0x27, 0x94, 0xee,
		0x28, 0x92, 0x50, 0x03, 0x7b, 0xbe, 0xa0, 0x8c, 0x8c, 0xff, 0xbf, 0x85,
		0x5e, 0xeb, 0x39, 0xaf, 0x40, 0x98, 0x8f, 0x72, 0xf4, 0x13, 0x5f, 0x3a,
		0x2d, 0x01
	};
	mu_assert_eq(pt_len, sizeof(expected_256), "pt len");

	RzCrypto *cry = rz_crypto_new();
	mu_assert_notnull(cry, "crypto_new");
	mu_assert_true(rz_crypto_use(cry, "salsa20"), "use salsa20");
	mu_assert_true(rz_crypto_set_key(cry, key, RZ_SALSA20_KEY256_SIZE, 0, RZ_CRYPTO_DIR_ENCRYPT), "set 256 key");
	mu_assert_eq(cry->h->get_key_size(cry), RZ_SALSA20_KEY256_SIZE, "256 key size");
	mu_assert_true(rz_crypto_set_iv(cry, iv_ctr1, RZ_SALSA20_NONCE_SIZE), "set 8B nonce");
	const size_t chunks[] = { 13, 51, 10 };
	size_t off = 0;
	for (size_t i = 0; i < RZ_ARRAY_SIZE(chunks) - 1; i++) {
		mu_assert_true(rz_crypto_update(cry, (const ut8 *)pt + off, (int)chunks[i]), "salsa20 chunk");
		off += chunks[i];
	}
	mu_assert_true(rz_crypto_final(cry, (const ut8 *)pt + off, (int)chunks[RZ_ARRAY_SIZE(chunks) - 1]), "salsa20 final");
	int out_len = 0;
	const ut8 *out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, (int)pt_len, "salsa20 256 len");
	mu_assert_memeq(out, expected_256, sizeof(expected_256), "salsa20 256 streamed");

	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "salsa20"), "use salsa20 128");
	mu_assert_true(rz_crypto_set_key(cry, key, RZ_SALSA20_KEY128_SIZE, 0, RZ_CRYPTO_DIR_ENCRYPT), "set 128 key");
	mu_assert_eq(cry->h->get_key_size(cry), RZ_SALSA20_KEY128_SIZE, "128 key size");
	mu_assert_true(rz_crypto_set_iv(cry, iv_ctr1, RZ_SALSA20_NONCE_SIZE), "set 8B nonce 128");
	mu_assert_true(rz_crypto_update(cry, (const ut8 *)pt, (int)pt_len), "salsa20 128 update");
	mu_assert_true(rz_crypto_final(cry, NULL, 0), "salsa20 empty final");
	out = rz_crypto_get_output(cry, &out_len);
	mu_assert_memeq(out, expected_128, sizeof(expected_128), "salsa20 128 ct");

	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "salsa20"), "use salsa20 ctr1");
	mu_assert_true(rz_crypto_set_key(cry, key, RZ_SALSA20_KEY256_SIZE, 0, RZ_CRYPTO_DIR_ENCRYPT), "set key ctr1");
	mu_assert_true(rz_crypto_set_iv(cry, iv_ctr1, sizeof(iv_ctr1)), "set 16B counter IV");
	mu_assert_true(rz_crypto_final(cry, (const ut8 *)pt, (int)pt_len), "salsa20 ctr1");
	out = rz_crypto_get_output(cry, &out_len);
	mu_assert_memeq(out, expected_ctr1, sizeof(expected_ctr1), "salsa20 ctr1 ct");

	rz_crypto_free(cry);
	mu_end;
}

static bool test_xsalsa20_vectors(void) {
	/* NaCl HSalsa20 / XSalsa20 test vector */
	const ut8 key[RZ_SALSA20_KEY256_SIZE] = {
		0x1b, 0x27, 0x55, 0x64, 0x73, 0xe9, 0x85, 0xd4,
		0x62, 0xcd, 0x51, 0x19, 0x7a, 0x9a, 0x46, 0xc7,
		0x60, 0x09, 0x54, 0x9e, 0xac, 0x64, 0x74, 0xf2,
		0x06, 0xc4, 0xee, 0x08, 0x44, 0xf6, 0x83, 0x89
	};
	const ut8 iv_ctr1[RZ_XSALSA20_IV_COUNTER_SIZE] = {
		0x69, 0x69, 0x6e, 0xe9, 0x55, 0xb6, 0x2b, 0x73,
		0xcd, 0x62, 0xbd, 0xa8, 0x75, 0xfc, 0x73, 0xd6,
		0x82, 0x19, 0xe0, 0x03, 0x6b, 0x7a, 0x0b, 0x37,
		0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
	};
	const ut8 expected_subkey[RZ_SALSA20_KEY256_SIZE] = {
		0xdc, 0x90, 0x8d, 0xda, 0x0b, 0x93, 0x44, 0xa9,
		0x53, 0x62, 0x9b, 0x73, 0x38, 0x20, 0x77, 0x88,
		0x80, 0xf3, 0xce, 0xb4, 0x21, 0xbb, 0x61, 0xb9,
		0x1c, 0xbd, 0x4c, 0x3e, 0x66, 0x25, 0x6c, 0xe4
	};
	const ut8 expected_ks0[16] = {
		0xee, 0xa6, 0xa7, 0x25, 0x1c, 0x1e, 0x72, 0x91,
		0x6d, 0x11, 0xc2, 0xcb, 0x21, 0x4d, 0x3c, 0x25
	};
	ut8 subkey[RZ_SALSA20_KEY256_SIZE] = { 0 };
	rz_hsalsa20(key, iv_ctr1, subkey);
	mu_assert_memeq(subkey, expected_subkey, sizeof(expected_subkey), "HSalsa20 NaCl subkey");
	ut8 ks0[16] = { 0 };
	mu_assert_true(rz_xsalsa20_crypt(key, iv_ctr1, 0, ks0, ks0, sizeof(ks0)), "XSalsa20 NaCl ks0");
	mu_assert_memeq(ks0, expected_ks0, sizeof(expected_ks0), "XSalsa20 NaCl vector");
	mu_assert_true(rz_xsalsa20_crypt(key, iv_ctr1, 0, NULL, NULL, 0), "zero-len xsalsa20");
	mu_assert_streq(rz_crypto_name(RZ_CRYPTO_XSALSA20), "xsalsa20", "xsalsa20 selector");

	const char pt[] = "Salsa20 stream cipher verification across 64-byte block boundary in rizin!";
	const size_t pt_len = sizeof(pt) - 1;
	const ut8 expected_xct[] = {
		0xbd, 0xc7, 0xcb, 0x56, 0x7d, 0x2c, 0x42, 0xb1, 0x1e, 0x65, 0xb0, 0xae,
		0x40, 0x20, 0x1c, 0x46, 0x4c, 0x49, 0x7a, 0x78, 0xfc, 0x03, 0x38, 0x00,
		0x5f, 0x0c, 0x79, 0xcd, 0xab, 0xae, 0x8c, 0xe9, 0x5f, 0xf0, 0x44, 0x3b,
		0x17, 0x9b, 0x8f, 0xd5, 0x7e, 0xa2, 0x75, 0x98, 0xf4, 0x75, 0x03, 0xc1,
		0x7f, 0x3b, 0x89, 0xe1, 0x35, 0x4c, 0x36, 0x50, 0x6e, 0x66, 0x49, 0x30,
		0x31, 0xe4, 0x25, 0xef, 0x05, 0x5a, 0x15, 0xf3, 0xd9, 0x08, 0xe7, 0x08,
		0x39, 0x41
	};
	const ut8 expected_xctr1[] = {
		0x76, 0x52, 0x17, 0xa0, 0xca, 0x53, 0xad, 0x41, 0x24, 0x14, 0xaa, 0xa0,
		0xd3, 0x49, 0x88, 0x38, 0x74, 0x7e, 0x96, 0x6b, 0xca, 0x87, 0x98, 0x73,
		0x48, 0xd2, 0x65, 0x1f, 0x31, 0xfe, 0xb8, 0x60, 0xd5, 0xdb, 0x26, 0xa7,
		0x7b, 0x93, 0x53, 0x94, 0x04, 0xf8, 0x1a, 0x0e, 0xc4, 0xb3, 0xdf, 0x8d,
		0x17, 0xf4, 0x74, 0x6e, 0xe8, 0xa8, 0x95, 0x40, 0xdd, 0x4e, 0x45, 0x92,
		0x6e, 0x0e, 0x84, 0x7d, 0xbd, 0x63, 0x32, 0xaa, 0xf0, 0x9d, 0x53, 0x4a,
		0x71, 0x21
	};

	RzCrypto *cry = rz_crypto_new();
	mu_assert_notnull(cry, "crypto_new");
	mu_assert_true(rz_crypto_use(cry, "xsalsa20"), "use xsalsa20");
	mu_assert_true(rz_crypto_set_iv(cry, iv_ctr1, RZ_XSALSA20_NONCE_SIZE), "set 24B IV first");
	mu_assert_true(rz_crypto_set_key(cry, key, sizeof(key), 0, RZ_CRYPTO_DIR_ENCRYPT), "set key after IV");
	mu_assert_eq(cry->h->get_key_size(cry), RZ_SALSA20_KEY256_SIZE, "xsalsa20 key size");
	mu_assert_true(rz_crypto_update(cry, (const ut8 *)pt, 17), "xsalsa20 chunk1");
	mu_assert_true(rz_crypto_update(cry, (const ut8 *)pt + 17, (int)(pt_len - 17)), "xsalsa20 chunk2");
	mu_assert_true(rz_crypto_final(cry, NULL, 0), "xsalsa20 empty final");
	int out_len = 0;
	const ut8 *out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, (int)pt_len, "xsalsa20 len");
	mu_assert_memeq(out, expected_xct, sizeof(expected_xct), "xsalsa20 ct");

	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "xsalsa20"), "use xsalsa20 ctr1");
	mu_assert_true(rz_crypto_set_key(cry, key, sizeof(key), 0, RZ_CRYPTO_DIR_DECRYPT), "set decrypt key");
	mu_assert_true(rz_crypto_set_iv(cry, iv_ctr1, sizeof(iv_ctr1)), "set 32B counter IV");
	mu_assert_true(rz_crypto_final(cry, expected_xctr1, (int)sizeof(expected_xctr1)), "xsalsa20 ctr1 decrypt");
	out = rz_crypto_get_output(cry, &out_len);
	mu_assert_memeq(out, (const ut8 *)pt, pt_len, "xsalsa20 ctr1 plaintext");

	rz_crypto_free(cry);
	mu_end;
}

static bool test_salsa20_errors(void) {
	const ut8 key[RZ_SALSA20_KEY256_SIZE] = { 0 };
	const ut8 iv_max[RZ_SALSA20_IV_COUNTER_SIZE] = {
		0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
	};
	const ut8 xiv_max[RZ_XSALSA20_IV_COUNTER_SIZE] = {
		0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
		0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
		0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
	};
	const ut8 block[RZ_SALSA20_BLOCK_SIZE] = { 0 };
	ut8 over[RZ_SALSA20_BLOCK_SIZE + 1] = { 0 };

	RzCrypto *cry = rz_crypto_new();
	mu_assert_notnull(cry, "crypto_new");
	mu_assert_true(rz_crypto_use(cry, "salsa20"), "use salsa20");
	mu_assert_eq(cry->h->get_key_size(cry), 0, "unset salsa20 key size");
	mu_assert_false(rz_crypto_update(cry, block, sizeof(block)), "salsa20 update no key");
	mu_assert_false(rz_crypto_set_key(cry, key, 10, 0, RZ_CRYPTO_DIR_ENCRYPT), "bad salsa20 key len");
	mu_assert_true(rz_crypto_set_key(cry, key, sizeof(key), 0, RZ_CRYPTO_DIR_ENCRYPT), "valid salsa20 key");
	mu_assert_false(rz_crypto_update(cry, block, sizeof(block)), "salsa20 update no iv");
	mu_assert_false(rz_crypto_set_iv(cry, iv_max, 4), "bad salsa20 iv len");
	mu_assert_true(rz_crypto_set_iv(cry, iv_max, sizeof(iv_max)), "max counter iv");
	mu_assert_true(rz_crypto_update(cry, NULL, 0), "zero len update");
	mu_assert_false(rz_crypto_update(cry, block, -1), "neg len");
	mu_assert_false(rz_crypto_update(cry, NULL, 1), "null buf");
	mu_assert_true(rz_crypto_update(cry, block, sizeof(block)), "last block at UT64_MAX");
	mu_assert_false(rz_crypto_update(cry, block, 1), "counter wrap fails");
	mu_assert_false(rz_salsa20_crypt(key, sizeof(key), iv_max, UT64_MAX, over, over, sizeof(over)), "one-shot wrap fails");

	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "xsalsa20"), "use xsalsa20");
	mu_assert_eq(cry->h->get_key_size(cry), 0, "unset xsalsa20 key size");
	mu_assert_false(rz_crypto_update(cry, block, sizeof(block)), "xsalsa20 update no key");
	mu_assert_false(rz_crypto_set_key(cry, key, RZ_SALSA20_KEY128_SIZE, 0, RZ_CRYPTO_DIR_ENCRYPT), "16B key rejected");
	mu_assert_true(rz_crypto_set_key(cry, key, sizeof(key), 0, RZ_CRYPTO_DIR_ENCRYPT), "32B key");
	mu_assert_false(rz_crypto_update(cry, block, sizeof(block)), "xsalsa20 update no iv");
	mu_assert_false(rz_crypto_set_iv(cry, xiv_max, RZ_SALSA20_NONCE_SIZE), "8B iv rejected");
	mu_assert_true(rz_crypto_set_iv(cry, xiv_max, sizeof(xiv_max)), "32B max iv");
	mu_assert_true(rz_crypto_update(cry, NULL, 0), "xsalsa20 zero len");
	mu_assert_false(rz_crypto_update(cry, block, -1), "xsalsa20 neg len");
	mu_assert_false(rz_crypto_update(cry, NULL, 1), "xsalsa20 null buf");
	mu_assert_true(rz_crypto_update(cry, block, sizeof(block)), "xsalsa20 last block");
	mu_assert_false(rz_crypto_update(cry, block, 1), "xsalsa20 counter wrap");
	mu_assert_false(rz_xsalsa20_crypt(key, xiv_max, UT64_MAX, over, over, sizeof(over)), "xsalsa20 one-shot wrap");

	/* Multi-block counter boundary at UT64_MAX - 1: atomic rejection, exact drain, and aligned exhaustion */
	ut8 xiv_near_max[RZ_XSALSA20_IV_COUNTER_SIZE];
	memcpy(xiv_near_max, xiv_max, sizeof(xiv_near_max));
	xiv_near_max[RZ_XSALSA20_NONCE_SIZE] = 0xfe;
	ut8 msg2[RZ_SALSA20_BLOCK_SIZE * 2];
	ut8 ref2[RZ_SALSA20_BLOCK_SIZE * 2];
	for (size_t i = 0; i < sizeof(msg2); i++) {
		msg2[i] = (ut8)(i * 11U + 5U);
	}
	mu_assert_true(rz_xsalsa20_crypt(key, xiv_near_max, UT64_MAX - 1, msg2, ref2, sizeof(msg2)), "one-shot near-max 2 blocks");

	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "xsalsa20"), "use xsalsa20 near-max partial");
	mu_assert_true(rz_crypto_set_key(cry, key, sizeof(key), 0, RZ_CRYPTO_DIR_ENCRYPT), "set key near-max");
	mu_assert_true(rz_crypto_set_iv(cry, xiv_near_max, sizeof(xiv_near_max)), "set near-max IV");
	ut8 over2[RZ_SALSA20_BLOCK_SIZE * 2 + 1] = { 0 };
	mu_assert_false(rz_crypto_update(cry, over2, sizeof(over2)), "3 blocks at UT64_MAX-1 rejected");
	mu_assert_true(rz_crypto_update(cry, msg2, 100), "100 bytes across UT64_MAX-1 and UT64_MAX");
	mu_assert_false(rz_crypto_update(cry, msg2 + 100, 29), "exceeding remaining buffered bytes fails");
	mu_assert_true(rz_crypto_update(cry, msg2 + 100, 28), "exact drain of remaining buffered bytes succeeds");
	mu_assert_false(rz_crypto_update(cry, block, 1), "byte after exact drain fails");
	int out_len = 0;
	const ut8 *out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, (int)sizeof(ref2), "near-max partial total len");
	mu_assert_memeq(out, ref2, sizeof(ref2), "near-max partial matches one-shot");

	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "xsalsa20"), "use xsalsa20 near-max aligned");
	mu_assert_true(rz_crypto_set_key(cry, key, sizeof(key), 0, RZ_CRYPTO_DIR_ENCRYPT), "set key near-max aligned");
	mu_assert_true(rz_crypto_set_iv(cry, xiv_near_max, sizeof(xiv_near_max)), "set near-max IV aligned");
	mu_assert_true(rz_crypto_update(cry, msg2, sizeof(msg2)), "exact 2 full blocks at UT64_MAX-1");
	mu_assert_false(rz_crypto_update(cry, block, 1), "byte after aligned UT64_MAX exhaustion fails");
	out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, (int)sizeof(ref2), "near-max aligned total len");
	mu_assert_memeq(out, ref2, sizeof(ref2), "near-max aligned matches one-shot");

	rz_crypto_free(cry);
	mu_end;
}

static bool test_xsalsa20_streaming_boundaries(void) {
	const ut8 key[RZ_SALSA20_KEY256_SIZE] = {
		0x1b, 0x27, 0x55, 0x64, 0x73, 0xe9, 0x85, 0xd4,
		0x62, 0xcd, 0x51, 0x19, 0x7a, 0x9a, 0x46, 0xc7,
		0x60, 0x09, 0x54, 0x9e, 0xac, 0x64, 0x74, 0xf2,
		0x06, 0xc4, 0xee, 0x08, 0x44, 0xf6, 0x83, 0x89
	};
	const ut8 iv_ctr5[RZ_XSALSA20_IV_COUNTER_SIZE] = {
		0x69, 0x69, 0x6e, 0xe9, 0x55, 0xb6, 0x2b, 0x73,
		0xcd, 0x62, 0xbd, 0xa8, 0x75, 0xfc, 0x73, 0xd6,
		0x82, 0x19, 0xe0, 0x03, 0x6b, 0x7a, 0x0b, 0x37,
		0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
	};

	/* 658 bytes (> 10 blocks) covering every partial-drain, full-block, and tail transition */
	const size_t chunks[] = { 1, 7, 56, 128, 130, 63, 191, 65, 17 };
	ut8 pt[658];
	ut8 expected[658];
	for (size_t i = 0; i < sizeof(pt); i++) {
		pt[i] = (ut8)((i * 29U + 13U) & 0xffU);
	}
	mu_assert_true(rz_xsalsa20_crypt(key, iv_ctr5, 5, pt, expected, sizeof(pt)), "one-shot 658B");

	RzCrypto *cry = rz_crypto_new();
	mu_assert_notnull(cry, "crypto_new");
	mu_assert_true(rz_crypto_use(cry, "xsalsa20"), "use xsalsa20 single-shot");
	mu_assert_true(rz_crypto_set_key(cry, key, sizeof(key), 0, RZ_CRYPTO_DIR_ENCRYPT), "set key");
	mu_assert_true(rz_crypto_set_iv(cry, iv_ctr5, sizeof(iv_ctr5)), "set IV");
	mu_assert_true(rz_crypto_update(cry, pt, (int)sizeof(pt)), "plugin single-shot 658B");
	int out_len = 0;
	const ut8 *out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, (int)sizeof(expected), "single-shot len");
	mu_assert_memeq(out, expected, sizeof(expected), "single-shot matches one-shot");

	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "xsalsa20"), "use xsalsa20 multi-chunk");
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

	/* 64-bit counter low-to-high 32-bit carry boundary (0xffffffff -> 0x100000000+) */
	ut8 iv_carry[RZ_XSALSA20_IV_COUNTER_SIZE];
	memcpy(iv_carry, iv_ctr5, RZ_XSALSA20_NONCE_SIZE);
	iv_carry[RZ_XSALSA20_NONCE_SIZE + 0] = 0xff;
	iv_carry[RZ_XSALSA20_NONCE_SIZE + 1] = 0xff;
	iv_carry[RZ_XSALSA20_NONCE_SIZE + 2] = 0xff;
	iv_carry[RZ_XSALSA20_NONCE_SIZE + 3] = 0xff;
	iv_carry[RZ_XSALSA20_NONCE_SIZE + 4] = 0x00;
	iv_carry[RZ_XSALSA20_NONCE_SIZE + 5] = 0x00;
	iv_carry[RZ_XSALSA20_NONCE_SIZE + 6] = 0x00;
	iv_carry[RZ_XSALSA20_NONCE_SIZE + 7] = 0x00;
	ut8 carry_expected[300];
	mu_assert_true(rz_xsalsa20_crypt(key, iv_carry, 0xffffffffULL, pt, carry_expected, sizeof(carry_expected)), "one-shot carry");

	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "xsalsa20"), "use xsalsa20 carry");
	mu_assert_true(rz_crypto_set_key(cry, key, sizeof(key), 0, RZ_CRYPTO_DIR_ENCRYPT), "set key carry");
	mu_assert_true(rz_crypto_set_iv(cry, iv_carry, sizeof(iv_carry)), "set carry IV");
	const size_t carry_chunks[] = { 17, 128, 63, 92 };
	off = 0;
	for (size_t i = 0; i < RZ_ARRAY_SIZE(carry_chunks); i++) {
		mu_assert_true(rz_crypto_update(cry, pt + off, (int)carry_chunks[i]), "carry chunk");
		off += carry_chunks[i];
	}
	mu_assert_eq(off, sizeof(carry_expected), "carry sum");
	out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, (int)sizeof(carry_expected), "carry len");
	mu_assert_memeq(out, carry_expected, sizeof(carry_expected), "64-bit carry chunked matches one-shot");

	/* Multi-KiB contiguous chunk (1 + 4096 + 64 = 4161 bytes) */
	ut8 large_pt[4161];
	ut8 large_expected[4161];
	for (size_t i = 0; i < sizeof(large_pt); i++) {
		large_pt[i] = (ut8)((i * 19U + 7U) & 0xffU);
	}
	mu_assert_true(rz_xsalsa20_crypt(key, iv_ctr5, 0, large_pt, large_expected, sizeof(large_pt)), "one-shot 4161B");

	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "xsalsa20"), "use xsalsa20 4KiB");
	mu_assert_true(rz_crypto_set_key(cry, key, sizeof(key), 0, RZ_CRYPTO_DIR_ENCRYPT), "set key 4KiB");
	mu_assert_true(rz_crypto_set_iv(cry, iv_ctr5, RZ_XSALSA20_NONCE_SIZE), "set 24B nonce 4KiB");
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
	mu_run_test(test_salsa20_vectors);
	mu_run_test(test_xsalsa20_vectors);
	mu_run_test(test_salsa20_errors);
	mu_run_test(test_xsalsa20_streaming_boundaries);
	return tests_passed != tests_run;
}

mu_main(all_tests)
