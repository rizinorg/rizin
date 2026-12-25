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

bool test_crypto_shift_ub_ciphers(void) {
	RzCrypto *cry = rz_crypto_new();
	mu_assert_notnull(cry, "rz_crypto_new");

	// Serpent-ECB 128-bit (previously hit signed 1 << 31 UB in serpent_keyschedule / apply_IP)
	const ut8 serpent_key[16] = {
		0xbf, 0xbf, 0xbf, 0xbf, 0xbf, 0xbf, 0xbf, 0xbf,
		0xbf, 0xbf, 0xbf, 0xbf, 0xbf, 0xbf, 0xbf, 0xbf
	};
	const ut8 serpent_exp[16] = {
		0xaf, 0x39, 0x61, 0x4e, 0x74, 0x7b, 0x93, 0x31,
		0xc3, 0x8b, 0x79, 0x7f, 0x52, 0x7e, 0xbe, 0xa6
	};
	mu_assert_true(rz_crypto_use(cry, "serpent-ecb"), "use serpent-ecb");
	mu_assert_true(rz_crypto_set_key(cry, serpent_key, sizeof(serpent_key), 0, RZ_CRYPTO_DIR_ENCRYPT), "serpent key");
	mu_assert_true(rz_crypto_update(cry, serpent_key, sizeof(serpent_key)), "serpent update");
	int out_len = 0;
	const ut8 *out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, 16, "serpent output len");
	mu_assert_memeq(out, serpent_exp, 16, "serpent-ecb encrypt matches test vector");

	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "serpent-ecb"), "use serpent-ecb decrypt");
	mu_assert_true(rz_crypto_set_key(cry, serpent_key, sizeof(serpent_key), 0, RZ_CRYPTO_DIR_DECRYPT), "serpent decrypt key");
	mu_assert_true(rz_crypto_update(cry, serpent_exp, sizeof(serpent_exp)), "serpent decrypt update");
	out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, 16, "serpent decrypt len");
	mu_assert_memeq(out, serpent_key, 16, "serpent-ecb decrypt round-trip");

	// CPS2 (previously hit signed 1 << 31 UB in expand_subkey)
	rz_crypto_reset(cry);
	const ut8 cps2_key[8] = { 0x94, 0x2a, 0x57, 0x02, 0x05, 0xac, 0x14, 0x0e };
	const ut8 cps2_in[16] = {
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x32,
		0x44, 0xd3, 0x1b, 0x9d, 0xeb, 0xa9, 0x0a, 0xc1
	};
	const ut8 cps2_exp[16] = {
		0xd5, 0x64, 0x28, 0x32, 0xbc, 0x24, 0xac, 0x56,
		0x00, 0x00, 0xfe, 0x02, 0x00, 0x00, 0xfe, 0x02
	};
	mu_assert_true(rz_crypto_use(cry, "cps2"), "use cps2");
	mu_assert_true(rz_crypto_set_key(cry, cps2_key, sizeof(cps2_key), 0, RZ_CRYPTO_DIR_ENCRYPT), "cps2 key");
	mu_assert_true(rz_crypto_update(cry, cps2_in, sizeof(cps2_in)), "cps2 update");
	out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, 16, "cps2 output len");
	mu_assert_memeq(out, cps2_exp, 16, "cps2 encrypt matches test vector");

	// RC6 128-bit (previously hit shift-by-32 UB in ROTL/ROTR and signed shift in rc6_decrypt)
	rz_crypto_reset(cry);
	const ut8 rc6_key[16] = {
		0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
		0x01, 0x12, 0x23, 0x34, 0x45, 0x56, 0x67, 0x78
	};
	const ut8 rc6_in[16] = {
		0x02, 0x13, 0x24, 0x35, 0x46, 0x57, 0x68, 0x79,
		0x8a, 0x9b, 0xac, 0xbd, 0xce, 0xdf, 0xe0, 0xf1
	};
	const ut8 rc6_exp[16] = {
		0x52, 0x4e, 0x19, 0x2f, 0x47, 0x15, 0xc6, 0x23,
		0x1f, 0x51, 0xf6, 0x36, 0x7e, 0xa4, 0x3f, 0x18
	};
	mu_assert_true(rz_crypto_use(cry, "rc6"), "use rc6");
	mu_assert_true(rz_crypto_set_key(cry, rc6_key, sizeof(rc6_key), 0, RZ_CRYPTO_DIR_ENCRYPT), "rc6 key");
	mu_assert_true(rz_crypto_update(cry, rc6_in, sizeof(rc6_in)), "rc6 update");
	out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, 16, "rc6 output len");
	mu_assert_memeq(out, rc6_exp, 16, "rc6 encrypt matches test vector");

	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "rc6"), "use rc6 decrypt");
	mu_assert_true(rz_crypto_set_key(cry, rc6_key, sizeof(rc6_key), 0, RZ_CRYPTO_DIR_DECRYPT), "rc6 decrypt key");
	mu_assert_true(rz_crypto_update(cry, rc6_exp, sizeof(rc6_exp)), "rc6 decrypt update");
	out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, 16, "rc6 decrypt len");
	mu_assert_memeq(out, rc6_in, 16, "rc6 decrypt round-trip");

	// Blowfish (previously hit signed byte << 24 UB in blowfish_init_state/crypt/decrypt)
	rz_crypto_reset(cry);
	const ut8 bf_key_hibits[4] = { 0x80, 0xfe, 0x01, 0xff };
	const ut8 bf_in[16] = {
		0x80, 0x91, 0xa2, 0xb3, 0xc4, 0xd5, 0xe6, 0xf7,
		0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10
	};
	mu_assert_true(rz_crypto_use(cry, "blowfish"), "use blowfish");
	mu_assert_true(rz_crypto_set_key(cry, bf_key_hibits, sizeof(bf_key_hibits), 0, RZ_CRYPTO_DIR_ENCRYPT), "blowfish high-bit key");
	mu_assert_true(rz_crypto_update(cry, bf_in, sizeof(bf_in)), "blowfish update");
	out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, 16, "blowfish output len");
	ut8 bf_ct[16];
	memcpy(bf_ct, out, 16);

	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "blowfish"), "use blowfish decrypt");
	mu_assert_true(rz_crypto_set_key(cry, bf_key_hibits, sizeof(bf_key_hibits), 0, RZ_CRYPTO_DIR_DECRYPT), "blowfish decrypt key");
	mu_assert_true(rz_crypto_update(cry, bf_ct, sizeof(bf_ct)), "blowfish decrypt update");
	out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, 16, "blowfish decrypt len");
	mu_assert_memeq(out, bf_in, 16, "blowfish high-bit key decrypt round-trip");

	rz_crypto_free(cry);
	mu_end;
}

bool all_tests() {
	mu_run_test(test_use);
	mu_run_test(test_multi_use);
	mu_run_test(test_base16_decrypt_unterminated);
	mu_run_test(test_base16_decrypt_odd);
	mu_run_test(test_crypto_shift_ub_ciphers);
	return tests_passed != tests_run;
}

mu_main(all_tests)
