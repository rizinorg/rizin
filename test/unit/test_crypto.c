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

bool all_tests() {
	mu_run_test(test_use);
	mu_run_test(test_multi_use);
	mu_run_test(test_base16_decrypt_unterminated);
	mu_run_test(test_base16_decrypt_odd);
	return tests_passed != tests_run;
}

mu_main(all_tests)
