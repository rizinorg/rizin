// SPDX-FileCopyrightText: 2023 Riccardo Schirone <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_crypto.h>
#include <rz_util/rz_punycode.h>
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

bool test_base91_rc2_aes_cbc_punycode_bounds(void) {
	// 1. base91 encode with > 32768 input must not overflow fixed INSIZE buffer.
	const int big_len = 32768;
	ut8 *big_in = calloc(1, big_len);
	mu_assert_notnull(big_in, "alloc base91 input");
	RzCrypto *cry = rz_crypto_new();
	mu_assert_true(rz_crypto_use(cry, "base91"), "use base91");
	mu_assert_true(rz_crypto_set_key(cry, NULL, 0, 0, RZ_CRYPTO_DIR_ENCRYPT), "set base91 key");
	mu_assert_true(rz_crypto_final(cry, big_in, big_len), "base91 encode 32 KiB");
	int b91_len = 0;
	const ut8 *b91_out = rz_crypto_get_output(cry, &b91_len);
	mu_assert_notnull(b91_out, "base91 output");
	mu_assert_true(b91_len > big_len, "base91 output larger than 32 KiB");
	free(big_in);

	// 2. rc2 encrypt on non-multiple-of-8 input must pad output buffer safely.
	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "rc2"), "use rc2");
	mu_assert_true(rz_crypto_set_key(cry, (const ut8 *)"12345678", 8, 0, RZ_CRYPTO_DIR_ENCRYPT), "set rc2 key");
	mu_assert_true(rz_crypto_final(cry, (const ut8 *)"A", 1), "rc2 encrypt 1 byte");
	int rc2_len = 0;
	const ut8 *rc2_out = rz_crypto_get_output(cry, &rc2_len);
	mu_assert_notnull(rc2_out, "rc2 output");
	mu_assert_eq(rc2_len, 8, "rc2 output padded to 8-byte block");

	// 3. aes-cbc decrypt on short (< 16 bytes) input must read IV from padded ibuf, not OOB buf.
	static const ut8 key16[16] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 };
	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "aes-cbc"), "use aes-cbc");
	mu_assert_true(rz_crypto_set_key(cry, key16, sizeof(key16), 0, RZ_CRYPTO_DIR_DECRYPT), "set aes-cbc key");
	mu_assert_true(rz_crypto_set_iv(cry, key16, sizeof(key16)), "set aes-cbc iv");
	mu_assert_true(rz_crypto_final(cry, (const ut8 *)"A", 1), "aes-cbc decrypt 1 byte");
	rz_crypto_free(cry);

	// 4. punycode decode on truncated varint ("z") and encode on multi-byte high codepoints.
	int dstlen = 0;
	mu_assert_null(rz_punycode_decode("z", 1, &dstlen), "truncated punycode rejected");
	static const ut8 high_utf8[] = {
		0xf4,
		0x8f,
		0xbf,
		0xbf,
		0xf3,
		0xbf,
		0xbf,
		0xbf,
		0xf2,
		0xbf,
		0xbf,
		0xbf,
		0xf1,
		0xbf,
		0xbf,
		0xbf,
	};
	char *enc = rz_punycode_encode(high_utf8, sizeof(high_utf8), &dstlen);
	mu_assert_notnull(enc, "punycode encode high codepoints");
	mu_assert_true(dstlen > 0, "punycode encode produced output");
	free(enc);
	mu_end;
}

bool all_tests() {
	mu_run_test(test_use);
	mu_run_test(test_multi_use);
	mu_run_test(test_base16_decrypt_unterminated);
	mu_run_test(test_base16_decrypt_odd);
	mu_run_test(test_base91_rc2_aes_cbc_punycode_bounds);
	return tests_passed != tests_run;
}

mu_main(all_tests)
