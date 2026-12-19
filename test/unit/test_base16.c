// SPDX-FileCopyrightText: 2025 Ahmed Ibrahim <a.ibrahim8686@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include "minunit.h"

bool test_rz_base16_decode_dyn(void) {
	char *hello = (char *)rz_base16_decode_dyn("68656c6c6f", -1);
	mu_assert_streq(hello, "hello", "base16_decode_dyn");
	free(hello);
	mu_end;
}

bool test_rz_base16_decode_even(void) {
	ut8 buf[16];
	int status = rz_base16_decode(buf, "68656c6c6f");
	mu_assert_eq(status, 5, "even-length hex decoded length mismatch");
	mu_assert_memeq(buf, (const ut8 *)"hello", 5, "even-length hex decoded bytes mismatch");
	mu_assert_eq(buf[5], '\0', "missing NUL terminator");
	mu_end;
}

bool test_rz_base16_decode_odd(void) {
	ut8 buf[16];
	int status = rz_base16_decode(buf, "68 65 6c 6c 6f 6");
	mu_assert_eq(status, -6, "odd-length hex did not return negative length");
	mu_assert_memeq(buf, (const ut8 *)"hello\x60", 6, "odd-length hex decoded bytes mismatch");
	mu_assert_eq(buf[6], '\0', "missing NUL terminator");
	mu_end;
}

bool test_rz_base16_decode_invalid(void) {
	ut8 buf[16];
	int status = rz_base16_decode(buf, "68656cZZ");
	mu_assert_eq(status, 0, "invalid char should return 0");
	mu_end;
}

bool test_rz_base16_encode_dyn(void) {
	char *enc = rz_base16_encode_dyn((const ut8 *)"hello", 5);
	mu_assert_streq(enc, "68656c6c6f", "encode_dyn mismatch");
	free(enc);
	mu_end;
}

bool test_rz_base16_encode(void) {
	char enc[16];
	rz_base16_encode(enc, (const ut8 *)"hello", 5);
	mu_assert_streq(enc, "68656c6c6f", "encode mismatch");
	mu_end;
}

bool test_rz_base16_decode_dyn_odd(void) {
	// An odd number of nibbles gets padded: 3 nibbles give 2 bytes plus the NUL.
	ut8 *dec = rz_base16_decode_dyn("abc", -1);
	mu_assert_notnull(dec, "decode_dyn odd");
	mu_assert_memeq(dec, (const ut8 *)"\xab\xc0", 3, "decode_dyn odd bytes and NUL");
	free(dec);
	mu_end;
}

bool test_rz_base16_decode_dyn_len(void) {
	// Only the first len characters must be decoded.
	ut8 *dec = rz_base16_decode_dyn("41424344454647484950", 4);
	mu_assert_notnull(dec, "decode_dyn len");
	mu_assert_streq((const char *)dec, "AB", "decode_dyn honors len");
	free(dec);
	// Reject lengths exceeding INT_MAX cleanly.
	mu_assert_null(rz_base16_decode_dyn("4142", (st64)INT_MAX + 1), "decode_dyn > INT_MAX rejected");
	// Empty encode must fail without leaking output buffer.
	mu_assert_null(rz_base16_encode_dyn((const ut8 *)"", 0), "encode_dyn empty returns NULL");
	mu_end;
}

int all_tests() {
	mu_run_test(test_rz_base16_decode_dyn);
	mu_run_test(test_rz_base16_decode_dyn_odd);
	mu_run_test(test_rz_base16_decode_dyn_len);
	mu_run_test(test_rz_base16_decode_even);
	mu_run_test(test_rz_base16_decode_odd);
	mu_run_test(test_rz_base16_decode_invalid);
	mu_run_test(test_rz_base16_encode_dyn);
	mu_run_test(test_rz_base16_encode);

	return tests_passed != tests_run;
}

mu_main(all_tests)
