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

bool test_base91_bounds(void) {
	// base91 encode/decode with 32 KiB input must not overflow fixed INSIZE buffer.
	const int big_len = 32768;
	ut8 *big_in = malloc(big_len);
	mu_assert_notnull(big_in, "alloc base91 input");
	for (int i = 0; i < big_len; i++) {
		big_in[i] = (ut8)((i * 37) ^ 0xa5);
	}
	RzCrypto *cry = rz_crypto_new();
	mu_assert_true(rz_crypto_use(cry, "base91"), "use base91");
	mu_assert_true(rz_crypto_set_key(cry, NULL, 0, 0, RZ_CRYPTO_DIR_ENCRYPT), "set base91 enc key");
	mu_assert_false(rz_crypto_update(cry, big_in, 0), "base91 rejects len < 1");
	mu_assert_true(rz_crypto_final(cry, big_in, big_len), "base91 encode 32 KiB");
	int b91_len = 0;
	const ut8 *b91_out = rz_crypto_get_output(cry, &b91_len);
	mu_assert_notnull(b91_out, "base91 output");
	mu_assert_true(b91_len > big_len, "base91 output larger than 32 KiB");
	ut8 *b91_copy = malloc(b91_len);
	mu_assert_notnull(b91_copy, "copy base91 encoded output");
	memcpy(b91_copy, b91_out, b91_len);

	// Round-trip decode the 32 KiB payload.
	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "base91"), "use base91 dec");
	mu_assert_true(rz_crypto_set_key(cry, NULL, 0, 0, RZ_CRYPTO_DIR_DECRYPT), "set base91 dec key");
	mu_assert_true(rz_crypto_final(cry, b91_copy, b91_len), "base91 decode 32 KiB");
	int dec_len = 0;
	const ut8 *dec_out = rz_crypto_get_output(cry, &dec_len);
	mu_assert_notnull(dec_out, "base91 decoded output");
	mu_assert_eq(dec_len, big_len, "base91 decoded length matches");
	mu_assert_memeq(dec_out, big_in, big_len, "base91 32 KiB round-trip matches");

	// Invalid direction fails cleanly.
	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "base91"), "use base91 invalid dir");
	mu_assert_true(rz_crypto_set_key(cry, NULL, 0, 0, 99), "set invalid dir");
	mu_assert_false(rz_crypto_update(cry, big_in, 4), "base91 rejects invalid dir");

	free(b91_copy);
	free(big_in);
	rz_crypto_free(cry);
	mu_end;
}

bool test_rc2_bounds(void) {
	// rc2 encrypt on non-multiple-of-8 input pads output and preserves embedded NUL ciphertext bytes.
	RzCrypto *cry = rz_crypto_new();
	mu_assert_true(rz_crypto_use(cry, "rc2"), "use rc2");
	mu_assert_true(rz_crypto_set_key(cry, (const ut8 *)"12345678", 8, 0, RZ_CRYPTO_DIR_ENCRYPT), "set rc2 key");
	mu_assert_false(rz_crypto_update(cry, (const ut8 *)"A", 0), "rc2 rejects len < 1");
	mu_assert_true(rz_crypto_final(cry, (const ut8 *)"A", 1), "rc2 encrypt 1 byte");
	int rc2_len = 0;
	const ut8 *rc2_out = rz_crypto_get_output(cry, &rc2_len);
	mu_assert_notnull(rc2_out, "rc2 output");
	mu_assert_eq(rc2_len, 8, "rc2 output padded to 8-byte block");

	// Multi-block RC2 round-trip exercising ciphertext containing embedded 0x00 bytes (memcpy vs strncpy).
	ut8 rc2_plain[512];
	for (size_t i = 0; i < sizeof(rc2_plain); i++) {
		rc2_plain[i] = (ut8)(i ^ 0x5a);
	}
	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "rc2"), "use rc2 round-trip enc");
	mu_assert_true(rz_crypto_set_key(cry, (const ut8 *)"12345678", 8, 0, RZ_CRYPTO_DIR_ENCRYPT), "set rc2 enc key");
	mu_assert_true(rz_crypto_final(cry, rc2_plain, sizeof(rc2_plain)), "rc2 encrypt 512 bytes");
	int rc2_ct_len = 0;
	const ut8 *rc2_ct = rz_crypto_get_output(cry, &rc2_ct_len);
	mu_assert_notnull(rc2_ct, "rc2 ct");
	mu_assert_eq(rc2_ct_len, (int)sizeof(rc2_plain), "rc2 ct len");
	mu_assert_notnull(memchr(rc2_ct, 0, (size_t)rc2_ct_len), "rc2 ciphertext contains embedded NUL byte");
	ut8 rc2_ct_copy[512];
	memcpy(rc2_ct_copy, rc2_ct, sizeof(rc2_ct_copy));
	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "rc2"), "use rc2 round-trip dec");
	mu_assert_true(rz_crypto_set_key(cry, (const ut8 *)"12345678", 8, 0, RZ_CRYPTO_DIR_DECRYPT), "set rc2 dec key");
	mu_assert_true(rz_crypto_final(cry, rc2_ct_copy, sizeof(rc2_ct_copy)), "rc2 decrypt 512 bytes");
	int rc2_pt_len = 0;
	const ut8 *rc2_pt = rz_crypto_get_output(cry, &rc2_pt_len);
	mu_assert_notnull(rc2_pt, "rc2 pt");
	mu_assert_eq(rc2_pt_len, (int)sizeof(rc2_plain), "rc2 pt len");
	mu_assert_memeq(rc2_pt, rc2_plain, sizeof(rc2_plain), "rc2 round-trip matches plaintext across NUL bytes");
	rz_crypto_free(cry);
	mu_end;
}

bool test_aes_cbc_short_input_iv(void) {
	// aes-cbc decrypt on short (< 16 bytes) 1-byte heap buffer must update ctx->iv from
	// padded ibuf ({ 'A', 0x08, 0, ... }), never reading past buf.
	static const ut8 key16[16] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 };
	static const ut8 blk2[16] = { 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 1, 2, 3, 4, 5, 6, 7, 8 };
	static const ut8 expected_iv2[16] = { 'A', 0x08, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };

	ut8 *short_in = malloc(1);
	mu_assert_notnull(short_in, "alloc 1-byte aes-cbc buf");
	short_in[0] = 'A';

	RzCrypto *cry = rz_crypto_new();
	mu_assert_true(rz_crypto_use(cry, "aes-cbc"), "use aes-cbc");
	mu_assert_true(rz_crypto_set_key(cry, key16, sizeof(key16), 0, RZ_CRYPTO_DIR_DECRYPT), "set aes-cbc key");
	mu_assert_true(rz_crypto_set_iv(cry, key16, sizeof(key16)), "set aes-cbc iv");
	mu_assert_true(rz_crypto_update(cry, short_in, 1), "aes-cbc decrypt 1 byte");
	free(short_in);
	mu_assert_true(rz_crypto_final(cry, blk2, sizeof(blk2)), "aes-cbc decrypt chained block 2");
	int out_len = 0;
	const ut8 *out = rz_crypto_get_output(cry, &out_len);
	mu_assert_notnull(out, "aes-cbc chained output");
	mu_assert_eq(out_len, 32, "aes-cbc two-block output length");

	// Decrypt blk2 independently using the expected zero+0x08-padded IV from block 1.
	RzCrypto *ref = rz_crypto_new();
	mu_assert_true(rz_crypto_use(ref, "aes-cbc"), "use ref aes-cbc");
	mu_assert_true(rz_crypto_set_key(ref, key16, sizeof(key16), 0, RZ_CRYPTO_DIR_DECRYPT), "set ref key");
	mu_assert_true(rz_crypto_set_iv(ref, expected_iv2, sizeof(expected_iv2)), "set ref iv");
	mu_assert_true(rz_crypto_final(ref, blk2, sizeof(blk2)), "ref decrypt blk2");
	int ref_len = 0;
	const ut8 *ref_out = rz_crypto_get_output(ref, &ref_len);
	mu_assert_notnull(ref_out, "ref output");
	mu_assert_eq(ref_len, 16, "ref output length");
	mu_assert_memeq(out + 16, ref_out, 16, "block 2 IV chaining matches padded ibuf");

	rz_crypto_free(ref);
	rz_crypto_free(cry);
	mu_end;
}

bool test_punycode_bounds(void) {
	// punycode crypto plugin must return false cleanly when rz_punycode_decode returns NULL.
	RzCrypto *cry = rz_crypto_new();
	mu_assert_true(rz_crypto_use(cry, "punycode"), "use punycode");
	mu_assert_true(rz_crypto_set_key(cry, NULL, 0, 0, RZ_CRYPTO_DIR_DECRYPT), "set punycode dec dir");
	mu_assert_false(rz_crypto_final(cry, (const ut8 *)"z", 1), "punycode plugin rejects truncated input without NULL append");
	rz_crypto_free(cry);

	// Direct punycode decode on truncated varint and encode on 6 high codepoints.
	int dstlen = 0;
	mu_assert_null(rz_punycode_decode("za", 1, &dstlen), "truncated punycode prefix rejected");
	char *one_byte = malloc(1);
	mu_assert_notnull(one_byte, "alloc 1-byte punycode buf");
	one_byte[0] = 'z';
	mu_assert_null(rz_punycode_decode(one_byte, 1, &dstlen), "1-byte heap truncated punycode rejected");
	free(one_byte);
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
		0xf1,
		0x80,
		0x80,
		0x80,
		0xf0,
		0x90,
		0x80,
		0x80,
	};
	char *enc = rz_punycode_encode(high_utf8, sizeof(high_utf8), &dstlen);
	mu_assert_notnull(enc, "punycode encode high codepoints");
	mu_assert_true(dstlen > 22, "punycode encode exceeds legacy 2*len+10 sizing");
	mu_assert_eq(enc[dstlen], '\0', "punycode encode NUL-terminated");
	int dec_len = 0;
	char *dec = rz_punycode_decode(enc, dstlen, &dec_len);
	mu_assert_notnull(dec, "punycode round-trip decode");
	mu_assert_eq(dec_len, (int)sizeof(high_utf8), "punycode round-trip length");
	mu_assert_memeq((const ut8 *)dec, high_utf8, sizeof(high_utf8), "punycode round-trip matches");
	free(dec);
	free(enc);
	mu_end;
}

bool all_tests() {
	mu_run_test(test_use);
	mu_run_test(test_multi_use);
	mu_run_test(test_base16_decrypt_unterminated);
	mu_run_test(test_base16_decrypt_odd);
	mu_run_test(test_base91_bounds);
	mu_run_test(test_rc2_bounds);
	mu_run_test(test_aes_cbc_short_input_iv);
	mu_run_test(test_punycode_bounds);
	return tests_passed != tests_run;
}

mu_main(all_tests)
