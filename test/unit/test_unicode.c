// SPDX-FileCopyrightText: 2026 Anton Angelov <anton.angelov@protonmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include "minunit.h"

#include "../../librz/util/unicode_tables.inc"
#include "../../librz/util/undefined_ranges_bitmap.inc"

bool test_undefined_ranges_bitmap_is_synced(void) {
	size_t n_words = RZ_ARRAY_SIZE(undefined_ranges_bitmap);
	size_t n_bits = n_words * sizeof(undefined_ranges_bitmap[0]) * 8;
	ut64 *reference = RZ_NEWS0(ut64, n_words);

	mu_assert_notnull(reference, "allocation failed");

	for (size_t i = 0; i < RZ_ARRAY_SIZE(undefined_ranges); i++) {
		ut32 from = undefined_ranges[i].from;
		if (from >= n_bits) {
			break;
		}
		ut32 to = RZ_MIN(undefined_ranges[i].to, (ut32)(n_bits - 1));
		for (ut32 cp = from; cp <= to; cp++) {
			reference[cp / 64] |= 1ull << (cp % 64);
		}
	}

	bool in_sync = !memcmp(reference, undefined_ranges_bitmap, n_words * sizeof(ut64));
	free(reference);

	mu_assert_true(in_sync,
		"undefined_ranges_bitmap.inc is out of sync with the `undefined_ranges` table in "
		"unicode.c. Regenerate it with: python3 sys/gen_unicode_undefined_bitmap.py");

	mu_end;
}

bool test_unicode_fullwidth_and_strncols(void) {
	mu_assert_false(rz_unicode_code_point_is_fullwidth(0x0041), "ASCII is not fullwidth");
	mu_assert_true(rz_unicode_code_point_is_fullwidth(0x1100), "Hangul Jamo start");
	mu_assert_true(rz_unicode_code_point_is_fullwidth(0x115f), "Hangul Jamo end");
	mu_assert_false(rz_unicode_code_point_is_fullwidth(0x1160), "after Hangul Jamo");
	mu_assert_true(rz_unicode_code_point_is_fullwidth(0x2329), "0x2329");
	mu_assert_true(rz_unicode_code_point_is_fullwidth(0x232a), "0x232a");
	mu_assert_true(rz_unicode_code_point_is_fullwidth(0x3000), "CJK space");
	mu_assert_false(rz_unicode_code_point_is_fullwidth(0x303f), "0x303f excluded");
	mu_assert_true(rz_unicode_code_point_is_fullwidth(0xac00), "Hangul syllable");
	mu_assert_true(rz_unicode_code_point_is_fullwidth(0xf900), "CJK compat ideograph");
	mu_assert_true(rz_unicode_code_point_is_fullwidth(0xfe10), "vertical form");
	mu_assert_true(rz_unicode_code_point_is_fullwidth(0xfe30), "CJK compat form");
	mu_assert_true(rz_unicode_code_point_is_fullwidth(0xff00), "fullwidth form");
	mu_assert_true(rz_unicode_code_point_is_fullwidth(0xffe0), "fullwidth symbol");
	mu_assert_true(rz_unicode_code_point_is_fullwidth(0x20000), "SIP ideograph");
	mu_assert_true(rz_unicode_code_point_is_fullwidth(0x30000), "TIP ideograph");
	mu_assert_false(rz_unicode_code_point_is_fullwidth(0x40000), "above TIP");

	mu_assert_eq(rz_utf8_strncols(NULL, 4), 0, "strncols NULL");
	mu_assert_eq(rz_utf8_strncols((const ut8 *)"abc", 0), 0, "strncols maxlen 0");
	mu_assert_eq(rz_utf8_strncols((const ut8 *)"a\xe3\x80\x80", 4), 3, "strncols ascii+fullwidth");
	mu_assert_eq(rz_utf8_strncols((const ut8 *)"ab", 10), 2, "strncols NUL termination");
	mu_assert_eq(rz_utf8_strncols((const ut8 *)"\xff\x80"
						   "a",
			     3),
		2, "strncols invalid lead+cont+ascii");
	mu_end;
}

int all_tests() {
	mu_run_test(test_undefined_ranges_bitmap_is_synced);
	mu_run_test(test_unicode_fullwidth_and_strncols);
	return tests_passed != tests_run;
}

mu_main(all_tests)
